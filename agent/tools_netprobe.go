package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/netprobe"
	actool "github.com/Autumn-27/norma/tool"
)

func (t *ToolSet) netContext() actool.CoreTool {
	return readTool("net_context",
		"纯 Go 返回本机网卡、VPN 虚拟口、回环、容器/宿主形态，以及到 target_hint 的路由源地址与接口名。用于回连地址选择与自动扩围判断；它只做读取，不改变授权范围。",
		obj(map[string]any{"target_hint": str("目标地址或域名（可选），用于给出到它的路由源地址")}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TargetHint string `json:"target_hint"`
			}
			if len(strings.TrimSpace(string(in))) > 0 {
				if err := json.Unmarshal(in, &a); err != nil {
					return actool.Errorf("net_context 参数不是合法 JSON：" + err.Error()), nil
				}
			}
			info, err := netprobe.NetContext(a.TargetHint)
			if err != nil {
				return actool.Errorf("读取本机网络信息失败：" + err.Error()), nil
			}
			return jsonResult(info)
		})
}

func (t *ToolSet) netProbe() actool.CoreTool {
	return writeTool("net_probe",
		"纯 Go 有界探测目标存活、端口、Banner、TLS 证书 SAN、HTTP 状态/标题/Server/favicon 指纹。私网目标只接受已登记立足点网段（或本次有界探测），单轮最多 256 地址、64 端口；可经 pivot 复用跳板出口。确认存活的私网目标会登记资产并把 /24 追加到 task_footholds。",
		obj(map[string]any{
			"targets":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "CIDR、IP 或域名，最多 4096 项"},
			"ports":        str("端口表达式，如 22,80,3306,8000-8100，最多 1024 个"),
			"pivot":        str("跳板名称（可选）"),
			"timeout_ms":   intp("单次拨号超时毫秒数，默认 3000"),
			"concurrency":  intp("并发数，默认 128，受所选通道上限约束"),
			"banner_bytes": intp("Banner 读取字节数，默认 256，上限 4096"),
			"http_probe":   map[string]any{"type": "boolean", "description": "对开放端口补发 HTTP 探测，提取状态码、标题与 Server"},
			"tls":          map[string]any{"type": "boolean", "description": "对开放端口读取 TLS 证书主题与 SAN"},
		}, "targets", "ports"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Targets     []string `json:"targets"`
				Ports       string   `json:"ports"`
				Pivot       string   `json:"pivot"`
				TimeoutMS   int      `json:"timeout_ms"`
				Concurrency int      `json:"concurrency"`
				BannerBytes int      `json:"banner_bytes"`
				HTTPProbe   bool     `json:"http_probe"`
				TLS         bool     `json:"tls"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("net_probe 参数不是合法 JSON：" + err.Error()), nil
			}
			if len(a.Targets) == 0 {
				return actool.Errorf("targets 不能为空"), nil
			}
			guard := t.guardRef()
			if guard == nil {
				return actool.Errorf("net_probe 需要出站保护实例；当前运行未配置"), nil
			}
			pivotName := strings.TrimSpace(a.Pivot)
			var driver netprobe.Driver
			if pivotName != "" {
				sess, err := t.pivotSession(pivotName)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				driver = sess.Driver()
				if driver == nil {
					return actool.Errorf(fmt.Sprintf("跳板 %q 没有可用通道", pivotName)), nil
				}
			}
			req := netprobe.Request{
				Targets: a.Targets, Ports: a.Ports, Concurrency: a.Concurrency,
				TimeoutMS: a.TimeoutMS, BannerBytes: a.BannerBytes,
				HTTPProbe: a.HTTPProbe, TLS: a.TLS,
				Driver: driver, Guard: guard, TaskID: t.taskID,
				AutoPivotScope: true, AllowBoundedProbe: true,
			}
			if pivotName != "" && t.footholds != nil && t.taskID > 0 {
				if cidrs, err := t.footholds.ListActiveFootholdCIDRs(t.taskID, pivotName); err == nil {
					req.FootholdCIDRs = cidrs
				}
			}
			timeout := time.Duration(a.TimeoutMS) * time.Millisecond
			if timeout <= 0 {
				timeout = 3 * time.Second
			}
			runCtx, cancel := context.WithTimeout(ctx, timeout+30*time.Second)
			defer cancel()
			results, err := netprobe.Probe(runCtx, req)
			if err != nil {
				return actool.Errorf("探测失败：" + err.Error()), nil
			}
			open := make([]netprobe.Result, 0, len(results))
			for _, r := range results {
				if r.Open {
					open = append(open, r)
				}
			}
			registered := t.registerProbedTargets(pivotName, open)
			return jsonResult(map[string]any{
				"results":           results,
				"open_count":        len(open),
				"registered_assets": registered,
				"pivot":             pivotName,
			})
		})
}

// registerProbedTargets records live private targets as task assets and appends
// the confirming /24 to the pivot's foothold. The returned map is asset id by
// "host:port" for hosts that produced an asset.
func (t *ToolSet) registerProbedTargets(pivotName string, results []netprobe.Result) map[string]int64 {
	out := map[string]int64{}
	if len(results) == 0 {
		return out
	}
	zone, viaAssetID := t.footholdZone(pivotName)
	seenCIDR := map[string]bool{}
	for _, r := range results {
		host := strings.TrimSpace(r.Target)
		ip := net.ParseIP(host)
		if t.as != nil && t.taskID > 0 {
			if ip != nil {
				req := db.UpsertIPReq{IP: ip.String(), TaskID: t.taskID, NetworkZone: zone, ViaAssetID: viaAssetID}
				req.OpenPorts = []db.PortService{{Port: r.Port, Service: probedServiceName(r)}}
				if id, err := t.as.UpsertIP(req); err == nil {
					out[net.JoinHostPort(host, strconv.Itoa(r.Port))] = id
				}
			} else if r.HTTPStatus > 0 || r.HTTPTitle != "" || r.Server != "" {
				scheme := "http"
				if len(r.TLSSANs) > 0 || r.TLSSubject != "" {
					scheme = "https"
				}
				hostPort := net.JoinHostPort(host, strconv.Itoa(r.Port))
				if (r.Port == 80 && scheme == "http") || (r.Port == 443 && scheme == "https") {
					hostPort = host
				}
				id, err := t.as.UpsertHTTPService(db.UpsertHTTPServiceReq{
					URL: scheme + "://" + hostPort + "/", TaskID: t.taskID,
					PageTitle: r.HTTPTitle, FaviconMMH3: r.FaviconMMH3,
					StatusCode:  intPtrOrNil(r.HTTPStatus),
					NetworkZone: zone, ViaAssetID: viaAssetID,
				})
				if err == nil {
					out[net.JoinHostPort(host, strconv.Itoa(r.Port))] = id
					t.anchorOwner(id)
				}
			}
		}
		if ip == nil || !ip.IsPrivate() || pivotName == "" || t.footholds == nil || t.taskID <= 0 {
			continue
		}
		cidr := private24(ip)
		if cidr == "" || seenCIDR[cidr] {
			continue
		}
		seenCIDR[cidr] = true
		_ = t.footholds.AppendFootholdProbedCIDR(t.taskID, pivotName, cidr)
	}
	return out
}

// footholdZone returns the private network zone label and the foothold asset id
// for a pivot, as task:<id>:via:<foothold_asset_id>. Without a registered
// foothold the zone is empty, which keeps the default global behaviour.
func (t *ToolSet) footholdZone(pivotName string) (string, int64) {
	if t.footholds == nil || t.taskID <= 0 || strings.TrimSpace(pivotName) == "" {
		return "", 0
	}
	footholds, err := t.footholds.ListTaskFootholds(t.taskID)
	if err != nil {
		return "", 0
	}
	for _, f := range footholds {
		if f.PivotName == pivotName && f.AssetID > 0 {
			return fmt.Sprintf("task:%d:via:%d", t.taskID, f.AssetID), f.AssetID
		}
	}
	return "", 0
}

func private24(ip net.IP) string {
	v4 := ip.To4()
	if v4 == nil {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d.0/24", v4[0], v4[1], v4[2])
}

func probedServiceName(r netprobe.Result) string {
	if r.HTTPStatus > 0 {
		return "http"
	}
	if r.TLSSubject != "" {
		return "tls"
	}
	return "unknown"
}

func intPtrOrNil(v int) *int {
	if v == 0 {
		return nil
	}
	return &v
}
