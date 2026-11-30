package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/egress"
	"github.com/Autumn-27/artex/internal/pivot"
	actool "github.com/Autumn-27/norma/tool"
)

// RawTrafficRecorder is the traffic store seen from the tool layer. Implemented
// by traffic.Traffic; kept as an interface so agent does not import traffic.
type RawTrafficRecorder interface {
	RecordRawExchange(taskID, intentID int64, targetURL string, rawReq, rawResp []byte) (string, error)
}

// FootholdStore persists task_footholds rows. *db.DB satisfies it.
type FootholdStore interface {
	UpsertTaskFoothold(in db.TaskFoothold) (db.TaskFoothold, error)
	ListTaskFootholds(taskID int64) ([]db.TaskFoothold, error)
	UpdateTaskFootholdState(taskID int64, pivotName, state, healthNote string) error
	AppendFootholdProbedCIDR(taskID int64, pivotName, cidrStr string) error
	ListActiveFootholdCIDRs(taskID int64, pivotName string) ([]*net.IPNet, error)
}

// guardRef returns the wired outbound gate, falling back to the pivot manager's.
func (t *ToolSet) guardRef() *egress.Guard {
	if t.egress != nil {
		return t.egress
	}
	if t.pivots != nil {
		return t.pivots.Guard()
	}
	return nil
}

// checkEgress runs the unified outbound gate for one target. Private targets are
// only reachable through a registered foothold subnet (or an explicitly bounded
// probe), matching the pivot manager's own policy.
func (t *ToolSet) checkEgress(ctx context.Context, pivotName, host string, port int, rawURL string, bounded bool) error {
	guard := t.guardRef()
	if guard == nil {
		return fmt.Errorf("出站保护未配置，已拒绝连接 %s:%d", host, port)
	}
	req := egress.CheckRequest{
		TaskID:            t.taskID,
		Host:              host,
		Port:              port,
		RawURL:            rawURL,
		AllowBoundedProbe: bounded,
	}
	if pivotName != "" {
		req.Mode = egress.ModePivot
		req.AutoPivotScope = true
		if t.footholds != nil && t.taskID > 0 {
			if cidrs, err := t.footholds.ListActiveFootholdCIDRs(t.taskID, pivotName); err == nil {
				req.FootholdCIDRs = cidrs
			}
		}
	} else {
		req.Mode = egress.ModeDirect
	}
	if decision := guard.Check(req); !decision.Allowed {
		return fmt.Errorf("出站检查拒绝 %s:%d：%s", host, port, decision.Reason)
	}
	return nil
}

// pivotSession returns a named session or a tool-facing error.
func (t *ToolSet) pivotSession(name string) (*pivot.Session, error) {
	if t.pivots == nil {
		return nil, fmt.Errorf("跳板管理器未配置（pivot 不可用）")
	}
	sess, ok := t.pivots.Get(strings.TrimSpace(name))
	if !ok || sess == nil {
		return nil, fmt.Errorf("跳板 %q 不存在（先用 pivot_open 或 pivot_list 查看）", name)
	}
	return sess, nil
}

// dialTarget dials through the named pivot when set, otherwise directly. The
// caller must have passed checkEgress first.
func (t *ToolSet) dialTarget(ctx context.Context, pivotName, network, addr string) (net.Conn, error) {
	pivotName = strings.TrimSpace(pivotName)
	if pivotName == "" {
		d := net.Dialer{Timeout: 10 * time.Second}
		return d.DialContext(ctx, network, addr)
	}
	sess, err := t.pivotSession(pivotName)
	if err != nil {
		return nil, err
	}
	driver := sess.Driver()
	if driver == nil {
		return nil, fmt.Errorf("跳板 %q 没有可用通道", pivotName)
	}
	return driver.DialContext(ctx, network, addr)
}

// hostPort validates and normalizes a host/port pair.
func hostPort(host string, port, fallback int) (string, int, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return "", 0, fmt.Errorf("host 不能为空")
	}
	if port == 0 {
		port = fallback
	}
	if port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("port 必须在 1-65535 之间")
	}
	return host, port, nil
}

// recordPivotFoothold upserts the task_footholds row for an opened session.
func (t *ToolSet) recordPivotFoothold(ctx context.Context, sess *pivot.Session, assetID int64, privilege, targetHint string) {
	if t.footholds == nil || t.taskID <= 0 || assetID <= 0 || sess == nil {
		return
	}
	if strings.TrimSpace(privilege) == "" {
		privilege = "user"
	}
	_, _ = t.footholds.UpsertTaskFoothold(dbTaskFoothold(t.taskID, assetID, sess, privilege, targetHint))
}

func dbTaskFoothold(taskID, assetID int64, sess *pivot.Session, privilege, note string) db.TaskFoothold {
	return db.TaskFoothold{
		TaskID: taskID, AssetID: assetID, Kind: sess.Mode, Privilege: privilege,
		PivotName: sess.Name, State: "active", HealthNote: note,
	}
}

// sessionSummary is the model-facing session snapshot. The socks5 token is
// included only through pivot_env, never in listings.
func sessionSummary(s pivot.Session, footholds []db.TaskFoothold) map[string]any {
	m := map[string]any{
		"name":       s.Name,
		"mode":       s.Mode,
		"index":      s.Index,
		"healthy":    s.Healthy,
		"rtt_ms":     s.RTT.Milliseconds(),
		"started_at": s.StartedAt.UTC().Format(time.RFC3339),
	}
	for _, f := range footholds {
		if f.PivotName == s.Name {
			m["foothold_id"] = f.ID
			m["asset_id"] = f.AssetID
			m["state"] = f.State
			m["health_note"] = f.HealthNote
			m["reachable_cidrs"] = internalNICCIDRs(f.InternalNICs)
			break
		}
	}
	return m
}

func internalNICCIDRs(nics []db.InternalNIC) []string {
	out := make([]string, 0, len(nics))
	for _, nic := range nics {
		if c := strings.TrimSpace(nic.CIDR); c != "" {
			out = append(out, c)
		}
	}
	return out
}

func (t *ToolSet) pivotOpen() actool.CoreTool {
	return writeTool("pivot_open",
		"建立一个任务级跳板会话（ssh / http_bridge / port_forward），随后 pivot_env 给出外部 CLI 的 socks5h 地址，net_probe / ssh_exec / db_inspect / tcp_send / http_request / python_exec 可传 pivot 复用同一出口。凭据只按 credential_id 从任务账本解密；指定 asset_id 时同步登记 task_footholds。",
		obj(map[string]any{
			"name":          str("跳板名称，任务内唯一"),
			"mode":          map[string]any{"type": "string", "enum": []string{pivot.ModeSSH, pivot.ModeHTTPBridge, pivot.ModePortForward}, "description": "通道类型"},
			"via_pivot":     str("上级跳板名称（多级内网时填写）"),
			"host":          str("跳板主机或端口转发目标"),
			"port":          intp("跳板端口"),
			"user":          str("SSH 用户名"),
			"credential_id": idp("任务账本中的凭据 id（密码或私钥）"),
			"asset_id":      idp("该跳板对应的资产 id；填写后登记 task_footholds"),
			"privilege":     str("立足点权限，默认 user"),
			"bridge_url":    str("HTTP 桥接地址（mode=http_bridge）"),
			"bridge_token":  str("桥接令牌（mode=http_bridge）"),
			"bridge_lang":   str("桥接语言：php/jsp/aspx/node/python"),
			"target_hint":   str("目标侧提示，用于选择回连地址与登记说明"),
		}, "name", "mode"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.pivots == nil {
				return actool.Errorf("pivot_open 需要跳板管理器；当前运行未配置"), nil
			}
			if t.taskID <= 0 {
				return actool.Errorf("pivot_open 需要任务上下文"), nil
			}
			var a struct {
				Name         string `json:"name"`
				Mode         string `json:"mode"`
				ViaPivot     string `json:"via_pivot"`
				Host         string `json:"host"`
				Port         int    `json:"port"`
				User         string `json:"user"`
				CredentialID int64  `json:"credential_id"`
				AssetID      int64  `json:"asset_id"`
				Privilege    string `json:"privilege"`
				BridgeURL    string `json:"bridge_url"`
				BridgeToken  string `json:"bridge_token"`
				BridgeLang   string `json:"bridge_lang"`
				TargetHint   string `json:"target_hint"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("pivot_open 参数不是合法 JSON：" + err.Error()), nil
			}
			name := strings.TrimSpace(a.Name)
			if name == "" {
				return actool.Errorf("name 不能为空"), nil
			}
			mode := strings.TrimSpace(a.Mode)
			host := strings.TrimSpace(a.Host)
			port := a.Port
			if mode == pivot.ModeSSH || mode == pivot.ModePortForward {
				var err error
				host, port, err = hostPort(host, port, map[bool]int{true: 22}[mode == pivot.ModeSSH])
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			if err := t.checkEgress(ctx, strings.TrimSpace(a.ViaPivot), host, port, "", false); err != nil {
				return actool.Errorf("pivot_open 被出站检查拒绝：" + err.Error()), nil
			}
			auth := pivot.Auth{}
			if a.CredentialID > 0 {
				if t.creds == nil {
					return actool.Errorf("读取凭据需要任务凭据服务；当前运行未配置"), nil
				}
				secret, _, err := t.creds.Decrypt(t.taskID, a.CredentialID)
				if err != nil {
					return actool.Errorf("解密凭据失败：" + err.Error()), nil
				}
				if strings.HasPrefix(strings.TrimSpace(secret), "-----BEGIN") {
					auth.PrivateKey = []byte(secret)
				} else {
					auth.Password = secret
				}
			}
			spec := pivot.Spec{
				Name: name, Mode: mode, ViaPivot: strings.TrimSpace(a.ViaPivot),
				Host: host, Port: port, User: strings.TrimSpace(a.User),
				BridgeURL: a.BridgeURL, BridgeToken: a.BridgeToken, BridgeLang: a.BridgeLang,
				TargetHint: a.TargetHint,
			}
			sess, err := t.pivots.OpenWithAuth(ctx, spec, auth)
			if err != nil {
				return actool.Errorf("建立跳板失败：" + err.Error()), nil
			}
			t.recordPivotFoothold(ctx, sess, a.AssetID, a.Privilege, a.TargetHint)
			return jsonResult(map[string]any{
				"pivot_id":     sess.ID,
				"name":         sess.Name,
				"index":        sess.Index,
				"local_socks5": sess.InternalProxyURL(),
				"healthy":      sess.Healthy,
				"rtt_ms":       sess.RTT.Milliseconds(),
				"note":         "内部 Go 工具传 pivot=" + sess.Name + "；外部 CLI 用 pivot_env 取 socks5h 地址",
			})
		})
}

func (t *ToolSet) pivotList() actool.CoreTool {
	return readTool("pivot_list",
		"列出当前任务的跳板会话、模式、健康、RTT、创建时间，以及 task_footholds 中登记的立足点状态与可达网段。",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			if t.pivots == nil {
				return actool.Errorf("pivot_list 需要跳板管理器；当前运行未配置"), nil
			}
			var footholds []db.TaskFoothold
			if t.footholds != nil && t.taskID > 0 {
				footholds, _ = t.footholds.ListTaskFootholds(t.taskID)
			}
			sessions := t.pivots.List()
			out := make([]map[string]any, 0, len(sessions))
			for _, s := range sessions {
				out = append(out, sessionSummary(s, footholds))
			}
			return jsonResult(map[string]any{"pivots": out, "footholds": footholdSummaries(footholds)})
		})
}

func (t *ToolSet) pivotClose() actool.CoreTool {
	return writeTool("pivot_close",
		"关闭指定跳板会话并返回连接统计；task_footholds 对应立足点标记为 lost，避免后续意图继续绑定失效通道。",
		obj(map[string]any{"name": str("要关闭的跳板名称")}, "name"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.pivots == nil {
				return actool.Errorf("pivot_close 需要跳板管理器；当前运行未配置"), nil
			}
			var a struct {
				Name string `json:"name"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("pivot_close 参数不是合法 JSON：" + err.Error()), nil
			}
			name := strings.TrimSpace(a.Name)
			if name == "" {
				return actool.Errorf("name 不能为空"), nil
			}
			stats, err := t.pivots.Close(name)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if t.footholds != nil && t.taskID > 0 {
				_ = t.footholds.UpdateTaskFootholdState(t.taskID, name, "lost", "pivot closed by pivot_close")
			}
			return jsonResult(map[string]any{"closed": name, "stats": stats})
		})
}

func (t *ToolSet) pivotBridge() actool.CoreTool {
	return writeTool("pivot_bridge",
		"生成到期限定的 HTTP 桥接模板（php/jsp/aspx/node/python），写入任务共享 scripts 目录并返回部署说明。令牌只存在于生成文件中，不回显到工具输出与活动记录。",
		obj(map[string]any{
			"lang": str("桥接语言：php/jsp/aspx/node/python"),
			"mode": str("桥接模式：full/half/classic，默认 half"),
			"path": str("目标侧部署路径（可选）"),
		}, "lang"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Lang string `json:"lang"`
				Mode string `json:"mode"`
				Path string `json:"path"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("pivot_bridge 参数不是合法 JSON：" + err.Error()), nil
			}
			bridge, err := pivot.GenerateBridge(pivot.BridgeOptions{
				Lang: a.Lang, Mode: a.Mode, URLPath: a.Path,
				Expires: time.Now().Add(24 * time.Hour),
			})
			if err != nil {
				return actool.Errorf("生成桥接模板失败：" + err.Error()), nil
			}
			out := map[string]any{
				"lang":        bridge.Lang,
				"mode":        bridge.Mode,
				"file_name":   bridge.FileName,
				"path":        bridge.Path,
				"header_name": bridge.HeaderName,
				"expires_at":  bridge.ExpiresAt.UTC().Format(time.RFC3339),
				"deploy":      "把生成文件上传到目标可访问的 Web 目录，用 bridge_url=" + bridge.Path + " 建立 pivot_open。模板到期自动失效；任务结束后由操作员清理目标侧文件。",
			}
			if root := t.taskRoot(); root != "" {
				dir := filepath.Join(root, "shared", "scripts")
				if mkErr := os.MkdirAll(dir, 0o700); mkErr == nil {
					file := filepath.Join(dir, bridge.FileName)
					if writeErr := os.WriteFile(file, bridge.Content, 0o600); writeErr == nil {
						out["bridge_file"] = file
					} else {
						out["write_error"] = writeErr.Error()
					}
				}
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) pivotEnv() actool.CoreTool {
	return readTool("pivot_env",
		"返回外部 CLI 使用的 HTTP_PROXY / HTTPS_PROXY / ALL_PROXY（socks5h，域名由跳板远端解析）与 NO_PROXY 保护集。",
		obj(map[string]any{"name": str("跳板名称")}, "name"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Name string `json:"name"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("pivot_env 参数不是合法 JSON：" + err.Error()), nil
			}
			sess, err := t.pivotSession(a.Name)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			proxy := sess.ExternalProxyURL()
			return jsonResult(map[string]any{
				"HTTP_PROXY":   proxy,
				"HTTPS_PROXY":  proxy,
				"ALL_PROXY":    proxy,
				"NO_PROXY":     "localhost,127.0.0.1,::1",
				"local_socks5": sess.InternalProxyURL(),
			})
		})
}

// IntranetTools returns the new single-round intranet capability set. None of
// these are bound by default outside worker/pentest; AllDomainTools includes them
// so the server registry and the nil-store invariant cover every one.
func (t *ToolSet) IntranetTools() []actool.CoreTool {
	tools := []actool.CoreTool{
		t.pivotOpen(), t.pivotList(), t.pivotClose(), t.pivotBridge(), t.pivotEnv(),
		t.netContext(), t.netProbe(),
		t.sshExec(),
		t.dbInspect(),
		t.tcpSend(),
		t.listenerStart(), t.listenerSessions(), t.listenerStop(),
		t.credentialList(), t.credentialAdd(), t.sessionLogin(),
		t.webRecon(),
	}
	return tools
}
