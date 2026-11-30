package egress

import (
	"net"
	"strings"

	"github.com/Autumn-27/artex/db"
)

const (
	ModeDirect = "direct"
	ModePivot  = "pivot"
)

// CheckRequest 描述一次出站请求的保护检查输入。
type CheckRequest struct {
	Mode               string // ModeDirect 表示宿主机直连，ModePivot 表示经跳板拨出
	TaskID             int64
	Host               string
	Port               int
	RawURL             string
	BlockRules         []db.AssetInterceptRule
	AllowRules         []db.AssetInterceptRule
	RuleErr            error
	AutoPivotScope     bool
	PivotCloudMetadata bool
	FootholdCIDRs      []*net.IPNet
	AllowBoundedProbe  bool
}

// Decision 表示出站保护检查的判定结果。
type Decision struct {
	Allowed bool
	Reason  string
}

// Guard 保存宿主机网卡地址与控制端口集合，供直连与跳板检查共用。
type Guard struct {
	hostIPs      []net.IP
	controlPorts map[int]struct{}
}

// NewGuard 采集宿主机全部网卡地址，并记录需要始终拒绝的控制端口。
func NewGuard(controlPorts ...int) *Guard {
	g := &Guard{controlPorts: make(map[int]struct{}, len(controlPorts))}
	for _, port := range controlPorts {
		if port > 0 {
			g.controlPorts[port] = struct{}{}
		}
	}
	addrs, err := net.InterfaceAddrs()
	if err == nil {
		for _, addr := range addrs {
			var ip net.IP
			switch value := addr.(type) {
			case *net.IPNet:
				ip = value.IP
			case *net.IPAddr:
				ip = value.IP
			}
			if ip != nil {
				g.hostIPs = append(g.hostIPs, canonicalIP(ip))
			}
		}
	}
	return g
}

// SetHostIPs 替换宿主机网卡地址集合，供单元测试注入固定地址。
func (g *Guard) SetHostIPs(ips []net.IP) {
	g.hostIPs = make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		if ip != nil {
			g.hostIPs = append(g.hostIPs, canonicalIP(ip))
		}
	}
}

func canonicalIP(ip net.IP) net.IP {
	if v4 := ip.To4(); v4 != nil {
		return append(net.IP(nil), v4...)
	}
	return append(net.IP(nil), ip...)
}

func (g *Guard) isHostIP(ip net.IP) bool {
	for _, candidate := range g.hostIPs {
		if candidate.Equal(ip) {
			return true
		}
	}
	return false
}

func (g *Guard) isControlPort(port int) bool {
	_, ok := g.controlPorts[port]
	return ok
}

// Check 按直连或跳板模式执行出站保护检查。
func (g *Guard) Check(req CheckRequest) Decision {
	if req.RuleErr != nil {
		return Decision{Allowed: false, Reason: "任务拦截规则读取失败，已拒绝出站请求：" + req.RuleErr.Error()}
	}
	host := trimHost(req.Host)
	port := req.Port
	if rawHost, rawPort := ExtractHostPort(req.Host); rawHost != "" {
		host = rawHost
		if port == 0 {
			port = rawPort
		}
	}
	if host == "" || port == 0 {
		urlHost, urlPort := ExtractHostPort(req.RawURL)
		if host == "" {
			host = urlHost
		}
		if port == 0 {
			port = urlPort
		}
	}

	ip, ipOK := NormalizeIP(host)
	domains := make([]string, 0, 2)
	ips := make([]string, 0, 1)
	if host != "" {
		domains = append(domains, host)
	}
	if ipOK {
		canonical := ip.String()
		ips = append(ips, canonical)
		domains = append(domains, canonical)
	}
	urls := make([]string, 0, 1)
	if req.RawURL != "" {
		urls = append(urls, req.RawURL)
	}

	mode := req.Mode
	if mode == "" {
		mode = ModeDirect
	}
	if mode == ModePivot {
		return g.checkPivot(req, host, port, ip, ipOK, domains, ips, urls)
	}
	return g.checkDirect(req, port, ip, ipOK, domains, ips, urls)
}

func (g *Guard) checkDirect(req CheckRequest, port int, ip net.IP, ipOK bool, domains, ips, urls []string) Decision {
	if ipOK {
		if g.isControlPort(port) && (ip.IsLoopback() || g.isHostIP(ip)) {
			return Decision{Allowed: false, Reason: "目标端口是 ARTEX 控制端口，直连已拒绝"}
		}
		switch {
		case IsLoopbackOrLinkLocal(ip):
			return Decision{Allowed: false, Reason: "目标地址是回环、链路本地或未指定地址，直连已拒绝"}
		case IsCloudMetadataIP(ip):
			return Decision{Allowed: false, Reason: "目标地址是云元数据服务地址，直连已拒绝"}
		case g.isHostIP(ip):
			return Decision{Allowed: false, Reason: "目标地址是 ARTEX 宿主机自身网卡地址，直连已拒绝"}
		}
	}
	gate := db.EvaluateAssetGate(req.BlockRules, req.AllowRules, domains, ips, urls)
	if !gate.Allowed {
		return Decision{Allowed: false, Reason: gate.Reason}
	}
	return Decision{Allowed: true}
}

func (g *Guard) checkPivot(req CheckRequest, host string, port int, ip net.IP, ipOK bool, domains, ips, urls []string) Decision {
	blockGate := db.EvaluateAssetGate(req.BlockRules, nil, domains, ips, urls)
	if !blockGate.Allowed {
		return Decision{Allowed: false, Reason: blockGate.Reason}
	}
	if ipOK && !ip.IsLoopback() && g.isHostIP(ip) && g.isControlPort(port) {
		return Decision{Allowed: false, Reason: "目标地址是 ARTEX 控制面自身网卡地址且端口为控制端口，跳板请求已拒绝"}
	}
	if ipOK && ip.IsLoopback() {
		return Decision{Allowed: true}
	}
	if ipOK && IsCloudMetadataIP(ip) {
		if req.PivotCloudMetadata {
			return Decision{Allowed: true}
		}
		return Decision{Allowed: false, Reason: "目标地址是云元数据服务地址，需要开启任务云元数据开关后才允许经跳板访问"}
	}

	internalTarget := (ipOK && IsPrivateOrSharedIP(ip)) || isInternalHostname(host)
	if internalTarget {
		if req.AutoPivotScope {
			if ipOK && containsCIDR(req.FootholdCIDRs, ip) {
				return Decision{Allowed: true}
			}
			if req.AllowBoundedProbe {
				return Decision{Allowed: true}
			}
			if len(req.FootholdCIDRs) == 0 {
				return Decision{Allowed: false, Reason: "私网目标未命中跳板可达网段，且任务未开启有界探测"}
			}
			return Decision{Allowed: false, Reason: "私网目标未命中跳板可达网段，有界探测尚未确认该地址"}
		}
		if !db.HasEnabledAssetRule(req.AllowRules) {
			return Decision{Allowed: false, Reason: "任务未配置 allow 规则，且自动跳板范围未开启，私网跳板目标已拒绝"}
		}
		gate := db.EvaluateAssetGate(nil, req.AllowRules, domains, ips, urls)
		if !gate.Allowed {
			return Decision{Allowed: false, Reason: gate.Reason}
		}
		return Decision{Allowed: true}
	}

	if db.HasEnabledAssetRule(req.AllowRules) {
		gate := db.EvaluateAssetGate(nil, req.AllowRules, domains, ips, urls)
		if !gate.Allowed {
			return Decision{Allowed: false, Reason: gate.Reason}
		}
	}
	return Decision{Allowed: true}
}

func containsCIDR(networks []*net.IPNet, ip net.IP) bool {
	for _, network := range networks {
		if network != nil && network.Contains(ip) {
			return true
		}
	}
	return false
}

func isInternalHostname(host string) bool {
	if host == "" {
		return false
	}
	if !strings.Contains(host, ".") {
		return true
	}
	for _, suffix := range []string{".local", ".internal", ".lan", ".corp", ".home", ".intra"} {
		if strings.HasSuffix(host, suffix) {
			return true
		}
	}
	return false
}

// CheckHostIdentityExfil 检查出站请求参数或正文是否携带本机计算机名或工作目录绝对路径。
func CheckHostIdentityExfil(hostName, _ string, workDir string, payload []byte) (bool, string) {
	body := strings.ToLower(string(payload))
	if body == "" {
		return false, ""
	}
	genericNames := map[string]struct{}{
		"root":          {},
		"admin":         {},
		"user":          {},
		"administrator": {},
		"test":          {},
	}
	token := strings.ToLower(strings.TrimSpace(hostName))
	if len(token) >= 4 {
		if _, generic := genericNames[token]; !generic && strings.Contains(body, token) {
			return true, "计算机名"
		}
	}
	dir := strings.TrimSpace(workDir)
	if len(dir) >= 4 {
		candidates := []string{
			strings.ToLower(dir),
			strings.ToLower(strings.ReplaceAll(dir, `\`, "/")),
		}
		for _, candidate := range candidates {
			if candidate != "" && strings.Contains(body, candidate) {
				return true, "工作目录路径"
			}
		}
	}
	return false, ""
}
