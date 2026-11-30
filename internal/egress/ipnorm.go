// Package egress 提供统一的出站目标保护、地址归一与认证请求限流。
package egress

import (
	"net"
	"net/url"
	"strconv"
	"strings"
)

var (
	privateCIDRs = mustCIDRs(
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"100.64.0.0/10",
		"fc00::/7",
	)
	metadataIPs = []net.IP{
		net.ParseIP("169.254.169.254"),
		net.ParseIP("100.100.100.200"),
		net.ParseIP("fd00:ec2::254"),
	}
)

func mustCIDRs(values ...string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(values))
	for _, value := range values {
		_, network, err := net.ParseCIDR(value)
		if err != nil {
			panic("egress: 内建网段格式错误: " + value)
		}
		out = append(out, network)
	}
	return out
}

// ExtractHostPort 从裸 IP、域名、host:port、[ipv6]、[ipv6]:port 或完整 URL 中
// 提取主机名与端口。URL 未写端口时按 http/https 补齐 80/443。
func ExtractHostPort(raw string) (host string, port int) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", 0
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return "", 0
		}
		host = trimHost(u.Hostname())
		if rawPort := u.Port(); rawPort != "" {
			port, _ = strconv.Atoi(rawPort)
		}
		if port == 0 {
			switch strings.ToLower(u.Scheme) {
			case "http":
				port = 80
			case "https":
				port = 443
			}
		}
		return host, port
	}
	if strings.HasPrefix(s, "[") {
		if h, p, err := net.SplitHostPort(s); err == nil {
			port, _ = strconv.Atoi(p)
			return trimHost(h), port
		}
		return trimHost(strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")), 0
	}
	if h, p, err := net.SplitHostPort(s); err == nil {
		port, _ = strconv.Atoi(p)
		return trimHost(h), port
	}
	if strings.Count(s, ":") == 1 {
		idx := strings.LastIndex(s, ":")
		if p, err := strconv.Atoi(s[idx+1:]); err == nil {
			return trimHost(s[:idx]), p
		}
	}
	return trimHost(s), 0
}

func trimHost(host string) string {
	host = strings.TrimSpace(host)
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	host = strings.TrimSuffix(host, ".")
	return strings.ToLower(host)
}

// NormalizeIP 把标准 IPv4/IPv6、IPv4-mapped IPv6 以及 inet_aton 变体归一为规范地址。
// 识别失败时返回 nil, false。
func NormalizeIP(rawHost string) (net.IP, bool) {
	host := trimHost(rawHost)
	if host == "" {
		return nil, false
	}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4, true
		}
		return ip, true
	}
	value, ok := parseInetAton(host)
	if !ok {
		return nil, false
	}
	ip := make(net.IP, net.IPv4len)
	ip[0] = byte(value >> 24)
	ip[1] = byte(value >> 16)
	ip[2] = byte(value >> 8)
	ip[3] = byte(value)
	return ip, true
}

// parseInetAton 解析 1 至 4 段数值地址，支持十进制、八进制与十六进制写法。
func parseInetAton(host string) (uint32, bool) {
	parts := strings.Split(host, ".")
	if len(parts) == 0 || len(parts) > 4 {
		return 0, false
	}
	values := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" || strings.Contains(part, "_") {
			return 0, false
		}
		value, err := strconv.ParseUint(part, 0, 32)
		if err != nil {
			return 0, false
		}
		if strings.HasPrefix(strings.ToLower(part), "0b") {
			return 0, false
		}
		values[i] = value
	}
	var total uint64
	for i := range len(values) - 1 {
		if values[i] > 0xff {
			return 0, false
		}
		total |= values[i] << (8 * (3 - i))
	}
	lastBits := 8 * (5 - len(values))
	lastLimit := uint64(1)<<lastBits - 1
	if values[len(values)-1] > lastLimit {
		return 0, false
	}
	total |= values[len(values)-1]
	if total > 0xffffffff {
		return 0, false
	}
	return uint32(total), true
}

// IsPrivateOrSharedIP 判断地址是否属于私有网段或运营商共享地址段。
func IsPrivateOrSharedIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	for _, network := range privateCIDRs {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

// IsCloudMetadataIP 判断地址是否为常见云平台的元数据服务地址。
func IsCloudMetadataIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	for _, candidate := range metadataIPs {
		if candidate != nil && candidate.Equal(ip) {
			return true
		}
	}
	return false
}

// IsLoopbackOrLinkLocal 判断地址是否为回环、链路本地或未指定地址。
func IsLoopbackOrLinkLocal(ip net.IP) bool {
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()
}
