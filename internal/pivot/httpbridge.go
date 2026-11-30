package pivot

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed assets/bridge.php assets/bridge.jsp assets/bridge.aspx assets/bridge.js assets/bridge.py
var bridgeAssets embed.FS

const (
	BridgeModeFull    = "full"
	BridgeModeHalf    = "half"
	BridgeModeClassic = "classic"

	bridgeHeaderTTL = 5 * time.Minute
)

var bridgeExtensions = map[string]string{
	"php":    ".php",
	"jsp":    ".jsp",
	"aspx":   ".aspx",
	"node":   ".js",
	"python": ".py",
}

var bridgeAssetFiles = map[string]string{
	"php":    "assets/bridge.php",
	"jsp":    "assets/bridge.jsp",
	"aspx":   "assets/bridge.aspx",
	"node":   "assets/bridge.js",
	"python": "assets/bridge.py",
}

// BridgeOptions 描述模板生成参数。
type BridgeOptions struct {
	Lang       string
	Mode       string
	Token      string
	Expires    time.Time
	URLPath    string
	HeaderName string
}

// Bridge 是生成后的模板内容与部署参数。
type Bridge struct {
	Lang       string    `json:"lang"`
	Mode       string    `json:"mode"`
	Token      string    `json:"token"`
	HeaderName string    `json:"header_name"`
	FileName   string    `json:"file_name"`
	Path       string    `json:"path"`
	ExpiresAt  time.Time `json:"expires_at"`
	Content    []byte    `json:"-"`
}

// GenerateBridge 渲染指定语言的桥接模板。
func GenerateBridge(opts BridgeOptions) (Bridge, error) {
	lang := strings.ToLower(strings.TrimSpace(opts.Lang))
	asset, ok := bridgeAssetFiles[lang]
	if !ok {
		return Bridge{}, fmt.Errorf("不支持的桥接语言：%s", opts.Lang)
	}
	mode := strings.ToLower(strings.TrimSpace(opts.Mode))
	if mode == "" {
		mode = BridgeModeHalf
	}
	switch mode {
	case BridgeModeFull, BridgeModeHalf, BridgeModeClassic:
	default:
		return Bridge{}, fmt.Errorf("不支持的桥接模式：%s", opts.Mode)
	}
	token := strings.TrimSpace(opts.Token)
	if token == "" {
		generated, err := randomToken(24)
		if err != nil {
			return Bridge{}, err
		}
		token = generated
	}
	header := strings.TrimSpace(opts.HeaderName)
	if header == "" {
		header = BridgeHeaderName(token)
	}
	expires := opts.Expires
	if expires.IsZero() {
		expires = time.Now().Add(24 * time.Hour)
	}
	if !expires.After(time.Now()) {
		return Bridge{}, errors.New("桥接模板到期时间必须晚于当前时间")
	}
	raw, err := bridgeAssets.ReadFile(asset)
	if err != nil {
		return Bridge{}, fmt.Errorf("读取桥接模板失败：%w", err)
	}
	content := string(raw)
	content = strings.ReplaceAll(content, "__BRIDGE_TOKEN__", token)
	content = strings.ReplaceAll(content, "__BRIDGE_HEADER__", header)
	content = strings.ReplaceAll(content, "__BRIDGE_EXPIRY__", strconv.FormatInt(expires.Unix(), 10))
	content = strings.ReplaceAll(content, "__BRIDGE_MODE__", mode)

	suffix, err := randomToken(6)
	if err != nil {
		return Bridge{}, err
	}
	fileName := "c" + strings.ReplaceAll(suffix, "-", "") + bridgeExtensions[lang]
	path := strings.TrimSpace(opts.URLPath)
	if path == "" {
		path = fileName
	}
	return Bridge{
		Lang:       lang,
		Mode:       mode,
		Token:      token,
		HeaderName: header,
		FileName:   fileName,
		Path:       path,
		ExpiresAt:  expires,
		Content:    []byte(content),
	}, nil
}

// BridgeHeaderName 由令牌派生稳定的普通请求头名称。
func BridgeHeaderName(token string) string {
	sum := sha256.Sum256([]byte("bridge-header|" + token))
	return "X-" + hex.EncodeToString(sum[:])[:10]
}

// SignBridgeRequest 生成发送给桥接模板的认证头内容。
func SignBridgeRequest(token string, expiry time.Time, action, target string) string {
	target64 := base64.RawURLEncoding.EncodeToString([]byte(target))
	message := strconv.FormatInt(expiry.Unix(), 10) + "." + action + "." + target64
	mac := hmac.New(sha256.New, []byte(token))
	mac.Write([]byte(message))
	return message + "." + hex.EncodeToString(mac.Sum(nil))
}

// VerifyBridgeRequest 校验认证头内容，模板与测试共用同一规则。
func VerifyBridgeRequest(token, value string, now time.Time) (action, target string, err error) {
	parts := strings.Split(value, ".")
	if len(parts) != 4 {
		return "", "", errors.New("桥接认证头格式错误")
	}
	expiry, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return "", "", errors.New("桥接认证头到期时间格式错误")
	}
	if expiry < now.Unix() {
		return "", "", errors.New("桥接认证头已过期")
	}
	message := parts[0] + "." + parts[1] + "." + parts[2]
	mac := hmac.New(sha256.New, []byte(token))
	mac.Write([]byte(message))
	expected := hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(expected), []byte(parts[3])) {
		return "", "", errors.New("桥接认证签名不匹配")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "", "", errors.New("桥接目标编码错误")
	}
	return parts[1], string(decoded), nil
}

type httpBridgeDriver struct {
	url    string
	token  string
	header string
	lang   string
	mode   string
	max    int
	parent *Session
	client *http.Client
	close  sync.Once
	mu     sync.Mutex
	active map[net.Conn]struct{}
}

func newHTTPBridgeDriver(ctx context.Context, spec Spec, parent *Session) (*httpBridgeDriver, error) {
	parsed, err := url.Parse(strings.TrimSpace(spec.BridgeURL))
	if err != nil {
		return nil, fmt.Errorf("桥接地址无效：%w", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, errors.New("桥接地址必须使用 http 或 https")
	}
	lang := strings.ToLower(strings.TrimSpace(spec.BridgeLang))
	if lang == "" {
		lang = "php"
	}
	if _, ok := bridgeAssetFiles[lang]; !ok {
		return nil, fmt.Errorf("不支持的桥接语言：%s", spec.BridgeLang)
	}
	token := strings.TrimSpace(spec.BridgeToken)
	if token == "" {
		return nil, errors.New("桥接令牌不能为空")
	}
	max := 16
	if lang == "php" {
		max = 2
	}
	d := &httpBridgeDriver{
		url:    spec.BridgeURL,
		token:  token,
		header: BridgeHeaderName(token),
		lang:   lang,
		mode:   BridgeModeHalf,
		max:    max,
		parent: parent,
		active: make(map[net.Conn]struct{}),
	}
	transport := &http.Transport{
		Proxy:                 nil,
		DisableCompression:    true,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
		DialContext:           d.dialUnderlying,
	}
	d.client = &http.Client{Transport: transport}
	return d, nil
}

func (d *httpBridgeDriver) dialUnderlying(ctx context.Context, network, addr string) (net.Conn, error) {
	if d.parent != nil && d.parent.Driver() != nil {
		return d.parent.Driver().DialContext(ctx, network, addr)
	}
	var dialer net.Dialer
	return dialer.DialContext(ctx, network, addr)
}

func (d *httpBridgeDriver) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	parsed, err := url.Parse(d.url)
	if err != nil {
		return nil, fmt.Errorf("桥接地址无效：%w", err)
	}
	host := parsed.Host
	if parsed.Port() == "" {
		if parsed.Scheme == "https" {
			host = net.JoinHostPort(parsed.Hostname(), "443")
		} else {
			host = net.JoinHostPort(parsed.Hostname(), "80")
		}
	}
	dialCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	raw, err := d.dialUnderlying(dialCtx, "tcp", host)
	if err != nil {
		return nil, fmt.Errorf("连接桥接端点失败：%w", err)
	}
	conn := raw
	if parsed.Scheme == "https" {
		tlsConn := tls.Client(raw, &tls.Config{ServerName: parsed.Hostname()})
		if err := tlsConn.HandshakeContext(dialCtx); err != nil {
			_ = raw.Close()
			return nil, fmt.Errorf("桥接端点 TLS 握手失败：%w", err)
		}
		conn = tlsConn
	}
	expiry := time.Now().Add(bridgeHeaderTTL)
	requestURI := parsed.RequestURI()
	if requestURI == "" {
		requestURI = "/"
	}
	header := "POST " + requestURI + " HTTP/1.1\r\n" +
		"Host: " + parsed.Host + "\r\n" +
		d.header + ": " + SignBridgeRequest(d.token, expiry, "connect", addr) + "\r\n" +
		"Content-Type: application/octet-stream\r\n" +
		"Transfer-Encoding: chunked\r\n" +
		"Cache-Control: no-store\r\n" +
		"Connection: close\r\n\r\n"
	if _, err := io.WriteString(conn, header); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("写入桥接请求失败：%w", err)
	}
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodPost})
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("读取桥接响应失败：%w", err)
	}
	if response.StatusCode != http.StatusOK {
		_ = response.Body.Close()
		_ = conn.Close()
		switch response.StatusCode {
		case http.StatusNotFound:
			return nil, errors.New("桥接端点拒绝认证或模板已过期")
		case http.StatusBadGateway:
			return nil, &connectionRefusedError{err: fmt.Errorf("桥接目标拒绝连接")}
		default:
			return nil, fmt.Errorf("桥接端点返回状态 %d", response.StatusCode)
		}
	}
	tunnel := &bridgeConn{raw: conn, body: response.Body}
	if host, portText, splitErr := net.SplitHostPort(addr); splitErr == nil {
		port, _ := strconv.Atoi(portText)
		tunnel.remote = &net.TCPAddr{IP: net.ParseIP(host), Port: port}
	}
	d.mu.Lock()
	d.active[tunnel] = struct{}{}
	d.mu.Unlock()
	tunnel.onClose = func() {
		d.mu.Lock()
		delete(d.active, tunnel)
		d.mu.Unlock()
	}
	return tunnel, nil
}

func (d *httpBridgeDriver) Healthy(ctx context.Context) error {
	expiry := time.Now().Add(bridgeHeaderTTL)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, d.url, strings.NewReader(""))
	if err != nil {
		return err
	}
	request.Header.Set(d.header, SignBridgeRequest(d.token, expiry, "ping", ""))
	response, err := d.client.Do(request)
	if err != nil {
		return fmt.Errorf("桥接健康检查失败：%w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("桥接健康检查返回状态 %d", response.StatusCode)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64))
	return nil
}

func (d *httpBridgeDriver) MaxConcurrency() int { return d.max }

func (d *httpBridgeDriver) Close() error {
	var err error
	d.close.Do(func() {
		d.mu.Lock()
		conns := make([]net.Conn, 0, len(d.active))
		for conn := range d.active {
			conns = append(conns, conn)
		}
		d.active = make(map[net.Conn]struct{})
		d.mu.Unlock()
		for _, conn := range conns {
			_ = conn.Close()
		}
		if transport, ok := d.client.Transport.(*http.Transport); ok {
			transport.CloseIdleConnections()
		}
	})
	return err
}

// ProbeBatch 使用模板的 PROBE_BATCH 动作一次检查最多 32 个端口。
func (d *httpBridgeDriver) ProbeBatch(ctx context.Context, host string, ports []int) ([]int, error) {
	if len(ports) > 32 {
		ports = ports[:32]
	}
	values := make([]string, 0, len(ports))
	for _, port := range ports {
		if port > 0 && port < 65536 {
			values = append(values, strconv.Itoa(port))
		}
	}
	expiry := time.Now().Add(bridgeHeaderTTL)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, d.url, strings.NewReader(strings.Join(values, ",")))
	if err != nil {
		return nil, err
	}
	request.Header.Set(d.header, SignBridgeRequest(d.token, expiry, "probe", host))
	response, err := d.client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("桥接批量探测失败：%w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("桥接批量探测返回状态 %d", response.StatusCode)
	}
	var open []int
	if err := json.NewDecoder(io.LimitReader(response.Body, 4096)).Decode(&open); err != nil {
		return nil, fmt.Errorf("桥接批量探测响应解析失败：%w", err)
	}
	return open, nil
}

type bridgeConn struct {
	raw       net.Conn
	body      io.ReadCloser
	writeMu   sync.Mutex
	closeOnce sync.Once
	writeDone bool
	local     net.Addr
	remote    net.Addr
	onClose   func()
}

func (c *bridgeConn) Read(p []byte) (int, error) { return c.body.Read(p) }

func (c *bridgeConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeDone {
		return 0, io.ErrClosedPipe
	}
	if len(p) == 0 {
		return 0, nil
	}
	if _, err := fmt.Fprintf(c.raw, "%x\r\n", len(p)); err != nil {
		return 0, err
	}
	if _, err := c.raw.Write(p); err != nil {
		return 0, err
	}
	if _, err := io.WriteString(c.raw, "\r\n"); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *bridgeConn) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeDone {
		return nil
	}
	c.writeDone = true
	_, err := io.WriteString(c.raw, "0\r\n\r\n")
	return err
}

func (c *bridgeConn) Close() error {
	c.closeOnce.Do(func() {
		_ = c.CloseWrite()
		_ = c.body.Close()
		_ = c.raw.Close()
		if c.onClose != nil {
			c.onClose()
		}
	})
	return nil
}

func (c *bridgeConn) LocalAddr() net.Addr {
	if c.local != nil {
		return c.local
	}
	return &net.TCPAddr{}
}

func (c *bridgeConn) RemoteAddr() net.Addr {
	if c.remote != nil {
		return c.remote
	}
	return &net.TCPAddr{}
}

func (c *bridgeConn) SetDeadline(t time.Time) error      { return c.raw.SetDeadline(t) }
func (c *bridgeConn) SetReadDeadline(t time.Time) error  { return c.raw.SetReadDeadline(t) }
func (c *bridgeConn) SetWriteDeadline(t time.Time) error { return c.raw.SetWriteDeadline(t) }

var _ net.Conn = (*bridgeConn)(nil)
