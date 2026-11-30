package netprobe

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/internal/egress"
)

type testDriver struct {
	max    int
	delay  time.Duration
	active atomic.Int64
	peak   atomic.Int64
}

func (d *testDriver) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	current := d.active.Add(1)
	for {
		observed := d.peak.Load()
		if current <= observed || d.peak.CompareAndSwap(observed, current) {
			break
		}
	}
	defer d.active.Add(-1)
	if d.delay > 0 {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(d.delay):
		}
	}
	var dialer net.Dialer
	return dialer.DialContext(ctx, network, addr)
}

func (d *testDriver) MaxConcurrency() int { return d.max }

func TestMurmur3KnownVectors(t *testing.T) {
	if got := murmur3_32(nil, 0); got != 0 {
		t.Fatalf("empty hash = %d", got)
	}
	if got := int32(murmur3_32([]byte("foo"), 0)); got != -156908512 {
		t.Fatalf("foo hash = %d", got)
	}
	if got := int32(murmur3_32([]byte("hello"), 0)); got != 613153351 {
		t.Fatalf("hello hash = %d", got)
	}
}

func TestFaviconMMH3(t *testing.T) {
	first := FaviconMMH3([]byte("icon-bytes"))
	second := FaviconMMH3([]byte("icon-bytes"))
	if first == "" || first != second {
		t.Fatalf("favicon hash = %q / %q", first, second)
	}
	if FaviconMMH3([]byte("other")) == first {
		t.Fatal("different favicon bodies share a hash")
	}
}

func TestNetContext(t *testing.T) {
	info, err := NetContext("127.0.0.1:9")
	if err != nil {
		t.Fatalf("net context: %v", err)
	}
	if info.Hostname == "" || info.OS == "" {
		t.Fatalf("basic info = %+v", info)
	}
	if len(info.Interfaces) == 0 {
		t.Fatal("no interfaces enumerated")
	}
	if info.HostEnv != "host" && info.HostEnv != "container" {
		t.Fatalf("host env = %s", info.HostEnv)
	}
	foundLoopback := false
	for _, value := range info.Loopback {
		if value == "127.0.0.1" || value == "::1" {
			foundLoopback = true
		}
	}
	if !foundLoopback {
		t.Fatalf("loopback addresses = %v", info.Loopback)
	}
	if info.RouteSourceIP == "" {
		t.Fatalf("route source missing: %+v", info)
	}
}

func TestProbeTLSHTTPAndFavicon(t *testing.T) {
	favicon := []byte{0x00, 0x01, 0x02, 0x7f, 0x40}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/favicon.ico" {
			w.Header().Set("Content-Type", "image/x-icon")
			_, _ = w.Write(favicon)
			return
		}
		w.Header().Set("Server", "probe-test")
		_, _ = w.Write([]byte("<html><head><title>Probe &amp; Title</title></head><body>ok</body></html>"))
	}))
	defer server.Close()
	target, portText, _ := net.SplitHostPort(strings.TrimPrefix(server.URL, "https://"))
	port, _ := strconv.Atoi(portText)

	driver := &testDriver{max: 8}
	results, err := Probe(context.Background(), Request{
		Targets:   []string{target},
		Ports:     portText,
		TLS:       true,
		HTTPProbe: true,
		Timeout:   3 * time.Second,
		Driver:    driver,
		Guard:     egress.NewGuard(),
	})
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("results = %d", len(results))
	}
	result := results[0]
	if !result.Open || result.Port != port {
		t.Fatalf("open result = %+v", result)
	}
	if result.HTTPStatus != http.StatusOK {
		t.Fatalf("http status = %d error=%s", result.HTTPStatus, result.Error)
	}
	if result.HTTPTitle != "Probe & Title" {
		t.Fatalf("title = %q", result.HTTPTitle)
	}
	if result.Server != "probe-test" {
		t.Fatalf("server = %q", result.Server)
	}
	if result.TLSSubject == "" {
		t.Fatal("tls subject missing")
	}
	if len(result.TLSSANs) == 0 {
		t.Fatal("tls SAN list missing")
	}
	wantSANs := server.Certificate().DNSNames
	for _, want := range wantSANs {
		found := false
		for _, got := range result.TLSSANs {
			if got == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("SAN %q missing from %v", want, result.TLSSANs)
		}
	}
	if result.FaviconMMH3 != FaviconMMH3(favicon) {
		t.Fatalf("favicon hash = %q", result.FaviconMMH3)
	}
}

func TestProbeBanner(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		_, _ = conn.Write([]byte("SSH-2.0-TestBanner\r\n"))
		_ = conn.Close()
	}()
	_, portText, _ := net.SplitHostPort(listener.Addr().String())
	results, err := Probe(context.Background(), Request{
		Targets: []string{"127.0.0.1"},
		Ports:   portText,
		Timeout: 2 * time.Second,
		Driver:  &testDriver{max: 4},
		Guard:   egress.NewGuard(),
	})
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if !results[0].Open || !strings.Contains(results[0].Banner, "SSH-2.0-TestBanner") {
		t.Fatalf("banner = %q open=%v", results[0].Banner, results[0].Open)
	}
}

func TestProbeConcurrencyClamp(t *testing.T) {
	driver := &testDriver{max: 2, delay: 20 * time.Millisecond}
	results, err := Probe(context.Background(), Request{
		Targets:     []string{"127.0.0.1"},
		Ports:       "9100-9120",
		Concurrency: 64,
		Timeout:     500 * time.Millisecond,
		Driver:      driver,
		Guard:       egress.NewGuard(),
	})
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if len(results) != 21 {
		t.Fatalf("results = %d", len(results))
	}
	if driver.peak.Load() > 2 {
		t.Fatalf("observed concurrency %d exceeds driver cap", driver.peak.Load())
	}
	if driver.peak.Load() == 0 {
		t.Fatal("driver was never dialed")
	}
}

func TestProbeLimits(t *testing.T) {
	driver := &testDriver{max: 8}
	guard := egress.NewGuard()
	_, err := Probe(context.Background(), Request{
		Targets: []string{"127.0.0.1"},
		Ports:   "1-65",
		Driver:  driver,
		Guard:   guard,
	})
	if err == nil || !strings.Contains(err.Error(), "64") {
		t.Fatalf("private port cap error = %v", err)
	}

	var hosts []string
	for i := 1; i <= 200; i++ {
		hosts = append(hosts, fmt.Sprintf("192.0.2.%d", i))
	}
	_, err = Probe(context.Background(), Request{
		Targets: hosts,
		Ports:   "1-600",
		Driver:  driver,
		Guard:   guard,
	})
	if err == nil || !strings.Contains(err.Error(), "拨号次数") {
		t.Fatalf("dial budget error = %v", err)
	}

	results, err := Probe(context.Background(), Request{
		Targets: []string{"127.0.0.1"},
		Ports:   "1-3",
		Guard:   guard,
	})
	if err != nil {
		t.Fatalf("direct probe returned request error: %v", err)
	}
	if len(results) == 0 || !strings.Contains(results[0].Error, "出站检查拒绝") {
		t.Fatalf("direct loopback should be denied: %+v", results)
	}
}
