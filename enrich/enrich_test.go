package enrich

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Construction must be inert: a deployment that never passively enriches must
// not carry a resolver or worker goroutines. The first job starts the pool, the
// job is consumed, and Close stays idempotent with no goroutine left behind.
func TestNewIsLazyAndCloseIdempotent(t *testing.T) {
	e := New(nil, nil, 3)
	if e == nil {
		t.Fatal("nil engine")
	}
	if e.resolv != nil {
		t.Fatal("New initialized the DNS resolver before any job")
	}

	e.ResolveDomain(1, "invalid.invalid")
	key := string(rune(jobDNS)) + ":1"
	deadline := time.Now().Add(15 * time.Second)
	for {
		if _, ok := e.cool.Load(key); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("enqueued job was never consumed after lazy start")
		}
		time.Sleep(10 * time.Millisecond)
	}

	e.Close()
	e.Close() // idempotent
	// A job arriving after Close must be dropped without blocking or panicking.
	e.ResolveDomain(2, "invalid.invalid")
}

// The HTTP probe must respect the global asset intercept rules: a blocked target
// receives no packet and writes no asset row.
func TestDoHTTPHonorsAssetInterceptRules(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v)", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write([]byte("<title>must not be reached</title>"))
	}))
	defer srv.Close()
	// 用本次测试独有的完整 URL 作为拦截规则，避免与其他包并行测试的 127.0.0.1
	// 目标互相干扰。
	target := srv.URL + "/enrich-gate-probe"
	rule, err := d.CreateAssetInterceptRule("exact_url", target, "enrich gate test", true)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteAssetInterceptRule(rule.ID)
	defer d.Exec(`DELETE FROM assets WHERE type='service' AND url=$1`, target)

	e := New(d.Assets(), nil, 1)
	defer e.Close()
	e.doHTTP(0, target)
	if hits != 0 {
		t.Fatalf("blocked target received %d requests, want 0", hits)
	}
	var services int
	if err := d.QueryRow(`SELECT COUNT(*) FROM assets WHERE type='service' AND url=$1`, target).Scan(&services); err != nil {
		t.Fatal(err)
	}
	if services != 0 {
		t.Fatalf("blocked target registered %d service assets, want 0", services)
	}
}
