package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestWorkerToolBM25PureWebDefersIntranetTools(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	tools := append(ts.WorkerTools(), defaultToolsExcept("MultiEdit", "Glob", "Grep")...)
	intent := &db.Node{
		ID:      101,
		Kind:    db.KindIntent,
		Payload: json.RawMessage(`{"summary":"检查评论区反射型 XSS"}`),
	}

	def := applyWorkerToolBM25(intent, tools, DeferredInfo{})
	deferredSet := map[string]bool{}
	for _, name := range def.Deferred {
		deferredSet[name] = true
	}
	globalSet := map[string]bool{}
	for _, name := range def.GlobalNames {
		globalSet[name] = true
	}

	for _, wantDeferred := range []string{"db_inspect", "ssh_exec", "pivot_open", "listener_start"} {
		if !deferredSet[wantDeferred] {
			t.Errorf("%s should be deferred for pure Web XSS intent, got Deferred=%v", wantDeferred, def.Deferred)
		}
		if !globalSet[wantDeferred] {
			t.Errorf("%s should be listed in GlobalNames, got GlobalNames=%v", wantDeferred, def.GlobalNames)
		}
		if def.Unlock == nil || !def.Unlock.Has(wantDeferred) {
			t.Errorf("%s should be unlocked for ExecuteExtraTool", wantDeferred)
		}
	}

	for _, wantActive := range []string{"http_request", "python_exec", "record_fact", "Bash", "Read"} {
		if deferredSet[wantActive] {
			t.Errorf("core tool %s must remain active, got Deferred=%v", wantActive, def.Deferred)
		}
	}
}

func TestWorkerToolBM25IntranetIntentKeepsMatchedAndFamilyTools(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	tools := append(ts.WorkerTools(), defaultToolsExcept("MultiEdit", "Glob", "Grep")...)
	intent := &db.Node{
		ID:      102,
		Kind:    db.KindIntent,
		Payload: json.RawMessage(`{"summary":"经 SSH 跳板连接内网 MySQL 数据库检查凭据"}`),
	}

	def := applyWorkerToolBM25(intent, tools, DeferredInfo{})
	deferredSet := map[string]bool{}
	for _, name := range def.Deferred {
		deferredSet[name] = true
	}

	for _, wantActive := range []string{
		"pivot_open",
		"pivot_env",
		"ssh_exec",
		"db_inspect",
		"credential_list",
		"session_login",
	} {
		if deferredSet[wantActive] {
			t.Errorf("%s should stay active for intranet SSH/MySQL/credential intent, got Deferred=%v", wantActive, def.Deferred)
		}
	}
}

func TestExtractIntentQueryTextIgnoresUntrustedKeys(t *testing.T) {
	intent := &db.Node{
		ID:   103,
		Kind: db.KindIntent,
		Payload: json.RawMessage(`{
			"summary": "验证首页搜索参数",
			"objective": "确认是否存在模板注入",
			"http_body": "ssh_exec db_inspect pivot_open mysql",
			"response": "listener_start credential_list",
			"activities": "redis postgres"
		}`),
	}

	got := extractIntentQueryText(intent)
	if !strings.Contains(got, "验证首页搜索参数") || !strings.Contains(got, "确认是否存在模板注入") {
		t.Fatalf("expected summary and objective in query text, got %q", got)
	}
	for _, forbidden := range []string{"ssh_exec", "db_inspect", "pivot_open", "listener_start", "credential_list", "redis"} {
		if strings.Contains(got, forbidden) {
			t.Fatalf("extractIntentQueryText leaked untrusted payload content %q in %q", forbidden, got)
		}
	}
	if extractIntentQueryText(nil) != "" {
		t.Fatal("nil intent should produce empty query text")
	}
}
