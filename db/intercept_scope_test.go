package db

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestInterceptRuleToolScopeRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	rule, err := d.CreateInterceptRuleWithScope("scope test", "tool_input", "string", "needle",
		"deny", "blocked", 10, true, false, 60, "deny", []string{"Bash", "shell_open"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteInterceptRule(rule.ID)
	if !reflect.DeepEqual(rule.ToolScope, []string{"Bash", "shell_open"}) {
		t.Fatalf("created scope = %v", rule.ToolScope)
	}

	updated, err := d.UpdateInterceptRuleWithScope(rule.ID, rule.Name, rule.MatchTarget, rule.MatchType,
		rule.Pattern, rule.Action, rule.Message, rule.Priority, rule.Enabled,
		rule.TimeoutEnabled, rule.TimeoutSeconds, rule.TimeoutAction, []string{"Write"})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(updated.ToolScope, []string{"Write"}) {
		t.Fatalf("updated scope = %v", updated.ToolScope)
	}

	// The compatibility update without a scope keeps the stored value.
	kept, err := d.UpdateInterceptRule(rule.ID, rule.Name, rule.MatchTarget, rule.MatchType,
		rule.Pattern, rule.Action, rule.Message, rule.Priority, rule.Enabled,
		rule.TimeoutEnabled, rule.TimeoutSeconds, rule.TimeoutAction)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(kept.ToolScope, []string{"Write"}) {
		t.Fatalf("compatibility update changed scope to %v", kept.ToolScope)
	}

	list, err := d.ListInterceptRules()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, item := range list {
		if item.ID == rule.ID {
			found = true
			if !reflect.DeepEqual(item.ToolScope, []string{"Write"}) {
				t.Fatalf("listed scope = %v", item.ToolScope)
			}
		}
	}
	if !found {
		t.Fatal("created rule missing from ListInterceptRules")
	}
}

func TestLastToolResultActivityPrefersSuccess(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	task, err := d.CreateTask("activity preference", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	es := d.Exploration(task.ExplorationID)
	intentID, err := es.AddIntent(map[string]any{"text": "check"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	failedID, err := es.AppendActivity(Activity{NodeID: &intentID, Worker: "w", Kind: "tool_result", Tool: "Bash", Summary: "failed", IsError: true})
	if err != nil {
		t.Fatal(err)
	}
	okID, err := es.AppendActivity(Activity{NodeID: &intentID, Worker: "w", Kind: "tool_result", Tool: "Bash", Summary: "ok"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := es.LastToolResultActivity(intentID)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.ID != okID {
		t.Fatalf("preferred activity = %+v, want success id %d (failed id %d)", got, okID, failedID)
	}

	// With only failed steps the newest one is still returned.
	secondIntent, err := es.AddIntent(map[string]any{"text": "check2"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	onlyFailed, err := es.AppendActivity(Activity{NodeID: &secondIntent, Worker: "w", Kind: "tool_result", Tool: "Bash", Summary: "failed2", IsError: true})
	if err != nil {
		t.Fatal(err)
	}
	got, err = es.LastToolResultActivity(secondIntent)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.ID != onlyFailed || !got.IsError {
		t.Fatalf("failed-only activity = %+v", got)
	}
}

func TestTaskFinishReasonRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	task, err := d.CreateTask("finish reason", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	if task.FinishReason != "" {
		t.Fatalf("new task finish reason = %q", task.FinishReason)
	}
	if err := d.SetStatusWithReason(task.ID, "timeout", "timeout"); err != nil {
		t.Fatal(err)
	}
	loaded, err := d.GetTask(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.FinishReason != "timeout" || loaded.Status != "timeout" || loaded.CompletedAt == nil {
		t.Fatalf("loaded task = status %q reason %q completed %v", loaded.Status, loaded.FinishReason, loaded.CompletedAt)
	}
}

func TestSetFindingTriageResultMirrorsNode(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	task, err := d.CreateTask("triage result", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	es := d.Exploration(task.ExplorationID)
	nodeID, err := es.AddNode(KindFinding, map[string]any{"triage_state": "verifying"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	findingID, err := d.AddFinding(task.ID, nodeID, "IDOR", "object access", "high", "summary", "poc", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE findings SET triage_state='verifying', evidence_version=7 WHERE id=$1`, findingID); err != nil {
		t.Fatal(err)
	}
	refs := []string{"traffic:42", "activity:9"}
	applied, err := d.SetFindingTriageResultIfVersion(findingID, 7, "confirmed", refs, "响应体包含订单号")
	if err != nil {
		t.Fatal(err)
	}
	if !applied {
		t.Fatal("verdict was not applied")
	}
	finding, err := d.GetFinding(findingID)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(finding.TriageRefs, refs) || finding.TriageReason != "响应体包含订单号" {
		t.Fatalf("finding triage result = %v / %q", finding.TriageRefs, finding.TriageReason)
	}
	node, err := es.GetNode(nodeID)
	if err != nil {
		t.Fatal(err)
	}
	var payload struct {
		TriageState  string   `json:"triage_state"`
		TriageRefs   []string `json:"triage_refs"`
		TriageReason string   `json:"triage_reason"`
	}
	if err := json.Unmarshal(node.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.TriageState != "confirmed" || !reflect.DeepEqual(payload.TriageRefs, refs) || payload.TriageReason != "响应体包含订单号" {
		t.Fatalf("node mirror = %+v", payload)
	}
}
