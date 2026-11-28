package harness

import (
	"context"
	"encoding/json"
	"iter"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
)

// captureModel records every request message array while replaying preset turns.
type captureModel struct {
	turns    [][]llm.StreamEvent
	calls    int
	requests [][]llm.Message
}

func (m *captureModel) call(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	m.requests = append(m.requests, append([]llm.Message(nil), req.Messages...))
	evs := m.turns[m.calls]
	m.calls++
	return func(yield func(llm.StreamEvent, error) bool) {
		for _, ev := range evs {
			if !yield(ev, nil) {
				return
			}
		}
	}
}

// oneShotDrain returns the queued messages on the first call only.
func oneShotDrain(msgs ...string) func() []string {
	consumed := false
	return func() []string {
		if consumed {
			return nil
		}
		consumed = true
		return msgs
	}
}

func extraTool() tool.CoreTool {
	allow := func(context.Context, json.RawMessage, permission.Context) permission.Decision {
		return permission.Allowed()
	}
	return tool.Build(tool.Spec{
		Name:        "Injected",
		Schema:      map[string]any{"type": "object", "properties": map[string]any{}},
		Permissions: allow,
		Run: func(context.Context, json.RawMessage, *tool.ToolContext) (tool.Result, error) {
			return tool.Result{
				Content: []llm.ContentBlock{llm.TextBlock("tool-out")},
				Extra:   []llm.Message{llm.UserText("extra-guidance")},
			}, nil
		},
	})
}

func assertToolBoundaryOrder(t *testing.T, term *Terminal, requests [][]llm.Message) {
	t.Helper()
	if term.Reason != ReasonCompleted {
		t.Fatalf("terminal=%+v", term)
	}
	if len(requests) < 2 {
		t.Fatalf("requests=%d", len(requests))
	}
	req := requests[1]
	n := len(req)
	if n < 3 {
		t.Fatalf("second request messages=%d %+v", n, req)
	}
	res := req[n-3].Content[0]
	if res.Type != llm.BlockToolResult || res.ToolUseID != "c1" || !strings.Contains(res.Content[0].Text, "tool-out") {
		t.Fatalf("expected tool_result first, got %+v", res)
	}
	if req[n-2].Text() != "extra-guidance" || req[n-1].Text() != "steer-reminder" {
		t.Fatalf("order = extra:%q steer:%q", req[n-2].Text(), req[n-1].Text())
	}
}

func TestSteerInjectedAfterToolResultViaDrainPending(t *testing.T) {
	m := &captureModel{turns: [][]llm.StreamEvent{
		toolTurn("c1", "Injected", `{}`),
		textTurn("done"),
	}}
	in := QueryInput{
		Messages:       []llm.Message{llm.UserText("go")},
		Tools:          tool.NewRegistry(extraTool()),
		PermissionMode: permission.ModeBypass,
		DrainPending:   oneShotDrain("steer-reminder"),
	}
	term := drain(t, in, QueryDeps{CallModel: m.call})
	assertToolBoundaryOrder(t, term, m.requests)
	if m.calls != 2 {
		t.Fatalf("calls=%d", m.calls)
	}
	if n := strings.Count(term.Messages[len(term.Messages)-2].Text(), "steer-reminder"); n != 1 {
		t.Fatalf("steer message injected %d times", n)
	}
}

type drainHooks struct {
	msgs   []string
	drains int
}

func (h *drainHooks) PreToolUse(context.Context, string, []byte) (bool, string, []byte) {
	return false, "", nil
}
func (h *drainHooks) PostToolUse(context.Context, string, []byte, []byte, bool) {}
func (h *drainHooks) Stop(context.Context, []llm.Message) (bool, []string, string) {
	return false, nil, ""
}
func (h *drainHooks) DrainTurnMessages(context.Context) []string {
	h.drains++
	if h.drains > 1 {
		return nil
	}
	return h.msgs
}

func TestSteerInjectedAfterToolResultViaHook(t *testing.T) {
	hooks := &drainHooks{msgs: []string{"steer-reminder"}}
	m := &captureModel{turns: [][]llm.StreamEvent{
		toolTurn("c1", "Injected", `{}`),
		textTurn("done"),
	}}
	in := QueryInput{
		Messages:       []llm.Message{llm.UserText("go")},
		Tools:          tool.NewRegistry(extraTool()),
		PermissionMode: permission.ModeBypass,
		Hooks:          hooks,
	}
	term := drain(t, in, QueryDeps{CallModel: m.call})
	assertToolBoundaryOrder(t, term, m.requests)
	if n := strings.Count(term.Messages[len(term.Messages)-2].Text(), "steer-reminder"); n != 1 {
		t.Fatalf("steer message injected %d times", n)
	}
}

func TestPendingMessageContinuesToolFreeTurn(t *testing.T) {
	m := &captureModel{turns: [][]llm.StreamEvent{
		textTurn("first"),
		textTurn("done"),
	}}
	in := QueryInput{
		Messages:       []llm.Message{llm.UserText("go")},
		Tools:          tool.NewRegistry(),
		PermissionMode: permission.ModeBypass,
		DrainPending:   oneShotDrain("steer-reminder"),
	}
	term := drain(t, in, QueryDeps{CallModel: m.call})
	if term.Reason != ReasonCompleted || term.Text != "done" {
		t.Fatalf("terminal=%+v", term)
	}
	if m.calls != 2 {
		t.Fatalf("expected an extra turn after the reminder, calls=%d", m.calls)
	}
	if n := strings.Count(term.Messages[len(term.Messages)-2].Text(), "steer-reminder"); n != 1 {
		t.Fatalf("reminder injected %d times", n)
	}
	// The second request must see the reminder before producing "done".
	second := m.requests[1]
	if len(second) < 2 || second[len(second)-1].Text() != "steer-reminder" {
		t.Fatalf("second request did not end with the reminder: %+v", second)
	}
}

// A background command owned by QueryInput.SharedTasks must surface its
// completion notification at the next turn boundary, even when no Session-level
// task manager exists.
func TestSharedTasksNotificationInjectedAtTurnBoundary(t *testing.T) {
	shared, err := tool.NewManagerInDir(t.TempDir(), "shared")
	if err != nil {
		t.Fatal(err)
	}
	defer shared.Cleanup()
	task, err := shared.Spawn(tool.SpawnSpec{Command: "echo shared-task-done"})
	if err != nil {
		t.Fatal(err)
	}
	shared.Background(task.ID)
	deadline := time.Now().Add(10 * time.Second)
	for {
		info, ok := shared.Get(task.ID)
		if ok && info.Status.Terminal() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("shared background task %s did not finish", task.ID)
		}
		time.Sleep(20 * time.Millisecond)
	}

	m := &captureModel{turns: [][]llm.StreamEvent{
		textTurn("first"),
		textTurn("done"),
	}}
	in := QueryInput{
		Messages:       []llm.Message{llm.UserText("go")},
		Tools:          tool.NewRegistry(),
		PermissionMode: permission.ModeBypass,
		SharedTasks:    shared,
	}
	term := drain(t, in, QueryDeps{CallModel: m.call})
	if term.Reason != ReasonCompleted {
		t.Fatalf("terminal=%+v", term)
	}
	if len(m.requests) < 2 {
		t.Fatalf("requests=%d, want a second turn after the notification", len(m.requests))
	}
	found := false
	for _, msg := range m.requests[1] {
		if strings.Contains(msg.Text(), "<task-notification>") && strings.Contains(msg.Text(), task.ID) {
			found = true
		}
	}
	if !found {
		t.Fatalf("second request did not receive the shared-task notification: %+v", m.requests[1])
	}
	if leftover := shared.DrainNotifications(); len(leftover) != 0 {
		t.Fatalf("shared-task notification was not drained: %+v", leftover)
	}
}
