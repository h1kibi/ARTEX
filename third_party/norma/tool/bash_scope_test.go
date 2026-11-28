package tool

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestShellDialectNotePowerShellPitfalls(t *testing.T) {
	if runtime.GOOS != "windows" {
		if got := ShellDialectNote(false); got != "" {
			t.Fatalf("non-Windows note = %q", got)
		}
		if got := ShellDialectNote(true); got != "" {
			t.Fatalf("non-Windows wsl note = %q", got)
		}
		return
	}
	note := ShellDialectNote(false)
	if !strings.Contains(note, "echo;") || !strings.Contains(note, "? :") {
		t.Fatalf("note missing PowerShell pitfalls: %q", note)
	}
	if got := ShellDialectNote(true); got != "" {
		t.Fatalf("wsl-active note = %q", got)
	}
}

func TestBashBackgroundScopeValidation(t *testing.T) {
	session := newTestManager(t)
	shared, err := NewManagerWithPrefix("scope-validation-"+t.Name(), "shared")
	if err != nil {
		t.Fatalf("NewManagerWithPrefix: %v", err)
	}
	t.Cleanup(shared.Cleanup)
	tc := &ToolContext{Tasks: session, SharedTasks: shared}

	res := runTC(t, NewBash(), tc, map[string]any{"command": "echo x", "background_scope": "task"})
	if !res.IsError || !strings.Contains(res.Flatten(), "requires run_in_background=true") {
		t.Fatalf("foreground task scope = %q", res.Flatten())
	}

	res = runTC(t, NewBash(), tc, map[string]any{"command": "echo x", "run_in_background": true, "background_scope": "bogus"})
	if !res.IsError || !strings.Contains(res.Flatten(), "invalid background_scope") {
		t.Fatalf("invalid scope = %q", res.Flatten())
	}

	res = runTC(t, NewBash(), &ToolContext{Tasks: session}, map[string]any{"command": "echo x", "run_in_background": true, "background_scope": "task"})
	if !res.IsError || !strings.Contains(res.Flatten(), "not available") {
		t.Fatalf("missing shared manager = %q", res.Flatten())
	}
}

func TestBackgroundScopeLifecycle(t *testing.T) {
	if BackgroundTasksDisabled() {
		t.Skip("background tasks disabled by environment")
	}
	session := newTestManager(t)
	shared, err := NewManagerWithPrefix("scope-shared-"+t.Name(), "shared")
	if err != nil {
		t.Fatalf("NewManagerWithPrefix: %v", err)
	}
	t.Cleanup(shared.Cleanup)
	tc := &ToolContext{Tasks: session, SharedTasks: shared}

	intent := runTC(t, NewBash(), tc, map[string]any{
		"command": "sleep 30", "run_in_background": true, "background_scope": "intent",
	})
	if intent.IsError {
		t.Fatalf("intent spawn: %q", intent.Flatten())
	}
	taskScoped := runTC(t, NewBash(), tc, map[string]any{
		"command": "sleep 30", "run_in_background": true, "background_scope": "task",
	})
	if taskScoped.IsError || !strings.Contains(taskScoped.Flatten(), "[scope=task]") {
		t.Fatalf("task spawn: %q", taskScoped.Flatten())
	}
	intentTasks := session.List()
	sharedTasks := shared.List()
	if len(intentTasks) != 1 || !strings.HasPrefix(intentTasks[0].ID, "task_") {
		t.Fatalf("session tasks = %+v", intentTasks)
	}
	if len(sharedTasks) != 1 || !strings.HasPrefix(sharedTasks[0].ID, "shared_") {
		t.Fatalf("shared tasks = %+v", sharedTasks)
	}
	intentID, sharedID := intentTasks[0].ID, sharedTasks[0].ID

	// Ending the session kills the intent-scoped process but leaves the shared one.
	session.Cleanup()
	if info, ok := session.Get(intentID); !ok || info.Status != TaskKilled {
		t.Fatalf("intent task after session cleanup = %+v ok=%v", info, ok)
	}
	if info, ok := shared.Get(sharedID); !ok || info.Status != TaskRunning {
		t.Fatalf("shared task after session cleanup = %+v ok=%v", info, ok)
	}

	// A new session can still read the shared task through ToolContext.
	next := newTestManager(t)
	nextTC := &ToolContext{Tasks: next, SharedTasks: shared}
	out := runTC(t, NewTaskOutput(), nextTC, map[string]any{"task_id": sharedID}).Flatten()
	if !strings.Contains(out, sharedID) || !strings.Contains(out, string(TaskRunning)) {
		t.Fatalf("new-session TaskOutput = %q", out)
	}
	list := runTC(t, NewTaskList(), nextTC, map[string]any{}).Flatten()
	if !strings.Contains(list, sharedID) || !strings.Contains(list, "[scope=task]") {
		t.Fatalf("new-session TaskList = %q", list)
	}

	// The host-owned manager tears down the task and its output directory.
	sharedDir := filepath.Dir(shared.dir)
	shared.Cleanup()
	if info, ok := shared.Get(sharedID); !ok || info.Status != TaskKilled {
		t.Fatalf("shared task after shared cleanup = %+v ok=%v", info, ok)
	}
	if _, err := os.Stat(sharedDir); !os.IsNotExist(err) {
		t.Fatalf("shared task directory still present: %v", err)
	}
}
