package server

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

// startTaskScopeProcess launches a long-running Bash command with
// background_scope="task" through the real Bash tool and returns its snapshot.
func startTaskScopeProcess(t *testing.T, workingDir string, shared, session *actool.Manager) actool.TaskInfo {
	t.Helper()
	tc := &actool.ToolContext{Tasks: session, SharedTasks: shared, WorkingDir: workingDir}
	res, err := actool.NewBash().Call(context.Background(),
		json.RawMessage(`{"command":"sleep 30","run_in_background":true,"background_scope":"task"}`), tc)
	if err != nil {
		t.Fatalf("Bash call failed: %v", err)
	}
	list := shared.List()
	if len(list) != 1 {
		t.Fatalf("expected one task-scoped process, got %d: result=%+v", len(list), res)
	}
	if list[0].Status != actool.TaskRunning {
		t.Fatalf("task-scoped process status = %s, want %s", list[0].Status, actool.TaskRunning)
	}
	return list[0]
}

func waitTerminalTask(t *testing.T, mgr *actool.Manager, id string) actool.TaskInfo {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if info, ok := mgr.Get(id); ok && info.Status.Terminal() {
			return info
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("background task %s did not reach a terminal status", id)
	return actool.TaskInfo{}
}

// TestTaskScopeBackgroundLifecycle covers the task-scoped background process
// contract: it outlives the per-intent session, Pause reclaims it and resets the
// manager, and DeleteTask terminates it and removes the manager's temp directory.
func TestTaskScopeBackgroundLifecycle(t *testing.T) {
	m, task, _ := testWatchdogTask(t)
	s := newAdmissionTestServer(m, nil)

	session, err := actool.NewManagerInDir(filepath.Join(t.TempDir(), "intent"), "task")
	if err != nil {
		t.Fatal(err)
	}
	shared := task.TaskManager()
	if shared == nil {
		t.Fatal("TaskManager returned nil")
	}
	if _, err := os.Stat(filepath.Join(m.dir, "tasks", task.ID, ".bg-tasks")); err != nil {
		t.Fatalf("task manager directory is not inside the task workspace: %v", err)
	}
	runDir := filepath.Join(m.dir, "tasks", task.ID, "i1")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// ① Per-intent cleanup must not touch the task-scoped process.
	info := startTaskScopeProcess(t, runDir, shared, session)
	session.Cleanup()
	if got, ok := shared.Get(info.ID); !ok || got.Status != actool.TaskRunning {
		t.Fatalf("task-scoped process did not survive intent cleanup: info=%+v ok=%v", got, ok)
	}

	// ② Pause terminates the process tree and clears the manager, so a resumed task
	// gets a brand-new instance.
	s.engine.Pause(task.ID, errors.New("test pause"))
	waitTerminalTask(t, shared, info.ID)
	fresh := task.TaskManager()
	if fresh == nil {
		t.Fatal("TaskManager returned nil after pause")
	}
	if fresh == shared {
		t.Fatal("pause did not reset the task-scoped manager")
	}

	// ③ DeleteTask terminates a running task-scoped process holding the intent
	// working directory, then removes the whole task workspace.
	session2, err := actool.NewManagerInDir(filepath.Join(t.TempDir(), "intent2"), "task")
	if err != nil {
		t.Fatal(err)
	}
	defer session2.Cleanup()
	info2 := startTaskScopeProcess(t, runDir, fresh, session2)
	if _, err := m.DeleteTask(task.ID, DeleteTaskOptions{DeleteFiles: true}); err != nil {
		t.Fatal(err)
	}
	waitTerminalTask(t, fresh, info2.ID)
	taskDir := filepath.Join(m.dir, "tasks", task.ID)
	if _, err := os.Stat(taskDir); !os.IsNotExist(err) {
		t.Fatalf("task workspace %s still exists after delete (err=%v)", taskDir, err)
	}
}
