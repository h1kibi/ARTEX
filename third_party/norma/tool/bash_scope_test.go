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

// 只读命令必须按 UTF-8 解码：Windows PowerShell 5.1 的 Get-Content 默认使用 ANSI
// 代码页，文件末尾的中文句号与紧随其后的引号会被 CP936 合并成一个双字节字符，
// 导致 ConvertFrom-Json 解析失败。测试文件不带 BOM，与真实素材一致。
func TestWindowsPowerShellReadUTF8WithoutBOM(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("仅在 Windows PowerShell 上执行")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "payload.json")
	const want = "内部控制台，拿到结果。"
	content := `{"desc":"` + want + `","ok":true}`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("写入测试文件：%v", err)
	}
	command := "Get-Content -Raw '" + path + "' | ConvertFrom-Json | ForEach-Object { $_.desc }"
	res := runTC(t, NewBash(), nil, map[string]any{"command": command})
	if res.IsError {
		t.Fatalf("只读解码命令失败：%q", res.Flatten())
	}
	if got := res.Flatten(); !strings.Contains(got, want) {
		t.Fatalf("输出未包含完整中文：got %q want contains %q", got, want)
	}

	for _, forbidden := range []string{"Out-File:Encoding", "Set-Content:Encoding", "*:Encoding"} {
		if strings.Contains(windowsPowerShellPrelude, forbidden) {
			t.Fatalf("初始化脚本不得配置 %q，utf8 写入会附加 BOM", forbidden)
		}
	}
	// PowerShell 6+ 的 Get-Content -AsByteStream 与 -Encoding 互斥，编码默认值
	// 只能在 5.1 上设置。
	if !strings.Contains(windowsPowerShellPrelude, "$PSVersionTable.PSVersion.Major -lt 6") {
		t.Fatal("编码默认值缺少 PowerShell 5.1 版本保护")
	}
}
