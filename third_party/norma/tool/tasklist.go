package tool

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// NewTaskList builds the TaskList tool: enumerate this session's background tasks.
func NewTaskList() CoreTool {
	return Build(Spec{
		Name:        "TaskList",
		Description: "Lists the background tasks available to this session with their status, exit code, and command. Task-scoped shared tasks are marked [scope=task].",
		Schema:      map[string]any{"type": "object", "properties": map[string]any{}},
		ReadOnly:    always,
		Concurrent:  always,
		Permissions: allowReadOnly,
		Run:         runTaskList,
	})
}

func runTaskList(_ context.Context, _ json.RawMessage, tc *ToolContext) (Result, error) {
	if tc == nil || (tc.Tasks == nil && tc.SharedTasks == nil) {
		return Errorf("Error: background tasks are not enabled"), nil
	}
	var b strings.Builder
	writeTasks := func(tasks []TaskInfo, scope string) {
		for _, t := range tasks {
			fmt.Fprintf(&b, "%s [%s] %s", t.ID, t.Kind, t.Status)
			if t.Status == TaskCompleted || t.Status == TaskFailed {
				fmt.Fprintf(&b, " exit=%d", t.ExitCode)
			}
			if scope != "" {
				fmt.Fprintf(&b, " [scope=%s]", scope)
			}
			fmt.Fprintf(&b, "  %s\n", short(t.Command))
		}
	}
	if tc.Tasks != nil {
		writeTasks(tc.Tasks.List(), "")
	}
	if tc.SharedTasks != nil && tc.SharedTasks != tc.Tasks {
		writeTasks(tc.SharedTasks.List(), "task")
	}
	if b.Len() == 0 {
		return Text("No background tasks."), nil
	}
	return Text(b.String()), nil
}
