package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// ErrWatchdogReport marks a model answer that parsed or validated as the wrong
// contract. It is a failed judgment (retry), not an unavailable provider: the
// service must not open the configuration card for it.
var ErrWatchdogReport = errors.New("watchdog report invalid")

// Watchdog classification constants. The server compares these strings when it
// turns a judgment into a Fast Path action.
const (
	WatchdogContinue      = "continue"
	WatchdogTerminate     = "terminate"
	WatchdogAskUser       = "ask_user"
	WatchdogProviderError = "provider_error"

	WatchdogActionNone          = "none"
	WatchdogActionKill          = "kill"
	WatchdogActionAskUser       = "ask_user"
	WatchdogActionRetryProvider = "retry_provider"
)

// WatchdogReport is the only output the judge may produce. The runner validates
// the classification/action pair before the service sees it; an inconsistent
// answer is a failed judgment, not a silently accepted one.
type WatchdogReport struct {
	Classification    string   `json:"classification"`
	Summary           string   `json:"summary"`
	Evidence          []string `json:"evidence"`
	Confidence        string   `json:"confidence"`
	RecommendedAction string   `json:"recommended_action"`
	Reason            string   `json:"reason"`
}

// Validate enforces the contract from the施工方案 §8.1. A model that returns a
// plausible-looking but inconsistent pair must not make the Fast Path act on it.
func (r WatchdogReport) Validate() error {
	switch r.Classification {
	case WatchdogContinue:
		if r.RecommendedAction != WatchdogActionNone {
			return fmt.Errorf("continue 必须对应 recommended_action=none，实际为 %q", r.RecommendedAction)
		}
	case WatchdogTerminate:
		if r.RecommendedAction != WatchdogActionKill {
			return fmt.Errorf("terminate 必须对应 recommended_action=kill，实际为 %q", r.RecommendedAction)
		}
	case WatchdogAskUser:
		if r.RecommendedAction != WatchdogActionAskUser {
			return fmt.Errorf("ask_user 必须对应 recommended_action=ask_user，实际为 %q", r.RecommendedAction)
		}
	case WatchdogProviderError:
		if r.RecommendedAction != WatchdogActionRetryProvider {
			return fmt.Errorf("provider_error 必须对应 recommended_action=retry_provider，实际为 %q", r.RecommendedAction)
		}
	default:
		return fmt.Errorf("未知 classification %q", r.Classification)
	}
	if strings.TrimSpace(r.Summary) == "" {
		return fmt.Errorf("summary 不能为空")
	}
	switch strings.ToLower(strings.TrimSpace(r.Confidence)) {
	case "", "low", "medium", "high":
	default:
		return fmt.Errorf("confidence 只能是 low/medium/high，实际为 %q", r.Confidence)
	}
	return nil
}

// Watchdog is the read-only judge runner. It is deliberately not a ChatAgent:
// ChatAgent starts from DefaultTools (Bash/Read/Write/…), while the judge must
// see only the explicit read-only tools the Slow Path service passes in.
type Watchdog struct {
	prov       llm.Provider
	agentKey   string
	workDir    string
	tools      []actool.CoreTool
	maxTurns   int
	runTimeout time.Duration
	window     int
	// promptOverride replaces the editable Slow Path prompt for a specialized
	// read-only runner (resource arbitration). Empty = use the agent-key prompt.
	promptOverride string
}

// NewWatchdog builds one judge runner. agentKey selects the editable prompt row
// (watchdog by default; a custom key can be configured) while the read-only
// tool set stays fixed. maxTurns/runTimeout are clamped here so every caller
// gets a bounded, non-runaway judge (defaults 6 turns / 120s).
func NewWatchdog(prov llm.Provider, agentKey, workDir string, tools []actool.CoreTool, maxTurns int, runTimeout time.Duration, window int) *Watchdog {
	return newWatchdogRunner(prov, agentKey, workDir, "", tools, maxTurns, runTimeout, window)
}

func newWatchdogRunner(prov llm.Provider, agentKey, workDir, promptOverride string, tools []actool.CoreTool, maxTurns int, runTimeout time.Duration, window int) *Watchdog {
	if maxTurns <= 0 {
		maxTurns = 6
	}
	if runTimeout <= 0 {
		runTimeout = 120 * time.Second
	}
	if strings.TrimSpace(agentKey) == "" {
		agentKey = "watchdog"
	}
	return &Watchdog{prov: prov, agentKey: agentKey, workDir: workDir, tools: tools,
		maxTurns: maxTurns, runTimeout: runTimeout, window: window, promptOverride: promptOverride}
}

// runJudge owns the read-only SDK session shared by Slow Path and arbitration.
// Callers pass the complete system prompt and user input, then parse the final
// text under their own output rules.
func (w *Watchdog) runJudge(ctx context.Context, runID, system, input string) (string, error) {
	if w == nil || w.prov == nil {
		return "", fmt.Errorf("Watchdog Agent 没有可用的模型配置")
	}
	workdir := filepath.Join(w.workDir, "watchdog", runID)
	if err := os.MkdirAll(workdir, 0o755); err != nil {
		return "", fmt.Errorf("创建 Watchdog 工作目录: %w", err)
	}
	// The judge has no write tools; its run directory exists only for the SDK's
	// session/tool-output plumbing. Remove it when the judgment ends so a long
	// task does not accumulate one directory per quarter-hour.
	defer os.RemoveAll(workdir)
	opts := agentcore.Options{
		Provider:       w.prov,
		SystemPrompt:   []string{system},
		Tools:          w.tools,
		PermissionMode: permission.ModeBypass,
		WorkingDir:     workdir,
		MaxTurns:       w.maxTurns,
		MaxDuration:    w.runTimeout,
		Compaction:     compactionConfig(w.window),
		ToolOutputDir:  filepath.Join(workdir, "cmd-output"),
	}
	text, reason, err := captureRun(ctx, opts, input, nil)
	if err != nil {
		return "", err
	}
	if reason == harness.ReasonTimeout {
		return "", fmt.Errorf("Watchdog Agent 运行超时: %w", context.DeadlineExceeded)
	}
	return text, nil
}

// Analyze runs one judgment over the supplied snapshot. The agent's final text
// must be the JSON object; anything else is returned as a parse error so the
// service can retry rather than act on prose.
func (w *Watchdog) Analyze(ctx context.Context, runID string, snapshot json.RawMessage) (WatchdogReport, error) {
	var report WatchdogReport
	if w == nil || w.prov == nil {
		return report, fmt.Errorf("Watchdog Agent 没有可用的模型配置")
	}
	if len(snapshot) == 0 {
		return report, fmt.Errorf("Watchdog 快照为空")
	}
	system := w.promptOverride
	if strings.TrimSpace(system) == "" {
		system = renderSystem(w.agentKey, watchdogDefaultTmpl, struct{ Now, DataDir string }{nowStr(), w.workDir})
	}
	input := "请判断下面这次运行。只输出约定的 JSON 对象。\n\n" + string(snapshot)
	text, err := w.runJudge(ctx, runID, system, input)
	if err != nil {
		return report, err
	}
	report, err = ParseWatchdogReport(text)
	if err != nil {
		return report, fmt.Errorf("%w: 解析 Watchdog 判断失败: %v（原文：%s）", ErrWatchdogReport, err, firstLine(text, 500))
	}
	return report, nil
}

// ParseWatchdogReport 接受裸 JSON 对象或包裹在单个 markdown 围栏中的对象。校验前
// 会根据 classification 补全缺失的 recommended_action，因为二者的取值本来就一一
// 对应；模型显式给出的冲突组合仍然由 Validate 拒绝。
func ParseWatchdogReport(text string) (WatchdogReport, error) {
	var report WatchdogReport
	if err := parseJSONObject(text, &report); err != nil {
		return report, err
	}
	if strings.TrimSpace(report.RecommendedAction) == "" {
		report.RecommendedAction = defaultWatchdogAction(report.Classification)
	}
	if err := report.Validate(); err != nil {
		return report, err
	}
	return report, nil
}

// defaultWatchdogAction 把 classification 映射为它唯一允许的动作；未知分类没有
// 映射，返回空值并交给 Validate 报错。
func defaultWatchdogAction(classification string) string {
	switch classification {
	case WatchdogContinue:
		return WatchdogActionNone
	case WatchdogTerminate:
		return WatchdogActionKill
	case WatchdogAskUser:
		return WatchdogActionAskUser
	case WatchdogProviderError:
		return WatchdogActionRetryProvider
	}
	return ""
}

// parseJSONObject accepts a bare JSON object or one wrapped in a single
// markdown fence. It decodes only the first top-level object, so a trailing
// comma, a second object, a closing fence or prose that contains braces after
// the object does not break parsing. It does not invent missing fields.
func parseJSONObject(text string, dst any) error {
	s := strings.TrimSpace(text)
	s = strings.TrimPrefix(s, "```json")
	s = strings.TrimPrefix(s, "```JSON")
	s = strings.TrimPrefix(s, "```")
	s = strings.TrimSpace(s)
	start := strings.IndexByte(s, '{')
	if start < 0 {
		return fmt.Errorf("没有找到 JSON 对象")
	}
	dec := json.NewDecoder(strings.NewReader(stripJSONTrailingCommas(s[start:])))
	return dec.Decode(dst)
}

// stripJSONTrailingCommas removes a comma that directly precedes a closing
// brace or bracket outside a JSON string literal. Commas inside string values
// are preserved verbatim, and escape sequences are honored, so embedded text
// such as "a,b}" survives untouched.
func stripJSONTrailingCommas(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	inString := false
	escaped := false
	for i := range len(s) {
		c := s[i]
		if inString {
			b.WriteByte(c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			b.WriteByte(c)
			continue
		}
		if c == ',' {
			j := i + 1
			for j < len(s) && (s[j] == ' ' || s[j] == '\t' || s[j] == '\n' || s[j] == '\r') {
				j++
			}
			if j < len(s) && (s[j] == '}' || s[j] == ']') {
				continue
			}
		}
		b.WriteByte(c)
	}
	return b.String()
}
