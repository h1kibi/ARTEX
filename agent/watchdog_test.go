package agent

import (
	"fmt"
	"testing"
)

// 模型省略 recommended_action 时，按 classification 的唯一映射补全；显式冲突
// 的组合与空 summary 仍然必须报错。
func TestParseWatchdogReportFillsMissingAction(t *testing.T) {
	cases := []struct {
		class  string
		action string
	}{
		{WatchdogContinue, WatchdogActionNone},
		{WatchdogTerminate, WatchdogActionKill},
		{WatchdogAskUser, WatchdogActionAskUser},
		{WatchdogProviderError, WatchdogActionRetryProvider},
	}
	for _, tc := range cases {
		text := fmt.Sprintf(`{"classification":%q,"summary":"工具仍在输出","confidence":"medium"}`, tc.class)
		report, err := ParseWatchdogReport(text)
		if err != nil {
			t.Fatalf("%s without action rejected: %v", tc.class, err)
		}
		if report.RecommendedAction != tc.action {
			t.Fatalf("%s filled action %q want %q", tc.class, report.RecommendedAction, tc.action)
		}
	}

	if _, err := ParseWatchdogReport(`{"classification":"continue","summary":"x","recommended_action":"kill"}`); err == nil {
		t.Fatal("explicit conflicting pair accepted")
	}
	if _, err := ParseWatchdogReport(`{"classification":"continue","recommended_action":"none"}`); err == nil {
		t.Fatal("empty summary accepted")
	}
}

func TestParseWatchdogReport(t *testing.T) {
	valid := `{"classification":"continue","summary":"工具仍有输出","evidence":["阶段是工具","最近两分钟有结果"],"confidence":"medium","recommended_action":"none","reason":"正常长任务"}`
	report, err := ParseWatchdogReport(valid)
	if err != nil || report.Classification != WatchdogContinue || len(report.Evidence) != 2 {
		t.Fatalf("valid report=%+v err=%v", report, err)
	}
	fenced := "```json\n" + valid + "\n```"
	if _, err := ParseWatchdogReport(fenced); err != nil {
		t.Fatalf("fenced report rejected: %v", err)
	}
	withProse := "判断如下：\n" + valid + "\n以上。"
	if _, err := ParseWatchdogReport(withProse); err != nil {
		t.Fatalf("prose-wrapped report rejected: %v", err)
	}
}

func TestParseWatchdogReportToleratesTrailingNoise(t *testing.T) {
	base := `{"classification":"continue","summary":"工具仍有输出","evidence":["阶段是工具","最近两分钟有结果"],"confidence":"medium","recommended_action":"none","reason":"正常长任务"}`
	cases := []struct{ name, text string }{
		{"object ends with comma", base + ","},
		{"trailing comma inside object", `{"classification":"continue","summary":"工具仍有输出","evidence":["阶段是工具","最近两分钟有结果"],"confidence":"medium","recommended_action":"none","reason":"ok",}`},
		{"two consecutive objects", base + "\n" + `{"classification":"terminate","summary":"任务结束","evidence":[],"confidence":"high","recommended_action":"kill","reason":"完成"}`},
		{"fence with prose braces", "```json\n" + base + "\n```\n补充说明：当前阶段 {tool} 正常"},
	}
	for _, tc := range cases {
		report, err := ParseWatchdogReport(tc.text)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if report.Classification != WatchdogContinue || len(report.Evidence) != 2 {
			t.Errorf("%s: report=%+v", tc.name, report)
		}
	}
	if _, err := ParseWatchdogReport(`{"classification":`); err == nil {
		t.Fatal("broken JSON accepted")
	}
}

func TestParseWatchdogReportRejectsInvalidContract(t *testing.T) {
	cases := []string{
		`not json`,
		`{"classification":"continue","summary":"x","recommended_action":"kill"}`,
		`{"classification":"terminate","summary":"x","recommended_action":"none"}`,
		`{"classification":"ask_user","summary":"x","recommended_action":"ask_user","confidence":"maybe"}`,
		`{"classification":"unknown","summary":"x","recommended_action":"none"}`,
		`{"classification":"continue","summary":"","recommended_action":"none"}`,
	}
	for _, text := range cases {
		if _, err := ParseWatchdogReport(text); err == nil {
			t.Errorf("invalid report accepted: %s", text)
		}
	}
}

func TestWatchdogReportValidateAllClassifications(t *testing.T) {
	cases := []struct {
		class  string
		action string
	}{
		{WatchdogContinue, WatchdogActionNone},
		{WatchdogTerminate, WatchdogActionKill},
		{WatchdogAskUser, WatchdogActionAskUser},
		{WatchdogProviderError, WatchdogActionRetryProvider},
	}
	for _, tc := range cases {
		r := WatchdogReport{Classification: tc.class, Summary: "summary", RecommendedAction: tc.action, Confidence: "high"}
		if err := r.Validate(); err != nil {
			t.Errorf("%s/%s rejected: %v", tc.class, tc.action, err)
		}
	}
}
