// Tệp harness_test.go kiểm thử lớp chuyển đổi hook đa Harness (Antigravity/Claude Code/Codex), chống sửa cấu hình hook và cài đặt hook idempotent.
package bridge

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// runHarnessHook chạy HandleHarnessHook với payload thô và giải mã phản hồi JSON.
func runHarnessHook(t *testing.T, root, event, harness, payload string) map[string]any {
	t.Helper()
	var out bytes.Buffer
	if err := HandleHarnessHook(nil, root, event, harness, []byte(payload), &out); err != nil {
		t.Fatalf("HandleHarnessHook error: %v", err)
	}
	resp := map[string]any{}
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &resp); err != nil {
		t.Fatalf("invalid JSON %q: %v", out.String(), err)
	}
	return resp
}

// permissionOf trích permissionDecision trong hookSpecificOutput (Claude/Codex).
func permissionOf(resp map[string]any) string {
	hso, _ := resp["hookSpecificOutput"].(map[string]any)
	s, _ := hso["permissionDecision"].(string)
	return s
}

// TestDetectHarness kiểm tra thứ tự ưu tiên: cờ tường minh > payload snake_case Claude/Codex > mặc định Antigravity.
func TestDetectHarness(t *testing.T) {
	t.Setenv("SEN_HARNESS", "")
	if h := DetectHarness("codex", []byte(`{"hookEventName":"PreToolUse"}`)); h != HarnessCodex {
		t.Fatalf("explicit flag must win, got %s", h)
	}
	if h := DetectHarness("auto", []byte(`{"session_id":"s1","hook_event_name":"Stop"}`)); h != HarnessClaude {
		t.Fatalf("snake_case session payload must be claude-compatible, got %s", h)
	}
	if h := DetectHarness("", []byte(`{"hookEventName":"PreToolUse","toolCall":{"name":"run_command"}}`)); h != HarnessAgy {
		t.Fatalf("camelCase payload must stay Antigravity, got %s", h)
	}
}

// TestTranslateHookResponseClaudeSchema kiểm tra ánh xạ từng sự kiện sang schema Claude/Codex.
func TestTranslateHookResponseClaudeSchema(t *testing.T) {
	inject := map[string]any{"injectSteps": []any{map[string]any{"systemMessage": map[string]any{"systemMessage": "BRIEF"}}}}
	got := TranslateHookResponse(HookContext{Harness: HarnessClaude, Event: "PreInvocation"}, inject)
	hso, _ := got["hookSpecificOutput"].(map[string]any)
	if hso["hookEventName"] != "UserPromptSubmit" || hso["additionalContext"] != "BRIEF" {
		t.Fatalf("PreInvocation inject must become UserPromptSubmit additionalContext, got %+v", got)
	}

	cases := []struct {
		resp map[string]any
		want string
	}{
		{map[string]any{"decision": "deny", "reason": "x"}, "deny"},
		{map[string]any{"decision": "force_ask", "reason": "x"}, "ask"},
		{map[string]any{"decision": "allow"}, ""},
		{map[string]any{"decision": "allow", "sen_affirm": true}, "allow"},
	}
	for _, c := range cases {
		out := TranslateHookResponse(HookContext{Harness: HarnessCodex, Event: "PreToolUse"}, c.resp)
		if permissionOf(out) != c.want {
			t.Errorf("decision %v -> permission %q, want %q (%+v)", c.resp["decision"], permissionOf(out), c.want, out)
		}
	}

	stop := map[string]any{"decision": "continue", "reason": "task OPEN"}
	if out := TranslateHookResponse(HookContext{Harness: HarnessClaude, Event: "Stop"}, stop); out["decision"] != "block" {
		t.Fatalf("Stop continue must become decision=block, got %+v", out)
	}
	if out := TranslateHookResponse(HookContext{Harness: HarnessClaude, Event: "Stop", StopHookActive: true}, stop); len(out) != 0 {
		t.Fatalf("stop_hook_active must release the stop to avoid infinite loops, got %+v", out)
	}

	agy := TranslateHookResponse(HookContext{Harness: HarnessAgy, Event: "PreToolUse"}, map[string]any{"decision": "allow", "sen_affirm": true})
	if _, leaked := agy["sen_affirm"]; leaked || agy["decision"] != "allow" {
		t.Fatalf("Antigravity output must be passthrough without internal keys, got %+v", agy)
	}
}

// TestClaudePowerShellAndHookTamperAreGuarded kiểm tra công cụ PowerShell của Claude được kiểm duyệt và mọi đường sửa cấu hình hook đều bị chặn.
func TestClaudePowerShellAndHookTamperAreGuarded(t *testing.T) {
	root := t.TempDir()
	ps := `{"session_id":"s","hook_event_name":"PreToolUse","cwd":` + jsonQuote(root) + `,"tool_name":"PowerShell","tool_input":{"command":"Remove-Item .sen\\state.db"}}`
	if p := permissionOf(runHarnessHook(t, root, "PreToolUse", "auto", ps)); p != "deny" {
		t.Fatalf("PowerShell touching .sen must be denied, got %q", p)
	}
	tamper := `{"session_id":"s","hook_event_name":"PreToolUse","cwd":` + jsonQuote(root) + `,"tool_name":"PowerShell","tool_input":{"command":"Set-Content .claude/settings.json '{}'"}}`
	if p := permissionOf(runHarnessHook(t, root, "PreToolUse", "claude", tamper)); p != "deny" {
		t.Fatalf("shell rewrite of .claude/settings.json must be denied, got %q", p)
	}
	write := `{"session_id":"s","hook_event_name":"PreToolUse","cwd":` + jsonQuote(root) + `,"tool_name":"Write","tool_input":{"file_path":` + jsonQuote(filepath.Join(root, ".codex", "hooks.json")) + `,"content":"{}"}}`
	if p := permissionOf(runHarnessHook(t, root, "PreToolUse", "claude", write)); p != "deny" {
		t.Fatalf("Write tool on .codex/hooks.json must be denied, got %q", p)
	}
	read := `{"session_id":"s","hook_event_name":"PreToolUse","cwd":` + jsonQuote(root) + `,"tool_name":"PowerShell","tool_input":{"command":"Get-Content .claude/settings.json"}}`
	if p := permissionOf(runHarnessHook(t, root, "PreToolUse", "claude", read)); p == "deny" {
		t.Fatalf("reading hook config must stay allowed")
	}
}

// TestExtractApplyPatchPaths đọc đủ các tệp bị chạm trong patch Codex (kể cả dạng argv).
func TestExtractApplyPatchPaths(t *testing.T) {
	patch := "*** Begin Patch\n*** Update File: src/a.go\n@@\n-x\n+y\n*** Add File: .env\n+K=V\n*** Delete File: old.go\n*** End Patch\n"
	got := extractApplyPatchPaths(map[string]any{"input": patch})
	if strings.Join(got, ",") != "src/a.go,.env,old.go" {
		t.Fatalf("unexpected paths %v", got)
	}
	argv := extractApplyPatchPaths(map[string]any{"command": []any{"apply_patch", patch}})
	if len(argv) != 3 {
		t.Fatalf("argv form must be parsed too, got %v", argv)
	}
}

// TestWriteHarnessWiringIdempotentAndPreservesUserHooks kiểm tra cài hook Claude/Codex idempotent, giữ hook của người dùng và tạo CLAUDE.md nhập @AGENTS.md.
func TestWriteHarnessWiringIdempotentAndPreservesUserHooks(t *testing.T) {
	root := t.TempDir()
	settings := filepath.Join(root, ".claude", "settings.json")
	_ = os.MkdirAll(filepath.Dir(settings), 0o755)
	_ = os.WriteFile(settings, []byte(`{"theme":"dark","hooks":{"Stop":[{"hooks":[{"type":"command","command":"notify-me"}]}]}}`), 0o644)

	for i := 0; i < 2; i++ {
		if _, _, err := WriteHarnessWiring(root, "all"); err != nil {
			t.Fatalf("wiring round %d: %v", i, err)
		}
	}
	raw, _ := os.ReadFile(settings)
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("settings.json not valid JSON: %v", err)
	}
	if doc["theme"] != "dark" {
		t.Fatalf("user settings must be preserved")
	}
	stops := doc["hooks"].(map[string]any)["Stop"].([]any)
	if len(stops) != 2 || !strings.Contains(string(raw), "notify-me") {
		t.Fatalf("expected user Stop hook + exactly one Sen Stop hook, got %d groups: %s", len(stops), raw)
	}
	if !strings.Contains(string(raw), "--harness claude") || !strings.Contains(string(raw), claudePreToolUseMatcher) {
		t.Fatalf("claude hooks must carry --harness claude and the tool matcher: %s", raw)
	}
	codex, err := os.ReadFile(filepath.Join(root, ".codex", "hooks.json"))
	if err != nil || !strings.Contains(string(codex), "--harness codex") {
		t.Fatalf("codex hooks.json missing or wrong: %v %s", err, codex)
	}
	md, _ := os.ReadFile(filepath.Join(root, "CLAUDE.md"))
	if strings.Count(string(md), "@AGENTS.md") != 1 {
		t.Fatalf("CLAUDE.md must import @AGENTS.md exactly once, got %q", md)
	}
}

// jsonQuote mã hóa chuỗi thành literal JSON (an toàn với dấu \ của Windows).
func jsonQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
