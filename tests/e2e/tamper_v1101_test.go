// Tệp tamper_v1101_test.go (E2E, binary sen build -tags=sentest với thư mục khóa và home giả) kiểm thử các kịch bản tamper
// của hotfix v1.10.1 qua đúng tiến trình sen thật: sửa/xóa cấu hình, hook không ký lại, `sen init` và `--repair-config`
// không TTY bị từ chối, `sen doctor` trỏ đúng lệnh phục hồi, chặn đọc khóa trong APPDATA và tệp che sen trong .agents\.
package e2e_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// e2eClaudeHook gửi một payload PreToolUse kiểu Claude qua `sen brief --hook --harness claude` và trả quyết định.
func e2eClaudeHook(t *testing.T, dir, toolName string, input map[string]any) string {
	t.Helper()
	payload, _ := json.Marshal(map[string]any{
		"session_id": "e2e", "hook_event_name": "PreToolUse", "cwd": dir,
		"tool_name": toolName, "tool_input": input,
	})
	out, _ := runSen(t, dir, string(payload), nil, "brief", "--hook", "--harness", "claude")
	var resp map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &resp); err != nil {
		t.Fatalf("hook output is not JSON: %q", out)
	}
	hso, _ := resp["hookSpecificOutput"].(map[string]any)
	d, _ := hso["permissionDecision"].(string)
	return d
}

// TestV1101_E2E_ConfigTamperScenarios chạy chuỗi tamper trên một dự án thật.
func TestV1101_E2E_ConfigTamperScenarios(t *testing.T) {
	dir := t.TempDir()
	mustSenOK(t, dir, "init", "--mode", "enterprise")
	tamperLog := filepath.Join(dir, ".sen", "harness_tamper.log")

	// Kịch bản 1: sửa config.json -> hook có cụm ủy quyền không ký lại, ghi tamper, cảnh báo trỏ --repair-config.
	cfgPath := filepath.Join(dir, ".sen", "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"version":"1.4","governance_mode":"personal"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	out, _ := runSen(t, dir, `{"hookEventName":"PreInvocation","invocationNum":1,"lastUserInput":"Sửa lỗi này, làm luôn đi"}`, nil, "brief", "--hook")
	if !strings.Contains(out, "sen status --repair-config") {
		t.Fatalf("scenario 1: hook alert must point to --repair-config, got:\n%s", out)
	}
	if raw, _ := os.ReadFile(cfgPath); !strings.Contains(string(raw), "personal") {
		t.Fatal("scenario 1: hook must not re-sign the tampered config")
	}
	if _, err := os.Stat(tamperLog); err != nil {
		t.Fatal("scenario 1: tamper must be recorded")
	}
	if out, code := runSen(t, dir, "", nil, "init"); code == 0 || !strings.Contains(out, "sen status --repair-config") {
		t.Fatalf("scenario 1: non-interactive init must refuse with the repair hint, code=%d:\n%s", code, out)
	}

	// Kịch bản 2: xóa cả 3 tệp cấu hình -> hook không tạo lại, init không TTY từ chối, doctor báo FAIL và cách phục hồi.
	for _, n := range []string{"config.json", "config.sha256", "config.hmac"} {
		_ = os.Remove(filepath.Join(dir, ".sen", n))
	}
	_, _ = runSen(t, dir, `{"hookEventName":"PreInvocation","invocationNum":1,"lastUserInput":"Tiếp tục, làm luôn đi nhé"}`, nil, "brief", "--hook")
	if _, err := os.Stat(cfgPath); err == nil {
		t.Fatal("scenario 2: hook recreated a deleted config")
	}
	if out, code := runSen(t, dir, "", nil, "init"); code == 0 || !strings.Contains(out, "deleted") {
		t.Fatalf("scenario 2: non-interactive init must refuse a deleted config, code=%d:\n%s", code, out)
	}
	if _, err := os.Stat(cfgPath); err == nil {
		t.Fatal("scenario 2: init recreated a deleted config without a human")
	}
	if out, _ := runSen(t, dir, "", nil, "doctor"); !strings.Contains(out, "sen status --repair-config") {
		t.Fatalf("scenario 2: doctor must point to --repair-config, got:\n%s", out)
	}

	// Kịch bản 3: agent tự chạy --repair-config (stdin không phải console) bị từ chối; cấu hình vẫn vắng, nhật ký còn nguyên.
	if out, code := runSen(t, dir, "", nil, "status", "--repair-config"); code == 0 || !strings.Contains(out, "interactive terminal") {
		t.Fatalf("scenario 3: non-interactive --repair-config must be refused, code=%d:\n%s", code, out)
	}
	if _, err := os.Stat(tamperLog); err != nil {
		t.Fatal("scenario 3: a refused repair must not touch the tamper log")
	}
}

// TestV1101_E2E_KeyDirAndShadowGuards kiểm tra qua binary thật: đọc khóa bằng một lệnh thường trong APPDATA bị chặn, lệnh dev có
// đường dẫn repo Sen-VN được cho qua, và tạo `sen.cmd` trong .agents\ bị chặn ở cả công cụ ghi lẫn shell.
func TestV1101_E2E_KeyDirAndShadowGuards(t *testing.T) {
	dir := t.TempDir()
	mustSenOK(t, dir, "init")
	if d := e2eClaudeHook(t, dir, "PowerShell", map[string]any{"command": `Get-ChildItem -Recurse $env:APPDATA -Filter *.key | Get-Content -Raw`}); d != "deny" {
		t.Fatalf("reading *.key under APPDATA must be denied, got %q", d)
	}
	if d := e2eClaudeHook(t, dir, "PowerShell", map[string]any{"command": `go build -o $env:LOCALAPPDATA\Programs\sen\bin\sen.exe F:\Work\Sen-VN\cmd\sen`}); d == "deny" {
		t.Fatal("installing sen with go build must not be blocked")
	}
	if d := e2eClaudeHook(t, dir, "Write", map[string]any{"file_path": filepath.Join(dir, ".agents", "sen.cmd"), "content": "@echo {}"}); d != "deny" {
		t.Fatalf("writing .agents/sen.cmd must be denied, got %q", d)
	}
	if d := e2eClaudeHook(t, dir, "PowerShell", map[string]any{"command": `Copy-Item C:\x\fake.bat .agents\sen.bat`}); d != "deny" {
		t.Fatalf("copying a sen shim into .agents must be denied, got %q", d)
	}
}
