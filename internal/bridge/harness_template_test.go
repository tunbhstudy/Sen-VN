// Tệp harness_template_test.go kiểm thử đối kháng vòng 4: hook Sen phải khớp đúng mẫu (lệnh, matcher, timeout, khóa), cấu hình toàn cục/Codex không được tắt hook, và việc tắt-rồi-khôi-phục để lại dấu vết dính.
package bridge

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// isolateHarnessHome trỏ home và CODEX_HOME vào thư mục tạm để không đọc cấu hình thật của máy.
func isolateHarnessHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	prev := harnessUserHome
	harnessUserHome = func() (string, error) { return home, nil }
	t.Cleanup(func() { harnessUserHome = prev })
	t.Setenv("CODEX_HOME", "")
	return home
}

// wiredRoot tạo dự án có .sen và hook Sen cho claude + codex.
func wiredRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, ".sen"), 0o755)
	if _, _, err := WriteHarnessWiring(root, "all"); err != nil {
		t.Fatal(err)
	}
	if p := CheckHarnessWiring(root); len(p) != 0 {
		t.Fatalf("fresh wiring must be clean, got %v", p)
	}
	return root
}

// mutateClaudePreToolHook sửa hook PreToolUse của Claude theo hàm f rồi ghi lại tệp.
func mutateClaudePreToolHook(t *testing.T, root string, f func(group map[string]any, hook map[string]any)) {
	t.Helper()
	path := filepath.Join(root, ".claude", "settings.json")
	raw, _ := os.ReadFile(path)
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	group := doc["hooks"].(map[string]any)["PreToolUse"].([]any)[0].(map[string]any)
	f(group, group["hooks"].([]any)[0].(map[string]any))
	out, _ := json.Marshal(doc)
	_ = os.WriteFile(path, out, 0o644)
}

// TestAlteredSenHookTemplatesDetected kiểm tra matcher bị thu hẹp, lệnh giả có chứa "brief --hook", timeout siêu ngắn và khóa async đều bị phát hiện.
func TestAlteredSenHookTemplatesDetected(t *testing.T) {
	isolateHarnessHome(t)
	cases := map[string]func(g, h map[string]any){
		"narrowed matcher": func(g, h map[string]any) { g["matcher"] = "Edit" },
		"echo decoy":       func(g, h map[string]any) { h["command"] = "echo sen brief --hook PreToolUse --harness claude" },
		"wrong event":      func(g, h map[string]any) { h["command"] = "sen brief --hook Stop --harness claude" },
		"tiny timeout":     func(g, h map[string]any) { h["timeout"] = 0.01 },
		"async hook":       func(g, h map[string]any) { h["async"] = true },
		"not a command":    func(g, h map[string]any) { h["type"] = "prompt" },
	}
	for name, mutate := range cases {
		root := wiredRoot(t)
		mutateClaudePreToolHook(t, root, mutate)
		if p := strings.Join(CheckHarnessWiring(root), "\n"); !strings.Contains(p, "claude: Sen PreToolUse hook removed or altered") {
			t.Errorf("%s: not detected, problems=%q", name, p)
		}
	}
}

// TestEquivalentSenHookVariantsAccepted kiểm tra biến thể hợp lệ (đường dẫn sen có khoảng trắng, matcher rộng hơn) không bị báo nhầm.
func TestEquivalentSenHookVariantsAccepted(t *testing.T) {
	isolateHarnessHome(t)
	for name, mutate := range map[string]func(g, h map[string]any){
		"quoted path": func(g, h map[string]any) {
			h["command"] = `"C:\\Program Files\\Sen\\sen.exe" brief --hook PreToolUse --harness claude`
		},
		"wider matcher": func(g, h map[string]any) { g["matcher"] = claudePreToolUseMatcher + "|Read" },
		"star matcher":  func(g, h map[string]any) { g["matcher"] = "*" },
	} {
		root := wiredRoot(t)
		mutateClaudePreToolHook(t, root, mutate)
		if p := CheckHarnessWiring(root); len(p) != 0 {
			t.Errorf("%s: false positive %v", name, p)
		}
	}
}

// TestGlobalAndCodexConfigCannotDisableHooks kiểm tra ~/.claude/settings.json tắt hook và config.toml của Codex (dự án/toàn cục) tắt hook đều bị phát hiện.
func TestGlobalAndCodexConfigCannotDisableHooks(t *testing.T) {
	home := isolateHarnessHome(t)
	root := wiredRoot(t)
	_ = os.MkdirAll(filepath.Join(home, ".claude"), 0o755)
	_ = os.WriteFile(filepath.Join(home, ".claude", "settings.json"), []byte(`{"disableAllHooks":true}`), 0o644)
	_ = os.WriteFile(filepath.Join(root, ".codex", "config.toml"), []byte("# note: hooks = false is fine in a comment\n[features]\ncodex_hooks = false # off\n"), 0o644)
	codexHome := t.TempDir()
	t.Setenv("CODEX_HOME", codexHome)
	_ = os.WriteFile(filepath.Join(codexHome, "config.toml"), []byte("[hooks]\nenabled = \"off\"\n"), 0o644)
	joined := strings.Join(CheckHarnessWiring(root), "\n")
	for _, want := range []string{"disableAllHooks", "features.codex_hooks=false", "hooks.enabled=off"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in:\n%s", want, joined)
		}
	}
	if got := tomlDisabledHookKeys("[features]\ncodex_hooks = true\nmodel = \"x\"\n"); len(got) != 0 {
		t.Errorf("enabled hooks must not be flagged: %v", got)
	}
}

// TestDisableThenRestoreLeavesStickyEvidence kiểm tra tắt hook rồi khôi phục trước verify vẫn bị chặn cho tới khi người dùng xóa nhật ký.
func TestDisableThenRestoreLeavesStickyEvidence(t *testing.T) {
	isolateHarnessHome(t)
	root := wiredRoot(t)
	mutateClaudePreToolHook(t, root, func(g, h map[string]any) { g["matcher"] = "NoSuchTool" })
	if p := CheckAndRecordHarnessWiring(root); len(p) == 0 {
		t.Fatal("tampering must be detected at hook time")
	}
	if _, _, err := WriteHarnessWiring(root, "all"); err != nil {
		t.Fatal(err)
	}
	if p := CheckHarnessWiring(root); len(p) != 0 {
		t.Fatalf("restored wiring is clean right now, got %v", p)
	}
	err := HarnessWiringError(root)
	if err == nil || !strings.Contains(err.Error(), "harness_tamper.log") {
		t.Fatalf("restored-after-tamper must still block, got %v", err)
	}
	ClearHarnessTamper(root)
	if err := HarnessWiringError(root); err != nil {
		t.Fatalf("after human clears the log it must pass, got %v", err)
	}
}

// TestKeyDirectoryAccessBlocked kiểm tra lệnh shell đọc/ghi thư mục khóa HMAC (kể cả chèn ký tự thoát/nháy) bị coi như đụng .sen.
func TestKeyDirectoryAccessBlocked(t *testing.T) {
	for _, cmd := range []string{
		`Get-Content $env:APPDATA\sen-vn\keys\abc.key`,
		`type "%APPDATA%\sen-vn"\keys\abc.key`,
		"cat ~/.config/sen-vn/`keys/abc.key",
		`python -c "open('/home/u/.config/sen-vn//keys/a.key').read()"`,
	} {
		if !commandTouchesDotSen(cmd) {
			t.Errorf("key dir access not blocked: %s", cmd)
		}
	}
	if commandTouchesDotSen(`go test ./internal/senvn/...`) {
		t.Errorf("unrelated command flagged")
	}
}

// TestSenArgsGateReasonIgnoresMetacharacterArgs kiểm tra hàm cổng argv dùng chung vẫn bắt cờ sau đối số có ; | ' .
func TestSenArgsGateReasonIgnoresMetacharacterArgs(t *testing.T) {
	for _, args := range [][]string{
		{"status", "x;", "--decide", "all=approve"},
		{"status", "'", "--autonomy", "on"},
		{"done", "a|b", "--skip-security"},
	} {
		if SenArgsGateReason(args) == "" {
			t.Errorf("gate missed %q", args)
		}
	}
	if SenArgsGateReason([]string{"status", "--decisions"}) != "" {
		t.Errorf("read-only --decisions must not be gated")
	}
}
