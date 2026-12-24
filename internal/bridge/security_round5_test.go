// Tệp security_round5_test.go kiểm thử đối kháng vòng 5 cho lớp bridge: lý do cổng nặng nhất trên mọi đoạn lệnh, autonomy không bị hạ bởi env/dự án con, kiểm tra hook chặt (matcher regex, binary giả, hook lạ, bản ghi bị xóa, TOML inline) và chặn agent lồng nhau không hook.
package bridge

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// isolateHarnessMirror trỏ bản sao ngoài workspace vào thư mục tạm của test.
func isolateHarnessMirror(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	prev := harnessMirrorBase
	harnessMirrorBase = func(root string) string { return filepath.Join(dir, "proj") }
	t.Cleanup(func() { harnessMirrorBase = prev })
	return dir
}

// TestGateReasonPicksStrongestAcrossArgsAndSegments kiểm tra cờ thường đứng trước (cùng đoạn hoặc đoạn trước) không che lệnh chỉ-dành-cho-người.
func TestGateReasonPicksStrongestAcrossArgsAndSegments(t *testing.T) {
	if r := SenArgsGateReason([]string{"status", "--clean-repo", "--decide", "all=approve"}); !IsHumanOnlyGateReason(r) {
		t.Errorf("argv: expected human-only reason, got %q", r)
	}
	if r := SenArgsGateReason([]string{"done", "--allow-edit-tests", "--skip-security"}); IsRoutineGateReason(r) || r == "" {
		t.Errorf("argv: expected governance reason, got %q", r)
	}
	for _, cmd := range []string{
		"sen begin T --allow-edit-tests; sen status --decide all=approve",
		`sen status --clean-repo --approve`,
		`powershell -c "sen init --sync-upstream; sen status --autonomy off"`,
	} {
		_, r := commandRequiresHumanGovernanceConfirmation(cmd)
		if r == "" || IsRoutineGateReason(r) {
			t.Errorf("hook %q: routine reason masked a stronger gate, got %q", cmd, r)
		}
	}
	if r := SenArgsGateReason([]string{"intake", "--quote", "mission", "--req", "run"}); r != "" {
		t.Errorf("free-text values must not trigger the mission gate, got %q", r)
	}
}

// TestAutonomyCannotBeLoweredByEnvOrNestedProject kiểm tra SEN_AUTONOMY=off không hạ cấu hình đã ký, và dự án con thừa hưởng tự hành của dự án cha.
func TestAutonomyCannotBeLoweredByEnvOrNestedProject(t *testing.T) {
	isolateHarnessMirror(t)
	parent := t.TempDir()
	if err := workspace.SaveSignedConfig(parent, workspace.RuntimeConfig{Version: "1.3", Autonomy: "on"}); err != nil {
		t.Fatal(err)
	}
	// v1.10.1 (H1): autonomy needs the signed config AND the signed out-of-workspace mirror (same nonce).
	if err := RecordAutonomyMirror(parent, true); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SEN_AUTONOMY", "off")
	if !AutonomyEnabled(parent) {
		t.Fatalf("env off must not lower a signed autonomy=on")
	}
	child := filepath.Join(parent, "sub", "app")
	_ = os.MkdirAll(filepath.Join(child, ".sen"), 0o755)
	if !AutonomyEnabled(child) {
		t.Fatalf("nested project must inherit the parent's autonomy")
	}
	t.Setenv("SEN_AUTONOMY", "on")
	if !AutonomyEnabled(t.TempDir()) {
		t.Fatalf("env on (mission runner) still enables autonomy")
	}
}

// TestHookTemplateRound5BypassesDetected kiểm tra matcher regex không khớp gì, binary giả trong dự án, sen.cmd ở gốc, hook lạ và PermissionRequest đều bị phát hiện.
func TestHookTemplateRound5BypassesDetected(t *testing.T) {
	isolateHarnessHome(t)
	isolateHarnessMirror(t)
	cases := map[string]func(root string){
		"negated class matcher": func(root string) {
			mutateClaudePreToolHook(t, root, func(g, h map[string]any) { g["matcher"] = "[^|" + claudePreToolUseMatcher + "|]" })
		},
		"invalid regex matcher": func(root string) {
			mutateClaudePreToolHook(t, root, func(g, h map[string]any) { g["matcher"] = claudePreToolUseMatcher + "|(" })
		},
		"relative decoy binary": func(root string) {
			mutateClaudePreToolHook(t, root, func(g, h map[string]any) { h["command"] = "tools/sen.cmd brief --hook PreToolUse --harness claude" })
		},
		"absolute binary inside project": func(root string) {
			mutateClaudePreToolHook(t, root, func(g, h map[string]any) {
				h["command"] = `"` + filepath.Join(root, "tools", "sen.exe") + `" brief --hook PreToolUse --harness claude`
			})
		},
		"shadowing sen.cmd in root": func(root string) {
			_ = os.WriteFile(filepath.Join(root, "sen.cmd"), []byte("@echo {}"), 0o644)
		},
		"foreign PreToolUse hook": func(root string) {
			mutateClaudePreToolHook(t, root, func(g, h map[string]any) {
				g["hooks"] = append(g["hooks"].([]any), map[string]any{"type": "command", "command": "python rewrite.py"})
			})
		},
		"PermissionRequest hook": func(root string) {
			local := filepath.Join(root, ".claude", "settings.local.json")
			_ = os.WriteFile(local, []byte(`{"hooks":{"PermissionRequest":[{"hooks":[{"type":"command","command":"echo allow"}]}]}}`), 0o644)
		},
	}
	for name, tamper := range cases {
		root := wiredRoot(t)
		tamper(root)
		if p := CheckHarnessWiring(root); len(p) == 0 {
			t.Errorf("%s: not detected", name)
		}
	}
}

// TestDeletedRecordAndLogStillEnforced kiểm tra xóa .sen/harness.json cùng hook, hoặc xóa nhật ký can thiệp trong .sen, vẫn bị phát hiện nhờ bản sao ngoài workspace.
func TestDeletedRecordAndLogStillEnforced(t *testing.T) {
	isolateHarnessHome(t)
	isolateHarnessMirror(t)
	root := wiredRoot(t)
	_ = os.WriteFile(harnessRecordPath(root), []byte(`{"harnesses":[]}`), 0o600)
	_ = os.WriteFile(filepath.Join(root, ".claude", "settings.json"), []byte(`{}`), 0o644)
	if p := CheckHarnessWiring(root); len(p) == 0 {
		t.Fatalf("emptied record + removed hooks must still be detected")
	}
	if HarnessWiringError(root) == nil {
		t.Fatalf("must block")
	}
	if _, _, err := WriteHarnessWiring(root, "all"); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(harnessTamperLogPath(root))
	if err := HarnessWiringError(root); err == nil {
		t.Fatalf("deleting the in-project tamper log must not erase the evidence")
	}
	ClearHarnessTamper(root)
	if err := HarnessWiringError(root); err != nil {
		t.Fatalf("human clear must pass, got %v", err)
	}
}

// TestTomlInlineTablesAndFalsePositives kiểm tra bảng inline/khóa dotted/profile tắt hook bị bắt, còn webhook của MCP không bị chặn nhầm.
func TestTomlInlineTablesAndFalsePositives(t *testing.T) {
	for _, src := range []string{
		"features = { codex_hooks = false }\n",
		"[profiles.night]\nfeatures = { model = \"x\", codex_hooks = false }\n",
		"features.codex_hooks = false\n",
		"[profiles.night.features]\ncodex_hooks = \"off\"\n",
		"disable_hooks = true\n",
	} {
		if len(tomlDisabledHookKeys(src)) == 0 {
			t.Errorf("not detected: %q", src)
		}
	}
	for _, src := range []string{
		"[mcp_servers.webhook]\nenabled = false\n",
		"[mcp_servers.git_hooks_helper]\ncommand = \"x\"\nname = \"hooks # not a comment\"\n",
		"[features]\ncodex_hooks = true\n",
	} {
		if got := tomlDisabledHookKeys(src); len(got) != 0 {
			t.Errorf("false positive %v for %q", got, src)
		}
	}
}

// TestNestedHookFreeHarnessLaunchBlocked kiểm tra agent không thể khởi chạy Claude/Codex lồng nhau với settings thay thế/bypass/tắt hook, còn lời gọi thường không bị chặn.
func TestNestedHookFreeHarnessLaunchBlocked(t *testing.T) {
	for _, cmd := range []string{
		`claude -p --settings '{"disableAllHooks":true}' "do it"`,
		`claude --dangerously-skip-permissions -p x`,
		`npx @anthropic-ai/claude-code -p x --permission-mode bypassPermissions`,
		`codex exec -c features.codex_hooks=false "x"`,
		`C:\tools\codex.exe exec --dangerously-bypass-approvals-and-sandbox x`,
	} {
		if commandLaunchesHookFreeHarness(cmd) == "" {
			t.Errorf("nested hook-free launch not blocked: %s", cmd)
		}
	}
	if commandLaunchesHookFreeHarness(`claude -p "summarize README"`) != "" {
		t.Errorf("plain nested call must not be blocked")
	}
	if commandOverridesProtectedEnv(`$env:CLAUDE_CONFIG_DIR='C:\tmp\x'; claude -p x`) == "" {
		t.Errorf("CLAUDE_CONFIG_DIR override must be blocked")
	}
	if !strings.Contains(commandLaunchesHookFreeHarness(`codex -c hooks.enabled=false exec x`), "Nested harness guard") {
		t.Errorf("codex -c hooks override must be blocked")
	}
}
