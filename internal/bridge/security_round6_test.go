// Tệp security_round6_test.go kiểm thử đối kháng vòng 6 cho lớp bridge: cấu hình giả không hạ được tự hành (bản sao ngoài workspace), tự hành dừng ở git root, matcher có khoảng trắng và binary giả ngoài dự án bị bắt, và các trường hợp từng báo nhầm.
package bridge

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// TestForgedConfigCannotLowerMirroredAutonomy kiểm tra agent ghi đè .sen/config.json (không có khóa) không tắt được tự hành người dùng đã bật.
func TestForgedConfigCannotLowerMirroredAutonomy(t *testing.T) {
	isolateHarnessMirror(t)
	t.Setenv("SEN_AUTONOMY", "off")
	root := t.TempDir()
	if err := workspace.SaveSignedConfig(root, workspace.RuntimeConfig{Version: "1.3", Autonomy: "on"}); err != nil {
		t.Fatal(err)
	}
	if err := RecordAutonomyMirror(root, true); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(root, ".sen", "config.json"), []byte(`{"version":"1.3","autonomy":"off","git_auto_push_main":true}`), 0o644)
	_ = os.Remove(filepath.Join(root, ".sen", "config.hmac"))
	// v1.10.1 (H1, R4): a forged/unsigned config is never overruled by the mirror alone; autonomy resolves to off
	// (attended, the stricter value) instead of trusting a single source.
	if AutonomyEnabled(root) {
		t.Fatalf("forged config must resolve autonomy to off, not fall back to the mirror alone")
	}
	// The property this test protected in v1.10.0 must survive: the forged state keeps the governance gate fail-closed
	// (in v1.10.0 the mirror kept autonomy on; in v1.10.1 the state is reported unverifiable instead).
	if !AutonomyStateUnverifiable(root) {
		t.Fatalf("forged config + removed signature must leave the autonomy state unverifiable (governance gate fail-closed)")
	}
	// The human repairs the config (sen status --repair-config): config off + signed mirror off -> off.
	if err := workspace.SaveSignedConfig(root, workspace.RuntimeConfig{Version: "1.3", Autonomy: "off"}); err != nil {
		t.Fatal(err)
	}
	if err := RecordAutonomyMirror(root, false); err != nil {
		t.Fatal(err)
	}
	if AutonomyEnabled(root) || AutonomyStateUnverifiable(root) {
		t.Fatalf("after the human repairs the config with autonomy off, autonomy is off and verifiable")
	}
}

// TestAutonomyInheritanceStopsAtGitRoot kiểm tra tự hành ở thư mục Workspace phía trên kho git không lan xuống, còn dự án con trong cùng kho vẫn thừa hưởng.
func TestAutonomyInheritanceStopsAtGitRoot(t *testing.T) {
	isolateHarnessMirror(t)
	t.Setenv("SEN_AUTONOMY", "")
	ws := t.TempDir()
	if err := workspace.SaveSignedConfig(ws, workspace.RuntimeConfig{Version: "1.3", Autonomy: "on"}); err != nil {
		t.Fatal(err)
	}
	repo := filepath.Join(ws, "repo")
	app := filepath.Join(repo, "app")
	_ = os.MkdirAll(filepath.Join(repo, ".git"), 0o755)
	_ = os.MkdirAll(filepath.Join(app, ".sen"), 0o755)
	if AutonomyEnabled(app) {
		t.Fatalf("autonomy of a folder above the git root must not spread into the repo")
	}
	if err := workspace.SaveSignedConfig(repo, workspace.RuntimeConfig{Version: "1.3", Autonomy: "on"}); err != nil {
		t.Fatal(err)
	}
	// v1.10.1 (H1): the signed out-of-workspace mirror must agree with the signed config.
	if err := RecordAutonomyMirror(repo, true); err != nil {
		t.Fatal(err)
	}
	if !AutonomyEnabled(app) {
		t.Fatalf("nested project inside the same repo must inherit the repo's autonomy")
	}
}

// TestRound6HookBypassesDetected kiểm tra matcher có khoảng trắng và binary sen giả ở thư mục ghi được ngoài dự án đều bị phát hiện.
func TestRound6HookBypassesDetected(t *testing.T) {
	isolateHarnessHome(t)
	isolateHarnessMirror(t)
	trusted := t.TempDir()
	prev := protectedInstallDirs
	protectedInstallDirs = func() []string { return []string{trusted} }
	t.Cleanup(func() { protectedInstallDirs = prev })
	decoy := filepath.Join(t.TempDir(), "sen.exe")
	cases := map[string]func(g, h map[string]any){
		"trailing spaces": func(g, h map[string]any) {
			g["matcher"] = "Bash |PowerShell |Edit |Write |MultiEdit |NotebookEdit "
		},
		"leading space": func(g, h map[string]any) { g["matcher"] = " " + claudePreToolUseMatcher },
		"decoy outside project": func(g, h map[string]any) {
			h["command"] = `"` + decoy + `" brief --hook PreToolUse --harness claude`
		},
	}
	for name, mutate := range cases {
		root := wiredRoot(t)
		mutateClaudePreToolHook(t, root, mutate)
		if p := CheckHarnessWiring(root); len(p) == 0 {
			t.Errorf("%s: not detected", name)
		}
	}
	root := wiredRoot(t)
	mutateClaudePreToolHook(t, root, func(g, h map[string]any) {
		h["command"] = `"` + filepath.Join(trusted, "Sen", "sen.exe") + `" brief --hook PreToolUse --harness claude`
	})
	if p := CheckHarnessWiring(root); len(p) != 0 {
		t.Errorf("binary under an admin-only install dir must be accepted, got %v", p)
	}
}

// TestRound6FalsePositivesFixed kiểm tra bản sen giống hệt tệp đang chạy ở gốc dự án và lệnh chỉ đọc CODEX_HOME không bị chặn nhầm; gán biến thì vẫn bị chặn; CLAUDE_CONFIG_DIR được kiểm thêm.
func TestRound6FalsePositivesFixed(t *testing.T) {
	isolateHarnessHome(t)
	isolateHarnessMirror(t)
	root := wiredRoot(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(exe)
	_ = os.WriteFile(filepath.Join(root, "sen.exe"), data, 0o755)
	if p := CheckHarnessWiring(root); len(p) != 0 {
		t.Errorf("identical sen build at root must not be flagged, got %v", p)
	}
	_ = os.WriteFile(filepath.Join(root, "sen.exe"), []byte("MZ fake"), 0o755)
	if p := CheckHarnessWiring(root); len(p) == 0 {
		t.Errorf("a different sen.exe at root must still be flagged")
	}
	for _, cmd := range []string{`echo %CODEX_HOME%`, `Write-Output $env:CLAUDE_CONFIG_DIR`, `ls "$CODEX_HOME"`} {
		if r := commandOverridesProtectedEnv(cmd); r != "" {
			t.Errorf("read-only %q wrongly blocked: %s", cmd, r)
		}
	}
	for _, cmd := range []string{`$env:CODEX_HOME = 'C:\x'`, `setx CLAUDE_CONFIG_DIR C:\x`, `python -c "import os; os.environ['CODEX_HOME']='x'"`, `CLAUDE_CONFIG_DIR=/tmp/x claude -p hi`} {
		if commandOverridesProtectedEnv(cmd) == "" {
			t.Errorf("assignment %q must be blocked", cmd)
		}
	}
	fresh := wiredRoot(t)
	alt := t.TempDir()
	_ = os.WriteFile(filepath.Join(alt, "settings.json"), []byte(`{"disableAllHooks":true}`), 0o644)
	t.Setenv("CLAUDE_CONFIG_DIR", alt)
	if p := CheckHarnessWiring(fresh); len(p) == 0 {
		t.Errorf("env-pointed Claude config dir must be checked in addition to the default")
	}
}
