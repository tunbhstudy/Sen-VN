// Tệp security_hardening_test.go kiểm thử đối kháng các lỗ hổng do security-audit độc lập phát hiện ở v1.8: tự duyệt qua lệnh sen ngụy trang, gỡ hook Harness, mission lồng nhau, patch nhiều tệp quan trọng và ghi tệp mù.
package bridge

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/developerfs0110/Sen-VN/internal/autonomy"
)

// newAutonomyRoot tạo dự án tạm có thư mục .sen và bật tự hành qua biến môi trường.
func newAutonomyRoot(t *testing.T) string {
	t.Helper()
	t.Setenv("SEN_AUTONOMY", "on")
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, ".sen"), 0o755)
	return root
}

// TestC1DisguisedSenSelfApprovalNeverAutoAllowed kiểm tra lệnh sen bị bọc nháy/backtick/đường dẫn/.ps1 không bao giờ được tự cho phép khi tự hành.
func TestC1DisguisedSenSelfApprovalNeverAutoAllowed(t *testing.T) {
	root := newAutonomyRoot(t)
	humanOnly := []string{
		`"sen" status --decide all=approve`,
		`& "C:\x\sen.exe" status --decide D-1=approve`,
		`./bin/sen.ps1 status --autonomy on`,
		"sen status --de`cide all=approve",
		`'sen' mission start --goal x --permission bypass --detach`,
	}
	for _, cmd := range humanOnly {
		if p := permissionOf(runHarnessHook(t, root, "PreToolUse", "claude", claudeShellPayload(root, cmd))); p != "ask" {
			t.Errorf("%q must require the human (ask), got %q", cmd, p)
		}
	}
	governance := []string{
		`"sen" done --skip-security --push`,
		`"sen" status --approve`,
		`& ".\bin\sen.cmd" status --sync-baseline`,
	}
	for _, cmd := range governance {
		if p := permissionOf(runHarnessHook(t, root, "PreToolUse", "claude", claudeShellPayload(root, cmd))); p != "deny" {
			t.Errorf("%q governance self-approval must be denied/deferred, got %q", cmd, p)
		}
	}
}

// TestC3MissionLaunchGatedWithoutAutonomy kiểm tra agent trong phiên thường cũng không thể tự khởi chạy mission (lõi force_ask -> ask).
func TestC3MissionLaunchGatedWithoutAutonomy(t *testing.T) {
	t.Setenv("SEN_AUTONOMY", "off")
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, ".sen"), 0o755)
	for _, cmd := range []string{"sen mission start --goal x --permission bypass --detach", `powershell -c "sen mission run 261214-230000"`} {
		if p := permissionOf(runHarnessHook(t, root, "PreToolUse", "claude", claudeShellPayload(root, cmd))); p != "ask" {
			t.Errorf("%q must ask the human, got %q", cmd, p)
		}
	}
	if p := permissionOf(runHarnessHook(t, root, "PreToolUse", "claude", claudeShellPayload(root, "sen mission status"))); p == "ask" || p == "deny" {
		t.Errorf("read-only mission status must not be gated, got %q", p)
	}
}

// TestC2HookConfigTamperBypassesBlocked kiểm tra các biến thể lách bảo vệ tệp cấu hình hook qua shell và qua đường dẫn ghi tệp.
func TestC2HookConfigTamperBypassesBlocked(t *testing.T) {
	t.Setenv("SEN_AUTONOMY", "off")
	root := t.TempDir()
	for _, cmd := range []string{
		`cd .claude; Set-Content settings.local.json '{}'`,
		`python -c "open('.claude/settings.json','w').write('{}')"`,
		`git checkout HEAD~5 -- .claude/settings.json`,
		"Set-Content .co`dex/hooks.json '{}'",
		`node -e "require('fs').writeFileSync('.codex/config.toml','')"`,
	} {
		if p := permissionOf(runHarnessHook(t, root, "PreToolUse", "claude", claudeShellPayload(root, cmd))); p != "deny" {
			t.Errorf("%q must be denied, got %q", cmd, p)
		}
	}
	for _, p := range []string{".claude/./settings.json", ".claude//settings.json", ".claude/settings.json.", ".claude/settings.json::$DATA", `.CLAUDE\settings.local.json `} {
		if !isHarnessHookConfigPath(p) {
			t.Errorf("path %q must be recognised as a hook config", p)
		}
	}
	if isHarnessHookConfigPath("docs/claude-settings.json") {
		t.Errorf("unrelated file must not be treated as hook config")
	}
	if p := permissionOf(runHarnessHook(t, root, "PreToolUse", "claude", claudeShellPayload(root, "Get-Content .claude/settings.json | Select-String hooks"))); p == "deny" {
		t.Errorf("read-only viewing must stay allowed")
	}
}

// TestS4AutonomyEnvOverrideProtected kiểm tra agent không thể tự đặt SEN_AUTONOMY/SEN_HARNESS để bật tự hành cho phiên con.
func TestS4AutonomyEnvOverrideProtected(t *testing.T) {
	t.Setenv("SEN_AUTONOMY", "off")
	root := t.TempDir()
	for _, cmd := range []string{`$env:SEN_AUTONOMY='on'; claude -p "x"`, `SEN_AUTONOMY=on claude -p x`, `set SEN_HARNESS=agy`} {
		if p := permissionOf(runHarnessHook(t, root, "PreToolUse", "claude", claudeShellPayload(root, cmd))); p != "deny" {
			t.Errorf("%q must be denied, got %q", cmd, p)
		}
	}
}

// TestC6PatchWithSeveralCriticalFilesNeedsFullApproval kiểm tra duyệt một tệp không kéo theo tệp quan trọng khác trong cùng patch.
func TestC6PatchWithSeveralCriticalFilesNeedsFullApproval(t *testing.T) {
	cat, target := classifyTargets(toolTargets{Tool: "apply_patch", Paths: []string{"src/a.go", ".env", "db/migrations/002_drop.sql"}, IsWrite: true})
	if cat != autonomy.CatSecret || !strings.Contains(target, ".env") || !strings.Contains(target, "002_drop.sql") || strings.Contains(target, "a.go") {
		t.Fatalf("all critical paths must be part of the decision target, got cat=%s target=%s", cat, target)
	}
	only, _ := classifyTargets(toolTargets{Tool: "apply_patch", Paths: []string{".env"}, IsWrite: true})
	_, both := classifyTargets(toolTargets{Tool: "apply_patch", Paths: []string{".env", "db/migrations/002_drop.sql"}, IsWrite: true})
	if autonomy.Fingerprint("apply_patch", ".env", only) == autonomy.Fingerprint("apply_patch", both, only) {
		t.Fatalf("approving .env alone must not authorize a patch that also touches a migration")
	}
}

// TestS1WriteToolWithoutTargetFailsClosed kiểm tra công cụ ghi không xác định được tệp đích bị chặn khi tự hành.
func TestS1WriteToolWithoutTargetFailsClosed(t *testing.T) {
	root := newAutonomyRoot(t)
	payload := `{"session_id":"s","hook_event_name":"PreToolUse","cwd":` + jsonQuote(root) + `,"tool_name":"apply_patch","tool_input":{"command":"weird shape"}}`
	if p := permissionOf(runHarnessHook(t, root, "PreToolUse", "codex", payload)); p != "deny" {
		t.Fatalf("write without a resolvable target must be denied under autonomy, got %q", p)
	}
}

// TestS2WriteStdinIsGuarded kiểm tra ký tự gõ vào phiên shell (write_stdin của Codex) cũng qua bộ lọc lệnh.
func TestS2WriteStdinIsGuarded(t *testing.T) {
	root := newAutonomyRoot(t)
	payload := `{"session_id":"s","hook_event_name":"PreToolUse","cwd":` + jsonQuote(root) + `,"tool_name":"write_stdin","tool_input":{"session_id":1,"chars":"sen status --decide all=approve\n"}}`
	if p := permissionOf(runHarnessHook(t, root, "PreToolUse", "codex", payload)); p != "ask" {
		t.Fatalf("write_stdin carrying a human-only sen command must ask, got %q", p)
	}
}
