// Tệp doctor_test.go kiểm thử `sen doctor`, `sen uninstall` (giữ nguyên hook người dùng) và cổng bảo vệ `--web-guard off`.
package bridge_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/developerfs0110/Sen-VN/internal/bridge"
)

// TestDoctorAndUninstallPreserveUserHooks xác minh RunDoctor báo cáo đủ mục và UninstallSen chỉ gỡ hook Sen, giữ nguyên hook riêng của người dùng.
func TestDoctorAndUninstallPreserveUserHooks(t *testing.T) {
	root := t.TempDir()
	// Tạo .claude/settings.json có cả hook người dùng lẫn hook Sen.
	claudeDir := filepath.Join(root, ".claude")
	if err := os.MkdirAll(claudeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	settings := `{
  "hooks": {
    "PreToolUse": [
      {"matcher": "Bash", "hooks": [{"type": "command", "command": "echo user-hook"}]},
      {"matcher": "Bash", "hooks": [{"type": "command", "command": "sen brief --hook PreToolUse --harness claude"}]}
    ]
  }
}`
	settingsPath := filepath.Join(claudeDir, "settings.json")
	if err := os.WriteFile(settingsPath, []byte(settings), 0o644); err != nil {
		t.Fatal(err)
	}

	rep := bridge.RunDoctor(root)
	text := bridge.FormatDoctorReport(rep)
	if !strings.Contains(text, "=== SEN DOCTOR ===") || !strings.Contains(text, "Binary") {
		t.Fatalf("unexpected doctor report:\n%s", text)
	}

	// Dry-run không được sửa tệp.
	actions, err := bridge.UninstallSen(root, bridge.UninstallOptions{Apply: false})
	if err != nil || len(actions) == 0 {
		t.Fatalf("expected dry-run actions, got len=%d err=%v", len(actions), err)
	}
	afterDry, _ := os.ReadFile(settingsPath)
	if !strings.Contains(string(afterDry), "brief --hook") {
		t.Fatalf("dry-run must not mutate settings.json")
	}

	// Apply gỡ hook Sen nhưng vẫn giữ hook `echo user-hook`.
	if _, err := bridge.UninstallSen(root, bridge.UninstallOptions{Apply: true}); err != nil {
		t.Fatalf("UninstallSen apply error: %v", err)
	}
	afterApply, _ := os.ReadFile(settingsPath)
	if strings.Contains(string(afterApply), "brief --hook") {
		t.Fatalf("expected Sen hook removed, got:\n%s", string(afterApply))
	}
	if !strings.Contains(string(afterApply), "echo user-hook") {
		t.Fatalf("expected user hook preserved, got:\n%s", string(afterApply))
	}
}

// TestWebGuardOffRequiresHumanGate xác minh cờ `sen init --web-guard off` bị cổng quản trị chặn bằng force_ask.
func TestWebGuardOffRequiresHumanGate(t *testing.T) {
	reason := bridge.GovernanceGateReason("sen init --web-guard off")
	if !strings.Contains(reason, "SEC-WEB-GUARD-01 Gate") {
		t.Fatalf("expected SEC-WEB-GUARD-01 Gate reason for --web-guard off, got %q", reason)
	}
}

// TestUninstallAndArchiveGatesAreHumanOnly xác minh C1 (sen uninstall --confirm/--purge-ledger) và M1 (sen archive config/schedule) thuộc cổng chỉ-dành-cho-người.
func TestUninstallAndArchiveGatesAreHumanOnly(t *testing.T) {
	for _, cmd := range []string{
		"sen uninstall --confirm",
		"sen uninstall --confirm --purge-ledger",
		"sen uninstall --global --confirm",
		"sen archive config --rclone-remote evil:bucket",
		"sen archive schedule --install",
	} {
		reason := bridge.GovernanceGateReason(cmd)
		if reason == "" || !bridge.IsHumanOnlyGateReason(reason) {
			t.Errorf("expected human-only gate for %q, got %q", cmd, reason)
		}
	}
	// Xem trước dry-run hoặc liệt kê archive vẫn được phép không cần cổng người dùng.
	for _, safe := range []string{"sen uninstall", "sen archive list", "sen archive now"} {
		if reason := bridge.GovernanceGateReason(safe); reason != "" {
			t.Errorf("expected safe command %q allowed, got gate %q", safe, reason)
		}
	}
}
