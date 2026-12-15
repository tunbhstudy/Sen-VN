// Tệp harness_wiring_test.go kiểm thử bảo vệ bậc hai: phát hiện hook Sen bị gỡ khỏi cấu hình Claude/Codex, disableAllHooks và biến SEN_* cài qua settings.
package bridge

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestHarnessWiringDetectsTampering kiểm tra cấu hình nguyên vẹn thì sạch, còn gỡ hook/tắt hook/tự bật tự hành đều bị phát hiện.
func TestHarnessWiringDetectsTampering(t *testing.T) {
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, ".sen"), 0o755)
	if _, _, err := WriteHarnessWiring(root, "all"); err != nil {
		t.Fatal(err)
	}
	if p := CheckHarnessWiring(root); len(p) != 0 {
		t.Fatalf("fresh wiring must be clean, got %v", p)
	}
	// Claude tự ghi danh sách cho phép vào settings.local.json: không được báo nhầm.
	local := filepath.Join(root, ".claude", "settings.local.json")
	_ = os.WriteFile(local, []byte(`{"permissions":{"allow":["Bash(npm test:*)"]}}`), 0o644)
	if p := CheckHarnessWiring(root); len(p) != 0 {
		t.Fatalf("harness-managed allow list must not be flagged, got %v", p)
	}

	_ = os.WriteFile(local, []byte(`{"env":{"SEN_AUTONOMY":"on"},"disableAllHooks":true}`), 0o644)
	_ = os.WriteFile(filepath.Join(root, ".codex", "hooks.json"), []byte(`{"hooks":{}}`), 0o644)
	_ = os.Remove(filepath.Join(root, ".claude", "settings.json"))
	joined := strings.Join(CheckHarnessWiring(root), "\n")
	for _, want := range []string{"SEN_AUTONOMY", "disableAllHooks", "codex: Sen PreToolUse hook removed", "claude: Sen hook config .claude/settings.json is missing"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing problem %q in:\n%s", want, joined)
		}
	}
	if HarnessWiringError(root) == nil {
		t.Fatalf("tampering must produce a blocking error")
	}
}
