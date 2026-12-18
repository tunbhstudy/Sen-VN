// Tệp comment_bypass_test.go kiểm thử đối kháng lỗ hổng chèn chú thích // NODE_ENV để lách quy tắc SEC-SHORTCUT-02.
package security_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/developerfs0110/Sen-VN/internal/standards/security"
)

// TestSecShortcut02CannotBeBypassedByNodeEnvComment xác minh chuỗi fallback bí mật kèm chú thích // NODE_ENV vẫn bị SEC-SHORTCUT-02 bắt giữ.
func TestSecShortcut02CannotBeBypassedByNodeEnvComment(t *testing.T) {
	dir := t.TempDir()
	src := "const jwtSecret = process.env.JWT_SECRET || \"hardcoded-dev-secret\"; // NODE_ENV\n"
	if err := os.WriteFile(filepath.Join(dir, "auth.js"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	rep, err := security.AuditProjectFiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Passed {
		t.Fatalf("expected SEC-SHORTCUT-02 to catch fallback secret despite // NODE_ENV comment")
	}
	found := false
	for _, f := range rep.Findings {
		if f.RuleID == "SEC-SHORTCUT-02" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected SEC-SHORTCUT-02 finding, got: %+v", rep.Findings)
	}
}
