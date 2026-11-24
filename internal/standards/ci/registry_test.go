// Tệp registry_test.go kiểm thử nạp gói quy chuẩn Git/CI nhúng SEN-STD-CI-001 v1.0.0.
package ci_test

import (
	"strings"
	"testing"

	"github.com/developerfs0110/Sen-VN/internal/standards/ci"
)

// TestLoadRulepack_V100 xác minh manifest.json, standard.md và CI_CHANGELOG.md của SEN-STD-CI-001 v1.0.0 nạp hợp lệ.
func TestLoadRulepack_V100(t *testing.T) {
	rp, err := ci.LoadRulepack("1.0.0")
	if err != nil {
		t.Fatalf("LoadRulepack(1.0.0): %v", err)
	}
	if rp.StandardID != ci.StandardID || rp.Version != "1.0.0" || rp.MaxCIRepairRounds != 3 {
		t.Fatalf("unexpected CI rulepack metadata: %+v", rp)
	}
	md, err := ci.LoadStandardMarkdown("1.0.0")
	if err != nil || !strings.Contains(md, "SEN-STD-CI-001") {
		t.Fatalf("LoadStandardMarkdown failed: err=%v", err)
	}
	if !strings.Contains(ci.ChangelogMarkdown(), "[1.0.0]") {
		t.Fatalf("CI_CHANGELOG.md missing [1.0.0]")
	}
}
