// Tệp registry_test.go kiểm thử nạp gói quy chuẩn comment mã nguồn SEN-STD-CODE-001 v1.0.0.
package comment_test

import (
	"strings"
	"testing"

	"github.com/developerfs0110/Sen-VN/internal/standards/comment"
)

// TestLoadRulepack_V100 xác minh manifest.json, standard.md và CODE_CHANGELOG.md của SEN-STD-CODE-001 v1.0.0 nạp chính xác.
func TestLoadRulepack_V100(t *testing.T) {
	rp, err := comment.LoadRulepack("1.0.0")
	if err != nil {
		t.Fatalf("LoadRulepack(1.0.0): %v", err)
	}
	if rp.StandardID != comment.StandardID || rp.Version != "1.0.0" {
		t.Fatalf("unexpected rulepack metadata: %+v", rp)
	}
	if len(rp.Rules) < 5 {
		t.Fatalf("expected >= 5 comment rules (CMT-FILE/FUNC/SYNC/BLOCK/NOISE), got %d", len(rp.Rules))
	}
	md, err := comment.LoadStandardMarkdown("1.0.0")
	if err != nil || !strings.Contains(md, "SEN-STD-CODE-001") {
		t.Fatalf("LoadStandardMarkdown failed: err=%v", err)
	}
	if !strings.Contains(comment.ChangelogMarkdown(), "[1.0.0]") {
		t.Fatalf("CODE_CHANGELOG.md missing [1.0.0]")
	}
}
