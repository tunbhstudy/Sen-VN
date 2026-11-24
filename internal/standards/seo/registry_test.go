// Tệp registry_test.go kiểm thử nạp gói quy chuẩn SEO nhúng SEN-STD-SEO-001 v1.0.0.
package seo_test

import (
	"strings"
	"testing"

	"github.com/developerfs0110/Sen-VN/internal/standards/seo"
)

// TestLoadRulepack_V100 xác minh manifest.json, standard.md và SEO_CHANGELOG.md của SEN-STD-SEO-001 v1.0.0 nạp hợp lệ.
func TestLoadRulepack_V100(t *testing.T) {
	rp, err := seo.LoadRulepack("1.0.0")
	if err != nil {
		t.Fatalf("LoadRulepack(1.0.0): %v", err)
	}
	if rp.StandardID != seo.StandardID || rp.Version != "1.0.0" {
		t.Fatalf("unexpected rulepack metadata: %+v", rp)
	}
	if len(rp.Rules) < 17 {
		t.Fatalf("expected at least 17 SEO rules (12 REQUIRED + 5 RECOMMENDED), got %d", len(rp.Rules))
	}
	md, err := seo.LoadStandardMarkdown("1.0.0")
	if err != nil || !strings.Contains(md, "SEN-STD-SEO-001") {
		t.Fatalf("LoadStandardMarkdown failed: err=%v", err)
	}
	if !strings.Contains(seo.ChangelogMarkdown(), "[1.0.0]") {
		t.Fatalf("SEO_CHANGELOG.md missing [1.0.0]")
	}
}
