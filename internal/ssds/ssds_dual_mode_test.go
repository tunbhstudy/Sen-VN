// Tệp ssds_dual_mode_test.go kiểm thử quy chuẩn SSDS v1.1.0, bậc WF_FAST và cơ chế nhận diện Dual-Mode tự động.
package ssds_test

import (
	"testing"

	"github.com/developerfs0110/Sen-VN/internal/ssds"
)

// TestSSDSRegistry_V100RemainsImmutableAndV110LoadsWFFast xác minh v1.0.0 giữ nguyên bất biến và v1.1.0 hỗ trợ đầy đủ WF_FAST.
func TestSSDSRegistry_V100RemainsImmutableAndV110LoadsWFFast(t *testing.T) {
	rp10, err := ssds.LoadRulepack("1.0.0")
	if err != nil {
		t.Fatalf("LoadRulepack(1.0.0): %v", err)
	}
	if _, hasFast := rp10.Workflows["WF_FAST"]; hasFast {
		t.Fatalf("SSDS v1.0.0 must remain immutable without WF_FAST")
	}

	rp11, err := ssds.LoadRulepack("1.1.0")
	if err != nil {
		t.Fatalf("LoadRulepack(1.1.0): %v", err)
	}
	fastPhases, ok := rp11.Workflows["WF_FAST"]
	if !ok || len(fastPhases) != 2 || fastPhases[0] != "P5" || fastPhases[1] != "P6" {
		t.Fatalf("expected SSDS v1.1.0 WF_FAST=[P5 P6], got %v", fastPhases)
	}
	p6, ok := rp11.PhaseByID("P6")
	if !ok {
		t.Fatalf("missing P6 in SSDS v1.1.0")
	}
	if len(p6.EffectiveDeliverables("WF_FAST")) != 0 {
		t.Fatalf("expected empty P6 deliverables in WF_FAST, got %v", p6.EffectiveDeliverables("WF_FAST"))
	}
	if p6.EffectiveRequiresUserApproval("WF_FAST") {
		t.Fatalf("expected P6 RequiresUserApproval=false in WF_FAST")
	}
	if !p6.EffectiveRequiresUserApproval("WF_STANDARD") {
		t.Fatalf("expected P6 RequiresUserApproval=true in WF_STANDARD")
	}
	if ssds.BundledLatestVersion != "1.1.0" {
		t.Fatalf("expected BundledLatestVersion=1.1.0, got %q", ssds.BundledLatestVersion)
	}
}
