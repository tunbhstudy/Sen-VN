// Tệp gate_test.go kiểm thử cổng DOC-001 tương xứng (AuditForGate): thiếu README chỉ nhắc nhở, lệch CHANGELOG chỉ chặn ở bước bàn giao.
package docsync

import (
	"os"
	"path/filepath"
	"testing"
)

// TestAuditForGateMissingReadmeIsAdvisoryOnly đảm bảo dự án không có README không bị chặn ở cả verify lẫn done.
func TestAuditForGateMissingReadmeIsAdvisoryOnly(t *testing.T) {
	tmp := t.TempDir()
	for _, delivery := range []bool{false, true} {
		res, err := AuditForGate(tmp, delivery)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(res.Blocking) != 0 {
			t.Fatalf("delivery=%v: missing README must not block, got %+v", delivery, res.Blocking)
		}
		if len(res.Advisories) != 2 {
			t.Fatalf("delivery=%v: expected 2 advisories, got %+v", delivery, res.Advisories)
		}
	}
}

// TestAuditForGateChangelogMismatchBlocksOnlyAtDelivery đảm bảo lệch CHANGELOG<->README chỉ chặn khi sen done.
func TestAuditForGateChangelogMismatchBlocksOnlyAtDelivery(t *testing.T) {
	tmp := t.TempDir()
	cl := "## [v2.0.0] - 2026-12-14\n- **Mission Orchestrator**: thêm `sen-mission` điều phối.\n"
	_ = os.WriteFile(filepath.Join(tmp, "CHANGELOG.md"), []byte(cl), 0o644)
	_ = os.WriteFile(filepath.Join(tmp, "README.md"), []byte("# Demo\nNothing here.\n"), 0o644)

	verifyRes, err := AuditForGate(tmp, false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(verifyRes.Blocking) != 0 {
		t.Fatalf("verify step must never block on doc sync, got %+v", verifyRes.Blocking)
	}

	doneRes, err := AuditForGate(tmp, true)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(doneRes.Blocking) == 0 {
		t.Fatalf("expected delivery gate to block on CHANGELOG topic missing from README.md only project")
	}

	// Sau khi README.md được cập nhật đầy đủ chủ đề thì không còn chặn.
	_ = os.WriteFile(filepath.Join(tmp, "README.md"), []byte("# Demo\nMission Orchestrator via sen-mission.\n"), 0o644)
	fixedRes, err := AuditForGate(tmp, true)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(fixedRes.Blocking) != 0 {
		t.Fatalf("expected no blocking after README sync, got %+v", fixedRes.Blocking)
	}
}
