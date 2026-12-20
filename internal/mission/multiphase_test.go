// Tệp multiphase_test.go kiểm thử Đợt 3: luồng 2/3 pha của `sen mission`, chọn Reviewer chéo model, ký HMAC biên bản review (H3), cơ chế quay lại khi REJECT và trần --max-turns.
package mission

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"time"
)

// stubNamedBackend mô phỏng một backend agent có tên và kịch bản phản hồi theo từng lượt gọi.
type stubNamedBackend struct {
	name    string
	outputs []string
	calls   int
}

// Name trả về tên backend giả lập.
func (s *stubNamedBackend) Name() string { return s.name }

// Run trả về chuỗi phản hồi kế tiếp trong kịch bản kiểm thử.
func (s *stubNamedBackend) Run(_ context.Context, _, _ string, _ io.Writer) (string, error) {
	idx := s.calls
	s.calls++
	if idx < len(s.outputs) {
		return s.outputs[idx], nil
	}
	return "VERDICT: PASS", nil
}

// TestMultiphase_CrossModelReviewerRejectThenPassAndSignedH3 xác minh Implementer (claude) -> Reviewer khác model (codex) REJECT vòng 1, PASS vòng 2 và ký HMAC hợp lệ.
func TestMultiphase_CrossModelReviewerRejectThenPassAndSignedH3(t *testing.T) {
	root := t.TempDir()
	claude := &stubNamedBackend{name: "claude", outputs: []string{"impl round 1", "impl round 2"}}
	codex := &stubNamedBackend{name: "codex", outputs: []string{"Missing edge case\nVERDICT: REJECT", "All edge cases covered\nVERDICT: PASS"}}

	m := &Mission{
		ID:             "261219-223000",
		Root:           root,
		Goal:           "Implement feature with independent review",
		Agents:         []string{"claude", "codex"},
		ReviewRequired: true,
		WorkflowTier:   "WF_FAST",
		Permission:     PermissionSafe,
		Items:          []Item{{Index: 1, Text: "Add endpoint", Status: ItemPending}},
	}
	var logBuf bytes.Buffer
	h := Hooks{
		Inspect: func(prefix string) (LedgerView, error) {
			return LedgerView{Verified: []string{prefix + "-T1"}}, nil
		},
		Now: func() time.Time { return time.Date(2026, 12, 19, 22, 30, 0, 0, time.UTC) },
		Log: &logBuf,
	}
	if err := Run(context.Background(), m, []Backend{claude, codex}, h, Options{AgentTimeout: 5 * time.Second}); err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	it := m.Items[0]
	if it.Status != ItemDone || it.RejectCount != 1 || it.ReviewVerdict != ReviewPass {
		t.Fatalf("expected DONE after 1 reject, got status=%s reject=%d verdict=%s", it.Status, it.RejectCount, it.ReviewVerdict)
	}
	if it.Reviewer == it.Agent {
		t.Fatalf("expected cross-model reviewer != implementer, got impl=%s rev=%s", it.Agent, it.Reviewer)
	}
	if !VerifyReviewEvidence(root, m.ID, it.Index, it.Agent, it.Reviewer, it.ReviewVerdict, it.ReviewSig) {
		t.Fatalf("H3: expected valid HMAC signature on runner-signed review evidence, got %q", it.ReviewSig)
	}
	if rep := BuildReport(m); !strings.Contains(rep, "PASS") || !strings.Contains(rep, "bác: 1") {
		t.Fatalf("expected review summary in REPORT.md, got:\n%s", rep)
	}
}

// TestMultiphase_ThreePhaseAndMaxTurnsBudgetCap xác minh chế độ 3 pha (WF_CRITICAL) chạy pha Contract Test-Author và dừng an toàn khi chạm trần --max-turns.
func TestMultiphase_ThreePhaseAndMaxTurnsBudgetCap(t *testing.T) {
	root := t.TempDir()
	claude := &stubNamedBackend{name: "claude", outputs: []string{"done"}}
	codex := &stubNamedBackend{name: "codex", outputs: []string{"contract tests written"}}

	m := &Mission{
		ID:             "261219-223500",
		Root:           root,
		Goal:           "Critical auth module",
		Agents:         []string{"claude", "codex"},
		ReviewRequired: true,
		WorkflowTier:   "WF_CRITICAL",
		MaxTurns:       1,
		Permission:     PermissionSafe,
		Items:          []Item{{Index: 1, Text: "Harden auth", Status: ItemPending}},
	}
	h := Hooks{
		Inspect: func(prefix string) (LedgerView, error) { return LedgerView{}, nil },
		Now:     func() time.Time { return time.Date(2026, 12, 19, 22, 35, 0, 0, time.UTC) },
	}
	if err := Run(context.Background(), m, []Backend{claude, codex}, h, Options{AgentTimeout: 5 * time.Second}); err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if m.Status != StatusBudget || !m.Items[0].ContractDone || m.TotalTurns != 1 {
		t.Fatalf("expected BUDGET_STOPPED after 1 contract turn, got status=%s contract=%v turns=%d", m.Status, m.Items[0].ContractDone, m.TotalTurns)
	}
	// ParseReviewVerdict phải fail-closed về REJECT khi thiếu dòng VERDICT: PASS.
	if v, _ := ParseReviewVerdict("Looks mostly okay but no explicit verdict line"); v != ReviewReject {
		t.Fatalf("expected fail-closed REJECT when VERDICT: PASS missing, got %q", v)
	}
}
