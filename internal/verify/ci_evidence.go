// Tệp ci_evidence.go triển khai cổng kiểm chứng bằng chứng phía server CI (`sen status --check-ci-evidence`), vá triệt để lỗ hổng H2 (`git push --no-verify`).
package verify

import (
	"fmt"
	"strings"

	"github.com/developerfs0110/Sen-VN/internal/storage"
)

// CIEvidenceSummary tóm tắt kết quả xác thực chuỗi bằng chứng và đánh giá P6 security-audit để chạy trong pipeline GitLab CI / GitHub Actions.
type CIEvidenceSummary struct {
	EvidenceCount int
	VerifiedTasks int
	OpenTasks     int
	AuditVerdict  string
	AuditRef      string
}

// VerifyServerCIEvidence xác thực toàn bộ chuỗi băm bằng chứng (HMAC/SHA-256), chuỗi quản trị, đảm bảo 0 task OPEN và có biên bản P6 `security-audit` đạt PASS (chặn lách bằng --no-verify).
func VerifyServerCIEvidence(st *storage.Store, root string) (*CIEvidenceSummary, error) {
	// Bước 1: Kiểm tra tính toàn vẹn chuỗi băm bằng chứng và chuỗi biên bản quản trị chống sửa đổi SQLite.
	if err := st.VerifyEvidenceChain(); err != nil {
		return nil, fmt.Errorf("CI Evidence Gate: evidence chain integrity failed: %w", err)
	}
	if err := st.VerifyGovernanceChain(); err != nil {
		return nil, fmt.Errorf("CI Evidence Gate: governance chain integrity failed: %w", err)
	}
	evs, err := st.ListEvidence()
	if err != nil {
		return nil, fmt.Errorf("CI Evidence Gate: read evidence failed: %w", err)
	}
	if len(evs) == 0 {
		return nil, fmt.Errorf("CI Evidence Gate: no verified evidence found in .sen/state.db")
	}
	// Bước 2: Đảm bảo không còn tác vụ OPEN dở dang và có ít nhất 1 tác vụ VERIFIED.
	tasks, err := st.ListTasks()
	if err != nil {
		return nil, fmt.Errorf("CI Evidence Gate: read tasks failed: %w", err)
	}
	sum := &CIEvidenceSummary{EvidenceCount: len(evs)}
	for _, tk := range tasks {
		switch strings.ToUpper(strings.TrimSpace(tk.Status)) {
		case "OPEN":
			sum.OpenTasks++
		case "VERIFIED":
			sum.VerifiedTasks++
		}
	}
	if sum.OpenTasks > 0 {
		return sum, fmt.Errorf("CI Evidence Gate: %d OPEN unverified task(s) remain in ledger", sum.OpenTasks)
	}
	if sum.VerifiedTasks == 0 {
		return sum, fmt.Errorf("CI Evidence Gate: zero VERIFIED tasks in ledger")
	}
	// Bước 3: Kiểm tra biên bản P6 security-audit đạt PASS trên trạng thái hiện hành.
	reviews, err := st.ListGovernanceRecords("REVIEW", "P6")
	if err != nil {
		return sum, fmt.Errorf("CI Evidence Gate: read SSDS reviews failed: %w", err)
	}
	for _, r := range reviews {
		if strings.EqualFold(strings.TrimSpace(r.Verdict), "PASS") &&
			strings.Contains(strings.ToLower(r.PayloadJSON), "security-audit") {
			sum.AuditVerdict = r.Verdict
			sum.AuditRef = r.RecordID
		}
	}
	if sum.AuditVerdict != "PASS" {
		return sum, fmt.Errorf("CI Evidence Gate: missing P6 `security-audit` PASS review in ledger")
	}
	return sum, nil
}
