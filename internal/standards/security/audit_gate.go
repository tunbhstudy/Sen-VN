// Tệp audit_gate.go cung cấp bộ kiểm tra tính hợp lệ và độ mới của biên bản security-audit trước khi push/deploy trên mọi dự án có mã nguồn.
package security

import (
	"encoding/json"
	"strings"

	"github.com/developerfs0110/Sen-VN/internal/storage"
)

// auditReviewPayload ánh xạ các trường siêu dữ liệu cần thiết trong PayloadJSON của biên bản REVIEW pha P6.
type auditReviewPayload struct {
	SubagentRef  string `json:"subagent_ref"`
	EvidenceHash string `json:"evidence_hash"`
	Notes        string `json:"notes"`
}

// IsCodeDomainProfile trả về true nếu chuyên ngành dự án có chứa mã nguồn cần bắt buộc kiểm toán an ninh trước push/deploy.
func IsCodeDomainProfile(profile string) bool {
	p := strings.ToLower(strings.TrimSpace(profile))
	return p == "" || p == "code" || p == "web" || p == "web-public" || p == "web-internal"
}

// LatestVerifiedCodeEvidence trả về entry_hash và thời điểm tạo của bằng chứng mã nguồn mới nhất (từ chối fail-closed nếu lần verify mới nhất bị lỗi).
func LatestVerifiedCodeEvidence(st *storage.Store) (string, string) {
	if st == nil {
		return "", ""
	}
	evs, err := st.ListEvidence()
	if err != nil {
		return "", ""
	}
	// Tìm bản ghi kiểm chứng mã nguồn mới nhất (bỏ qua __DONE__ và __CI__); nếu lần chạy cuối thất bại thì chặn ngay.
	for i := len(evs) - 1; i >= 0; i-- {
		e := evs[i]
		if e.TaskID == "__DONE__" || e.TaskID == "__CI__" {
			continue
		}
		if e.ExitCode != 0 {
			return "", ""
		}
		return strings.TrimSpace(e.EntryHash), strings.TrimSpace(e.CreatedAt)
	}
	return "", ""
}

// HasFreshSecurityAudit xác minh chuỗi bằng chứng/quản trị nguyên vẹn, không còn task OPEN và có biên bản security-audit độc lập khớp chính xác mốc VERIFIED mới nhất.
func HasFreshSecurityAudit(st *storage.Store) (bool, string) {
	if st == nil {
		return false, "chưa khởi tạo sổ cái Sen (.sen/state.db)"
	}
	// Bước 1: Kiểm tra toàn vẹn cả chuỗi evidence lẫn chuỗi governance và chặn nếu còn bất kỳ task OPEN nào chưa verify.
	if err := st.VerifyEvidenceChain(); err != nil {
		return false, "chuỗi bằng chứng evidence bị lỗi toàn vẹn: " + err.Error()
	}
	if err := st.VerifyGovernanceChain(); err != nil {
		return false, "chuỗi quản trị ssds_governance bị lỗi toàn vẹn: " + err.Error()
	}
	if tasks, tErr := st.ListTasks(); tErr == nil {
		for _, t := range tasks {
			if t.Status == "OPEN" {
				return false, "còn tác vụ " + t.ID + " đang ở trạng thái OPEN chưa kiểm chứng (`sen verify`) và chưa qua `security-audit`"
			}
		}
	}
	latestHash, _ := LatestVerifiedCodeEvidence(st)
	if latestHash == "" {
		return false, "chưa có tác vụ mã nguồn đạt VERIFIED hợp lệ mới nhất (hoặc lần `sen verify` gần nhất bị FAIL)"
	}

	// Bước 2: Đối chiếu biên bản REVIEW pha P6 mới nhất có chế độ độc lập/duyệt người dùng, tham chiếu `security-audit` và khớp tuyệt đối `evidence_hash`.
	recs, err := st.ListGovernanceRecords("REVIEW", "P6")
	if err != nil {
		return false, "không đọc được biên bản REVIEW pha P6: " + err.Error()
	}
	for i := len(recs) - 1; i >= 0; i-- {
		rec := recs[i]
		if rec.Verdict != "PASS" {
			continue
		}
		if rec.EvidenceMode != "INDEPENDENT_AI_REVIEW" && rec.EvidenceMode != "HUMAN_APPROVAL" {
			continue
		}
		var payload auditReviewPayload
		_ = json.Unmarshal([]byte(rec.PayloadJSON), &payload)
		if !strings.Contains(strings.ToLower(strings.TrimSpace(payload.SubagentRef)), "security-audit") {
			continue
		}
		if strings.TrimSpace(payload.EvidenceHash) != "" && strings.TrimSpace(payload.EvidenceHash) == latestHash {
			return true, rec.RecordID
		}
	}
	return false, "chưa có biên bản security-audit độc lập đạt PASS khớp với trạng thái mã nguồn mới nhất; hãy chạy skill `security-audit`, tự động sửa mọi lỗ hổng (<= 3 vòng + `sen verify`), rồi ghi nhận bằng `sen sdlc review --phase P6 --author \"Software Engineer\" --reviewer \"Security Engineer\" --mode INDEPENDENT_AI_REVIEW --ref security-audit --verdict PASS --notes \"<tóm tắt>\"`"
}
