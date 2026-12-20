// Tệp reviewer.go cài đặt pha Reviewer độc lập chéo model, pha Contract/Acceptance Test-Author (WF_STANDARD/WF_CRITICAL) và ký HMAC biên bản review do runner Sen tự chứng thực (giải quyết H3).
package mission

import (
	"fmt"
	"strings"

	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// Trạng thái kết quả review độc lập của một mục mission.
const (
	ReviewPass   = "PASS"
	ReviewReject = "REJECT"
)

// IsThreePhaseTier báo mức workflow cần 3 pha (Contract/Acceptance Test-Author -> Implementer -> Independent Reviewer).
func IsThreePhaseTier(tier string) bool {
	t := strings.ToUpper(strings.TrimSpace(tier))
	return t == "WF_STANDARD" || t == "WF_CRITICAL"
}

// SelectReviewerBackend chọn backend Reviewer ưu tiên khác họ model với Implementer (vd claude <-> codex); nếu chỉ có 1 backend thì chạy tiến trình độc lập mới.
func SelectReviewerBackend(impl Backend, all []Backend, preferred string) Backend {
	if len(all) == 0 {
		return impl
	}
	// Bước 1: Nếu người dùng chỉ định tường minh --reviewer và backend đó khả dụng -> ưu tiên dùng.
	pref := strings.ToLower(strings.TrimSpace(preferred))
	if pref != "" {
		for _, b := range all {
			if strings.EqualFold(b.Name(), pref) {
				return b
			}
		}
	}
	// Bước 2: Ưu tiên chọn backend khác tên với Implementer để đảm bảo chéo model.
	implName := ""
	if impl != nil {
		implName = strings.ToLower(strings.TrimSpace(impl.Name()))
	}
	for _, b := range all {
		if !strings.EqualFold(b.Name(), implName) {
			return b
		}
	}
	return impl
}

// BuildContractTestPrompt dựng lời nhắc cho Pha 0 (WF_STANDARD/WF_CRITICAL): viết bài kiểm thử chấp nhận/hợp đồng (acceptance/contract test) từ yêu cầu trước khi cài đặt.
func BuildContractTestPrompt(m *Mission, it Item) string {
	return fmt.Sprintf(`Bạn là CONTRACT TEST-AUTHOR độc lập cho mission %s (mục %02d).
Mục tiêu tổng: %s
Yêu cầu của mục %02d: %s

NHIỆM VỤ:
- Chỉ viết các bài kiểm thử chấp nhận/hợp đồng (acceptance/contract/CLI/API test) bám đúng yêu cầu trên, gồm cả ca biên và ca lỗi; KHÔNG viết mã cài đặt tính năng.
- Không sửa/xóa test cũ đã khóa. Ghi rõ những hành vi kỳ vọng để Implementer ở pha sau làm cho bộ test xanh.
`, m.ID, it.Index, m.Goal, it.Index, it.Text)
}

// BuildIndependentReviewPrompt dựng lời nhắc cho Independent Reviewer (tiến trình mới, chỉ đọc): chỉ nhận yêu cầu, git diff và log test thô, tuyệt đối không nhận lời tự biện hộ của Implementer.
func BuildIndependentReviewPrompt(m *Mission, it Item, gitDiff, rawTestTail string) string {
	return fmt.Sprintf(`Bạn là INDEPENDENT REVIEWER (chỉ đọc, không sửa mã) cho mission %s (mục %02d).
Mục tiêu tổng: %s
Yêu cầu của mục %02d: %s
Implementer đã chạy: %s (tasks: %s)

=== GIT DIFF ===
%s

=== RAW VERIFICATION TAIL ===
%s

NHIỆM VỤ KIỂM ĐỊNH ĐỘC LẬP:
1. Kiểm tra mã sửa có giải quyết đúng yêu cầu mục %02d không.
2. Soi kỹ xem có test tầm thường, thiếu assert, thiếu ca biên, bỏ qua lỗi, hoặc lỗ hổng bảo mật không.
3. Kết thúc câu trả lời bằng ĐÚNG MỘT dòng ở cuối:
   - Nếu đạt: `+"`VERDICT: PASS`"+`
   - Nếu chưa đạt: `+"`VERDICT: REJECT`"+` kèm danh sách lỗi cụ thể cần sửa.
`, m.ID, it.Index, m.Goal, it.Index, it.Text, it.Agent, strings.Join(it.TaskIDs, ", "), truncateTail(gitDiff, 6000), truncateTail(rawTestTail, 2000), it.Index)
}

// ParseReviewVerdict phân tích phản hồi của Independent Reviewer theo nguyên tắc fail-closed: chỉ trả PASS khi thấy dòng `VERDICT: PASS` rõ ràng.
func ParseReviewVerdict(output string) (string, string) {
	lines := strings.Split(strings.ReplaceAll(output, "\r\n", "\n"), "\n")
	verdict := ReviewReject
	// Duyệt từ cuối lên đầu để lấy phán quyết cuối cùng (ưu tiên REJECT nếu thiếu phán quyết hợp lệ).
	for i := len(lines) - 1; i >= 0; i-- {
		up := strings.ToUpper(strings.TrimSpace(strings.Trim(lines[i], "`* ")))
		if strings.HasPrefix(up, "VERDICT: PASS") || up == "VERDICT:PASS" {
			verdict = ReviewPass
			break
		}
		if strings.HasPrefix(up, "VERDICT: REJECT") || up == "VERDICT:REJECT" {
			verdict = ReviewReject
			break
		}
	}
	notes := strings.TrimSpace(truncateTail(strings.TrimSpace(output), 1200))
	if notes == "" {
		notes = "reviewer returned empty output (fail-closed REJECT)"
	}
	return verdict, notes
}

// SignReviewEvidence ký HMAC-SHA256 biên bản review ngay trong tiến trình runner Sen bằng khóa dự án (chống agent tự khai nhãn độc lập — H3).
func SignReviewEvidence(root, missionID string, itemIndex int, implAgent, revAgent, verdict string) string {
	key, err := workspace.EnsureProjectHMACKey(root)
	if err != nil {
		return ""
	}
	payload := fmt.Sprintf("mission=%s|item=%02d|impl=%s|reviewer=%s|verdict=%s",
		strings.TrimSpace(missionID), itemIndex, strings.TrimSpace(implAgent), strings.TrimSpace(revAgent), strings.TrimSpace(verdict))
	return workspace.ComputeHMAC([]byte(payload), key)
}

// VerifyReviewEvidence xác thực chữ ký HMAC-SHA256 của biên bản review độc lập trên một mục mission.
func VerifyReviewEvidence(root, missionID string, itemIndex int, implAgent, revAgent, verdict, sig string) bool {
	if strings.TrimSpace(sig) == "" {
		return false
	}
	key, err := workspace.ReadProjectHMACKey(root)
	if err != nil {
		return false
	}
	payload := fmt.Sprintf("mission=%s|item=%02d|impl=%s|reviewer=%s|verdict=%s",
		strings.TrimSpace(missionID), itemIndex, strings.TrimSpace(implAgent), strings.TrimSpace(revAgent), strings.TrimSpace(verdict))
	return workspace.VerifyHMAC([]byte(payload), key, sig)
}
