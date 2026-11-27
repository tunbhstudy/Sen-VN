// Tệp sdlc_closure.go cài đặt cơ chế tự động thúc đóng pha SDLC (P5 -> P6 / sen done) chống bỏ lửng dự án ở P5 IN_PROGRESS.
package bridge

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/developerfs0110/Sen-VN/internal/standards/security"
	"github.com/developerfs0110/Sen-VN/internal/storage"
	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// closurePendingFile đặt tên tệp đánh dấu một lần trong .sen/ để nhắc đóng pha tại sự kiện Stop ngay sau khi verify đủ yêu cầu.
const closurePendingFile = "closure_pending"

// BuildClosureStatusLine tạo dòng trạng thái hướng dẫn bước đóng pha kế tiếp chính xác theo bậc quy trình SSDS cho FormatBrief.
func BuildClosureStatusLine(st *storage.Store, totalReqs int) string {
	if st == nil || totalReqs <= 0 {
		return ""
	}
	_, briefLine, _ := computeClosureNextAction(st, "", totalReqs)
	return briefLine
}

// RecordAndFormatPostVerifyClosure ghi nhận cờ nhắc đóng pha một lần khi 100% yêu cầu đã VERIFIED và trả về chỉ thị cho lệnh sen verify.
func RecordAndFormatPostVerifyClosure(st *storage.Store, root string) string {
	total, allVerified := allActiveReqsVerifiedAndNoOpenTask(st)
	if !allVerified {
		ClearClosurePending(root)
		return ""
	}
	needsClosure, _, directive := computeClosureNextAction(st, root, total)
	if !needsClosure {
		ClearClosurePending(root)
		return ""
	}
	// Ghi dấu nhắc một lần vào .sen/closure_pending để Stop hook bắt giữ nếu AI cố kết thúc lượt mà chưa chuyển pha.
	if strings.TrimSpace(root) != "" {
		senDir := filepath.Join(root, ".sen")
		if info, err := os.Stat(senDir); err == nil && info.IsDir() {
			_ = os.WriteFile(filepath.Join(senDir, closurePendingFile), []byte("pending\n"), 0o600)
		}
	}
	return "[SDLC CLOSURE REQUIRED] " + directive + "\n"
}

// ClearClosurePending xóa dấu nhắc đóng pha sau khi dự án đã chạy sen done hoặc vượt cổng sen sdlc gate.
func ClearClosurePending(root string) {
	if strings.TrimSpace(root) == "" {
		return
	}
	_ = os.Remove(filepath.Join(root, ".sen", closurePendingFile))
}

// ConsumeClosurePending tiêu thụ nguyên tử dấu nhắc một lần tại Stop hook và trả về lý do buộc tiếp tục nếu pha vẫn đang bị bỏ lửng.
func ConsumeClosurePending(st *storage.Store, root string) string {
	if st == nil || strings.TrimSpace(root) == "" {
		return ""
	}
	marker := filepath.Join(root, ".sen", closurePendingFile)
	if _, err := os.Stat(marker); err != nil {
		return ""
	}
	// Xóa ngay lập tức trước khi trả kết quả để đảm bảo chỉ nhắc đúng 1 lần duy nhất, tuyệt đối không gây vòng lặp vô hạn.
	_ = os.Remove(marker)

	total, allVerified := allActiveReqsVerifiedAndNoOpenTask(st)
	if !allVerified {
		return ""
	}
	needsClosure, _, directive := computeClosureNextAction(st, root, total)
	if !needsClosure {
		return ""
	}
	return directive
}

// allActiveReqsVerifiedAndNoOpenTask kiểm tra không còn task OPEN và toàn bộ yêu cầu khả thi đều đã có task đạt trạng thái VERIFIED.
func allActiveReqsVerifiedAndNoOpenTask(st *storage.Store) (int, bool) {
	if st == nil || findOpenTask(st) != nil {
		return 0, false
	}
	reqs, err := st.ListRequirements()
	if err != nil || len(reqs) == 0 {
		return 0, false
	}
	tasks, err := st.ListTasks()
	if err != nil {
		return 0, false
	}
	// Lập tập hợp các mã yêu cầu đã được phủ bởi ít nhất một task đạt trạng thái VERIFIED.
	verifiedMap := make(map[string]bool)
	for _, t := range tasks {
		if t.Status == "VERIFIED" {
			for _, id := range t.ReqIDs {
				verifiedMap[id] = true
			}
		}
	}
	proj, _ := st.GetSSDSProject()
	actionable := 0
	for _, r := range reqs {
		if proj != nil && (r.ReqType == "BUS_RULE" || r.ReqType == "CONSTRAINT") && !verifiedMap[r.ID] {
			continue
		}
		actionable++
		if !verifiedMap[r.ID] {
			return len(reqs), false
		}
	}
	return len(reqs), actionable > 0
}

// computeClosureNextAction xác định dự án còn bước đóng pha/nghiệm thu hoặc security-audit nào đang treo và sinh chỉ thị điều phối tương ứng.
func computeClosureNextAction(st *storage.Store, root string, totalReqs int) (bool, string, string) {
	proj, _ := st.GetSSDSProject()
	doneDelivered := lastEvidenceIsPassingDone(st)

	// Trường hợp 1: Dự án không gắn SSDS hoặc chạy chế độ WF_FAST (P5 -> P6 tự động qua sen done, nhưng dự án có code phải qua security-audit trước).
	if proj == nil || strings.EqualFold(proj.WorkflowTier, "WF_FAST") {
		if proj != nil {
			if p6, err := st.GetSSDSPhase("P6"); err == nil && p6 != nil && p6.Status == "COMPLETED" && doneDelivered {
				return false, fmt.Sprintf("reqs: %d/%d verified (WF_FAST P5->P6 COMPLETED)\n", totalReqs, totalReqs), ""
			}
		} else if doneDelivered {
			return false, fmt.Sprintf("reqs: %d/%d verified (delivered via `sen done`)\n", totalReqs, totalReqs), ""
		}
		if security.IsCodeDomainProfile(resolveClosureDomainProfile(root)) {
			if audited, _ := security.HasFreshSecurityAudit(st); !audited {
				line := fmt.Sprintf("reqs: %d/%d verified — [SECURITY-AUDIT REQUIRED: run `security-audit`, auto-fix, record P6 review, then `sen done`]\n", totalReqs, totalReqs)
				dir := "All active requirements are VERIFIED (0 OPEN tasks), but mandatory `security-audit` has NOT passed on the latest code state. Run skill `security-audit`, auto-fix all discovered vulnerabilities (<= 3 repair rounds + `sen verify`), record `sen sdlc review --phase P6 --author \"Software Engineer\" --reviewer \"Security Engineer\" --mode INDEPENDENT_AI_REVIEW --ref security-audit --verdict PASS --notes \"<summary>\"`, then run `sen done [--push]`."
				return true, line, dir
			}
		}
		line := fmt.Sprintf("reqs: %d/%d verified (ready for `sen done` — run `sen done` now to close P5->P6)\n", totalReqs, totalReqs)
		dir := "All active requirements are VERIFIED (0 OPEN tasks). Do NOT stop at P5 IN_PROGRESS — run `sen done` now to execute the final live suite, code/SEO/security gates, and close delivery."
		return true, line, dir
	}

	// Trường hợp 2: Quy trình đầy đủ WF_MICRO, WF_STANDARD hoặc WF_CRITICAL — định tuyến chính xác theo pha hiện hành.
	return computeMultiPhaseClosureAction(st, proj, totalReqs, doneDelivered)
}

// resolveClosureDomainProfile đọc chuyên ngành từ cấu hình đã ký HMAC của dự án (hoặc tự nhận diện từ thư mục gốc nếu chưa ghim).
func resolveClosureDomainProfile(root string) string {
	if strings.TrimSpace(root) == "" {
		return "code"
	}
	cfgProfile := ""
	if cfg, exists, err := workspace.VerifySignedConfig(root); err == nil && exists && cfg != nil {
		cfgProfile = cfg.DomainProfile
	}
	return workspace.ResolveDomainProfile(root, cfgProfile)
}

// computeMultiPhaseClosureAction tính toán chỉ thị chuyển pha cho WF_MICRO, WF_STANDARD và WF_CRITICAL (đặc biệt khóa lỗi kẹt ở P5).
func computeMultiPhaseClosureAction(st *storage.Store, proj *storage.SSDSProject, totalReqs int, doneDelivered bool) (bool, string, string) {
	cur := strings.ToUpper(strings.TrimSpace(proj.CurrentPhase))
	ph, _ := st.GetSSDSPhase(cur)

	// Xử lý trọng tâm khi dự án đang ở P5 hoặc P6 để buộc chuyển sang kiểm thử độc lập & kiểm toán an ninh.
	switch cur {
	case "P5":
		if strings.EqualFold(proj.WorkflowTier, "WF_MICRO") {
			line := fmt.Sprintf("reqs: %d/%d verified — [CLOSURE REQUIRED: P5 complete -> run `sen sdlc gate P5` to enter P6 QA & Security]\n", totalReqs, totalReqs)
			dir := "All P5 implementation tasks are VERIFIED, but project is still in P5 IN_PROGRESS. Do NOT stop here — run `sen sdlc gate P5` now to advance into P6 (QA & Adversarial Security Validation), or ask the user to close P5."
			return true, line, dir
		}
		line := fmt.Sprintf("reqs: %d/%d verified — [CLOSURE REQUIRED: P5 complete -> run independent P5 review + `sen sdlc gate P5` to enter P6]\n", totalReqs, totalReqs)
		dir := "All P5 implementation tasks are VERIFIED, but project is stranded at P5 IN_PROGRESS. Do NOT stop prematurely — execute independent review (`sen sdlc review --phase P5 --mode INDEPENDENT_AI_REVIEW --ref <subagent_id> ...`) and run `sen sdlc gate P5` to enter P6 (QA & Adversarial Security Audit), or explicitly propose closing P5 -> P6 to the user."
		return true, line, dir
	case "P6":
		if ph != nil && ph.Status == "REVIEW_REQUIRED" {
			line := fmt.Sprintf("reqs: %d/%d verified — [P6 REVIEW_REQUIRED: present QA/Security findings and await explicit user approval]\n", totalReqs, totalReqs)
			return false, line, ""
		}
		line := fmt.Sprintf("reqs: %d/%d verified — [CLOSURE REQUIRED: active phase P6 -> run `security-audit` + `sen sdlc gate P6`]\n", totalReqs, totalReqs)
		dir := "Project is in P6 (QA & Security Validation). Run adversarial `security-audit` + SEN-STD-SEC-001 checks, complete P6 test/security deliverables, and run `sen sdlc gate P6` (or ask user input if blocked)."
		return true, line, dir
	}

	// Kiểm tra nếu toàn bộ các pha trước P9 đều đã qua cổng nghiệm thu thì hướng dẫn chốt sen done.
	if allPreMaintenanceGatesPassed(st, proj) {
		if doneDelivered {
			return false, fmt.Sprintf("reqs: %d/%d verified (all SDLC gates passed & delivered)\n", totalReqs, totalReqs), ""
		}
		line := fmt.Sprintf("reqs: %d/%d verified (ready for `sen done`)\n", totalReqs, totalReqs)
		dir := "All required SDLC phase gates have passed. Run `sen done` now to finalize the verified delivery report."
		return true, line, dir
	}
	if ph != nil && ph.Status == "REVIEW_REQUIRED" {
		return false, fmt.Sprintf("reqs: %d/%d verified — [%s REVIEW_REQUIRED: awaiting explicit user approval]\n", totalReqs, totalReqs, cur), ""
	}
	return false, fmt.Sprintf("reqs: %d/%d verified (active phase %s — complete deliverables and run `sen sdlc gate %s`)\n", totalReqs, totalReqs, cur, cur), ""
}

// allPreMaintenanceGatesPassed xác minh toàn bộ các pha bắt buộc (trừ P9) trong ActivePhases đã đạt APPROVED hoặc COMPLETED.
func allPreMaintenanceGatesPassed(st *storage.Store, proj *storage.SSDSProject) bool {
	if st == nil || proj == nil {
		return false
	}
	// Duyệt từng pha hoạt động của dự án để kiểm tra cờ GatePassed và trạng thái phê duyệt.
	for _, pid := range proj.ActivePhases {
		if strings.EqualFold(pid, "P9") {
			continue
		}
		ph, err := st.GetSSDSPhase(pid)
		if err != nil || ph == nil || !ph.GatePassed || (ph.Status != "APPROVED" && ph.Status != "COMPLETED") {
			return false
		}
	}
	return true
}

// lastEvidenceIsPassingDone kiểm tra bản ghi bằng chứng cuối cùng trong sổ cái có phải lần chạy sen done (__DONE__) thành công hay không.
func lastEvidenceIsPassingDone(st *storage.Store) bool {
	if st == nil {
		return false
	}
	evs, err := st.ListEvidence()
	if err != nil || len(evs) == 0 {
		return false
	}
	last := evs[len(evs)-1]
	return last.TaskID == "__DONE__" && last.ExitCode == 0
}
