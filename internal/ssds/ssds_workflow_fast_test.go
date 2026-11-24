// Tệp ssds_workflow_fast_test.go kiểm thử phễu Dual-Mode tự động (WF_FAST vs WF_STANDARD/WF_CRITICAL) và máy trạng thái P5/P6 của WF_FAST.
package ssds_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/developerfs0110/Sen-VN/internal/ssds"
	"github.com/developerfs0110/Sen-VN/internal/storage"
)

// TestDualMode_AutoSelectsFastForSoloAndEscalatesEnterpriseOrCritical xác minh chế độ auto chọn WF_FAST cho dự án cá nhân và nâng lên WF_STANDARD/WF_CRITICAL khi đủ dấu hiệu.
func TestDualMode_AutoSelectsFastForSoloAndEscalatesEnterpriseOrCritical(t *testing.T) {
	soloDir := t.TempDir()
	// Dự án cá nhân trung tính -> mặc định WF_FAST.
	gotSolo := ssds.DetectSoftwareIntentWithMode(soloDir, "Xây dựng trang web tra cứu tên miền cá nhân", "auto")
	if !gotSolo.IsSoftwareRequest || gotSolo.SuggestedWorkflow != "WF_FAST" {
		t.Fatalf("expected solo web prompt in auto mode -> WF_FAST, got %+v", gotSolo)
	}

	// Yêu cầu tường minh chuẩn công nghiệp -> nâng lên WF_STANDARD.
	gotInd := ssds.DetectSoftwareIntentWithMode(soloDir, "Xây dựng hệ thống CRM chuẩn công nghiệp full sdlc", "auto")
	if !gotInd.IsSoftwareRequest || gotInd.SuggestedWorkflow != "WF_STANDARD" {
		t.Fatalf("expected explicit enterprise prompt -> WF_STANDARD, got %+v", gotInd)
	}

	// Repo có CODEOWNERS (dấu hiệu đội nhóm/doanh nghiệp) -> nâng lên WF_STANDARD.
	teamDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(teamDir, ".github"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(teamDir, ".github", "CODEOWNERS"), []byte("* @org/core\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gotTeam := ssds.DetectSoftwareIntentWithMode(teamDir, "Thêm API thống kê đơn hàng", "auto")
	if !gotTeam.IsSoftwareRequest || gotTeam.SuggestedWorkflow != "WF_STANDARD" {
		t.Fatalf("expected repo with CODEOWNERS -> WF_STANDARD, got %+v", gotTeam)
	}

	// Miền rủi ro cao trong auto -> WF_CRITICAL.
	gotCrit := ssds.DetectSoftwareIntentWithMode(soloDir, "Tích hợp cổng thanh toán Stripe và phân quyền RBAC", "auto")
	if !gotCrit.IsSoftwareRequest || gotCrit.SuggestedWorkflow != "WF_CRITICAL" {
		t.Fatalf("expected critical domain in auto mode -> WF_CRITICAL, got %+v", gotCrit)
	}

	// Chế độ enterprise ép WF_STANDARD ngay cả với prompt trung tính.
	gotEnt := ssds.DetectSoftwareIntentWithMode(soloDir, "Tạo công cụ CLI xử lý CSV", "enterprise")
	if !gotEnt.IsSoftwareRequest || gotEnt.SuggestedWorkflow != "WF_STANDARD" {
		t.Fatalf("expected enterprise mode -> WF_STANDARD, got %+v", gotEnt)
	}
}

// TestDualMode_PersonalModeKeepsWFFastOnAuthPrompt xác minh chế độ personal giữ WF_FAST kể cả khi có từ khóa auth/payment/migration.
func TestDualMode_PersonalModeKeepsWFFastOnAuthPrompt(t *testing.T) {
	dir := t.TempDir()
	got := ssds.DetectSoftwareIntentWithMode(dir, "Thêm chức năng đăng nhập auth JWT và migrate database cá nhân", "personal")
	if !got.IsSoftwareRequest || got.SuggestedWorkflow != "WF_FAST" {
		t.Fatalf("expected governance_mode=personal to keep WF_FAST even on auth/migration prompt, got %+v", got)
	}
}

// TestDualMode_WFFastStartsP5NoPreCodeLockAndReopensP5 xác minh WF_FAST vào thẳng P5, không khóa code P0..P3, không deadlock P6 khi CI fail và tự mở lại P5.
func TestDualMode_WFFastStartsP5NoPreCodeLockAndReopensP5(t *testing.T) {
	root := t.TempDir()
	st, err := storage.Open(filepath.Join(root, ".sen", "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	det := ssds.DetectSoftwareIntentWithMode(root, "Tạo ứng dụng web quản lý ghi chú", "personal")
	proj, phases, err := ssds.BootstrapProject(st, root, "NoteWeb", "1.1.0", det)
	if err != nil {
		t.Fatalf("BootstrapProject: %v", err)
	}
	if proj.WorkflowTier != "WF_FAST" || proj.CurrentPhase != "P5" {
		t.Fatalf("expected WF_FAST starting at P5, got tier=%s phase=%s", proj.WorkflowTier, proj.CurrentPhase)
	}
	if err := ssds.CheckWriteFirewall(st, root, "src/app/page.tsx"); err != nil {
		t.Fatalf("expected WF_FAST P5 to allow production source write without P0..P3 lock, got: %v", err)
	}
	decl := ssds.FormatActivationDeclaration(proj, phases, "1.1.0")
	if !strings.Contains(decl, "WF_FAST") || len(strings.Split(strings.TrimSpace(decl), "\n")) > 4 {
		t.Fatalf("expected compact 1-4 line banner for WF_FAST, got:\n%s", decl)
	}

	// Mô phỏng hoàn tất 1 task VERIFIED ở P5.
	if err := st.CreateTask(storage.Task{
		ID: "T1", ReqIDs: []string{"R1"}, Title: "add note", Kind: "FEATURE", RiskAuto: "SMALL",
		ScopeFiles: []string{"src/app/page.tsx"}, Status: "VERIFIED", PhaseID: "P5", ExecState: "VERIFIED", Verdict: "PASS",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AppendEvidence("T1", "go test ./...", "TEST", 2, 0, "PASS"); err != nil {
		t.Fatal(err)
	}

	// Khi CI chưa pass (markP6Completed=false), P6 chưa đóng và CurrentPhase giữ ở P5 để không bị deadlock sửa CI.
	if err := ssds.CompleteFastDonePhases(st, root, false); err != nil {
		t.Fatalf("CompleteFastDonePhases(false): %v", err)
	}
	projMid, _ := st.GetSSDSProject()
	if projMid.CurrentPhase != "P5" {
		t.Fatalf("expected CurrentPhase to remain P5 while CI pending/failing, got %s", projMid.CurrentPhase)
	}

	// Khi CI pass (markP6Completed=true), cả P5 và P6 đều chuyển sang COMPLETED (không cần traceability-matrix.md).
	if err := ssds.CompleteFastDonePhases(st, root, true); err != nil {
		t.Fatalf("CompleteFastDonePhases(true): %v", err)
	}
	p6, _ := st.GetSSDSPhase("P6")
	if p6 == nil || !p6.GatePassed || p6.Status != "COMPLETED" {
		t.Fatalf("expected WF_FAST P6 COMPLETED after final gate, got %+v", p6)
	}

	// Bắt đầu chu kỳ code mới -> ReopenFastPhase5IfCompleted mở lại P5.
	if err := ssds.ReopenFastPhase5IfCompleted(st); err != nil {
		t.Fatalf("ReopenFastPhase5IfCompleted: %v", err)
	}
	projNext, _ := st.GetSSDSProject()
	if projNext.CurrentPhase != "P5" {
		t.Fatalf("expected ReopenFastPhase5IfCompleted to return CurrentPhase to P5, got %s", projNext.CurrentPhase)
	}
}
