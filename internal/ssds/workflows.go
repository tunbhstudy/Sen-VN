// Tệp workflows.go khởi tạo dự án SSDS (UUIDv4, chuỗi pha thích ứng) và kết xuất bản tuyên bố kích hoạt Workflow Declaration (§3.4).
package ssds

import (
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/developerfs0110/Sen-VN/internal/storage"
)

// NewProjectUUID sinh mã định danh dự án chuẩn RFC 4122 UUIDv4 bằng nguồn ngẫu nhiên mật mã crypto/rand.
func NewProjectUUID() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	buf[6] = (buf[6] & 0x0f) | 0x40
	buf[8] = (buf[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		buf[0:4], buf[4:6], buf[6:8], buf[8:10], buf[10:16]), nil
}

// resolveBootstrapParams chuẩn hóa tên dự án, phân loại, bậc quy trình và danh sách pha hoạt động khi khởi tạo dự án.
func resolveBootstrapParams(projectRoot, projectName string, rp *Rulepack, det DetectionResult) (string, string, string, []string) {
	name := strings.TrimSpace(projectName)
	if name == "" && strings.TrimSpace(projectRoot) != "" {
		name = filepath.Base(filepath.Clean(projectRoot))
	}
	category := strings.ToUpper(strings.TrimSpace(det.Category))
	if category == "" {
		if det.HasExistingCode {
			category = "BROWNFIELD"
		} else {
			category = "GREENFIELD"
		}
	}
	tier := strings.ToUpper(strings.TrimSpace(det.SuggestedWorkflow))
	if tier != "WF_FAST" && tier != "WF_MICRO" && tier != "WF_STANDARD" && tier != "WF_CRITICAL" {
		tier = "WF_STANDARD"
	}
	activeIDs := rp.Workflows[tier]
	if len(activeIDs) == 0 {
		switch tier {
		case "WF_FAST":
			activeIDs = []string{"P5", "P6"}
		case "WF_MICRO":
			activeIDs = []string{"P1", "P3", "P5", "P6", "P8"}
		default:
			activeIDs = []string{"P0", "P1", "P2", "P3", "P4", "P5", "P6", "P7", "P8", "P9"}
		}
	}
	return name, category, tier, activeIDs
}

// seedInitialPhaseRows khởi tạo các dòng trạng thái pha ban đầu trong bảng ssds_phases theo Rulepack đang áp dụng.
func seedInitialPhaseRows(st *storage.Store, rp *Rulepack, tier string, activeIDs []string) error {
	for idx, pid := range activeIDs {
		spec, ok := rp.PhaseByID(pid)
		if !ok {
			continue
		}
		status := "NOT_STARTED"
		if idx == 0 {
			status = "IN_PROGRESS"
		}
		ph := storage.SSDSPhase{
			PhaseID:              spec.PhaseID,
			Status:               status,
			PrimaryRole:          spec.PrimaryRole,
			SupportingRoles:      spec.SupportingRoles,
			RequiredDeliverables: spec.EffectiveDeliverables(tier),
			VerifiedDeliverables: map[string]string{},
			RequiresUserApproval: spec.EffectiveRequiresUserApproval(tier),
			GatePassed:           false,
		}
		if err := st.UpsertSSDSPhase(ph); err != nil {
			return err
		}
	}
	return nil
}

// BootstrapProject khởi tạo bản ghi ssds_project và các dòng pha tương ứng trong ssds_phases cho dự án phần mềm.
func BootstrapProject(
	st *storage.Store,
	projectRoot, projectName, ssdsVersion string,
	det DetectionResult,
) (*storage.SSDSProject, []storage.SSDSPhase, error) {
	if existing, err := st.GetSSDSProject(); err != nil {
		return nil, nil, err
	} else if existing != nil {
		phases, pErr := st.ListSSDSPhases()
		return existing, phases, pErr
	}
	ver := cleanVersion(ssdsVersion)
	if ver == "" {
		ver = BundledLatestVersion
	}
	rp, err := LoadRulepack(ver)
	if err != nil {
		return nil, nil, err
	}
	name, category, tier, activeIDs := resolveBootstrapParams(projectRoot, projectName, rp, det)
	projID, err := NewProjectUUID()
	if err != nil {
		return nil, nil, err
	}
	risks := det.RiskDimensions
	if len(risks) == 0 {
		risks = defaultLowRiskMap()
	}
	audited := false
	if strings.TrimSpace(projectRoot) != "" {
		if _, sErr := os.Stat(filepath.Join(projectRoot, ".sen", "brownfield_audit.json")); sErr == nil {
			audited = true
		}
	}
	proj := storage.SSDSProject{
		ProjectID: projID, ProjectName: name, AppliedSSDSVersion: rp.Version,
		Category: category, WorkflowTier: tier, ActivePhases: activeIDs,
		RiskAssessment: risks, CurrentPhase: activeIDs[0], BrownfieldAudited: audited,
	}
	if err := st.SaveSSDSProject(proj); err != nil {
		return nil, nil, err
	}
	if err := seedInitialPhaseRows(st, rp, tier, activeIDs); err != nil {
		return nil, nil, err
	}
	savedProj, err := st.GetSSDSProject()
	if err != nil {
		return nil, nil, err
	}
	savedPhases, err := st.ListSSDSPhases()
	return savedProj, savedPhases, err
}

// EscalateWorkflowTier chuyển đổi quy trình dự án hiện có (ví dụ WF_FAST -> WF_STANDARD/WF_CRITICAL), bổ sung các pha thiếu và cập nhật CurrentPhase.
func EscalateWorkflowTier(
	st *storage.Store,
	targetTier string,
) (*storage.SSDSProject, []storage.SSDSPhase, error) {
	existing, err := st.GetSSDSProject()
	if err != nil || existing == nil {
		return existing, nil, err
	}
	tier := strings.ToUpper(strings.TrimSpace(targetTier))
	if tier == "" || strings.EqualFold(existing.WorkflowTier, tier) {
		phases, pErr := st.ListSSDSPhases()
		return existing, phases, pErr
	}
	ver := cleanVersion(existing.AppliedSSDSVersion)
	if ver == "" {
		ver = BundledLatestVersion
	}
	rp, err := LoadRulepack(ver)
	if err != nil {
		return nil, nil, err
	}
	// Xác thực quy trình đích tồn tại trong Rulepack và đồng bộ tập pha thiếu vào bảng ssds_phases.
	activeIDs, ok := rp.Workflows[tier]
	if !ok || len(activeIDs) == 0 {
		return nil, nil, fmt.Errorf("unknown SSDS workflow tier %q for SSDS v%s", tier, rp.Version)
	}
	existingPhases, err := st.ListSSDSPhases()
	if err != nil {
		return nil, nil, err
	}
	byPhase := make(map[string]storage.SSDSPhase, len(existingPhases))
	for _, ph := range existingPhases {
		byPhase[ph.PhaseID] = ph
	}
	// Tìm pha chưa hoàn tất đầu tiên trong danh sách pha mới và khởi tạo các pha còn thiếu.
	firstIncomplete := ""
	for _, pid := range activeIDs {
		spec, specOK := rp.PhaseByID(pid)
		if !specOK {
			continue
		}
		if cur, exists := byPhase[pid]; exists {
			if cur.Status != "COMPLETED" && firstIncomplete == "" {
				firstIncomplete = pid
			}
			continue
		}
		status := "NOT_STARTED"
		if firstIncomplete == "" {
			firstIncomplete = pid
			status = "IN_PROGRESS"
		}
		ph := storage.SSDSPhase{
			PhaseID:              spec.PhaseID,
			Status:               status,
			PrimaryRole:          spec.PrimaryRole,
			SupportingRoles:      spec.SupportingRoles,
			RequiredDeliverables: spec.EffectiveDeliverables(tier),
			VerifiedDeliverables: map[string]string{},
			RequiresUserApproval: spec.EffectiveRequiresUserApproval(tier),
			GatePassed:           false,
		}
		if err := st.UpsertSSDSPhase(ph); err != nil {
			return nil, nil, err
		}
	}
	// Cập nhật WorkflowTier, ActivePhases và đưa CurrentPhase về pha đầu tiên chưa hoàn tất.
	if firstIncomplete == "" {
		firstIncomplete = activeIDs[len(activeIDs)-1]
	}
	if curPh, err := st.GetSSDSPhase(firstIncomplete); err == nil && curPh != nil && curPh.Status == "NOT_STARTED" {
		curPh.Status = "IN_PROGRESS"
		_ = st.UpsertSSDSPhase(*curPh)
	}
	existing.WorkflowTier = tier
	existing.ActivePhases = append([]string(nil), activeIDs...)
	existing.CurrentPhase = firstIncomplete
	if err := st.SaveSSDSProject(*existing); err != nil {
		return nil, nil, err
	}
	savedProj, err := st.GetSSDSProject()
	if err != nil {
		return nil, nil, err
	}
	savedPhases, err := st.ListSSDSPhases()
	return savedProj, savedPhases, err
}

// FormatActivationDeclaration kết xuất thông báo kích hoạt tự động và bản tuyên bố Workflow Declaration chuẩn SSDS §3.4 (rút gọn 1-2 dòng cho WF_FAST).
func FormatActivationDeclaration(proj *storage.SSDSProject, phases []storage.SSDSPhase, latestBundled string) string {
	if proj == nil {
		return ""
	}
	if strings.EqualFold(proj.WorkflowTier, "WF_FAST") {
		var b strings.Builder
		fmt.Fprintf(&b, "[SSDS v%s | Mode: WF_FAST (Nhanh–Chắc–Chuẩn) | Project: %s | Phase: %s]\n",
			proj.AppliedSSDSVersion, proj.ProjectName, proj.CurrentPhase)
		fmt.Fprintf(&b, "Guardrails: scope_files + real-test + CODE/SEO/CI standards active (switch to full SDLC: `sen sdlc classify --workflow WF_STANDARD`).\n")
		return b.String()
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[SSDS v%s — Đã kích hoạt tự động | %s]\n", proj.AppliedSSDSVersion, StandardID)
	if latestBundled != "" && CompareSemver(latestBundled, proj.AppliedSSDSVersion) > 0 {
		fmt.Fprintf(&b, "Thông báo phiên bản SSDS: Dự án đang ghim v%s | Bản mới nhất trong Sen: v%s (chạy `sen sdlc version --check %s` để kiểm tra nâng cấp an toàn).\n",
			proj.AppliedSSDSVersion, cleanVersion(latestBundled), cleanVersion(latestBundled))
	}

	fmt.Fprintf(&b, "- Project ID / Name: %s (%s)\n", proj.ProjectID, proj.ProjectName)
	fmt.Fprintf(&b, "- Classification: %s | Workflow Tier: %s | Current Phase: %s\n", proj.Category, proj.WorkflowTier, proj.CurrentPhase)
	fmt.Fprintf(&b, "- Applicable SDLC Phases: %s\n", strings.Join(proj.ActivePhases, " -> "))

	var roleLines, delivSet, approvalPhases []string
	seenDeliv := make(map[string]bool)
	for _, ph := range phases {
		sup := ""
		if len(ph.SupportingRoles) > 0 {
			sup = " (Supporting: " + strings.Join(ph.SupportingRoles, ", ") + ")"
		}
		roleLines = append(roleLines, fmt.Sprintf("  * %s [%s]: %s%s", ph.PhaseID, ph.Status, ph.PrimaryRole, sup))
		for _, d := range ph.RequiredDeliverables {
			if !seenDeliv[d] {
				seenDeliv[d] = true
				delivSet = append(delivSet, d)
			}
		}
		if ph.RequiresUserApproval {
			approvalPhases = append(approvalPhases, ph.PhaseID)
		}
	}
	if len(roleLines) > 0 {
		b.WriteString("- Primary & Supporting Roles:\n" + strings.Join(roleLines, "\n") + "\n")
	}
	if len(delivSet) > 0 {
		fmt.Fprintf(&b, "- Expected Deliverables: %s\n", strings.Join(delivSet, ", "))
	}
	fmt.Fprintf(&b, "- Quality Gates: Phase-scoped write firewall, non-placeholder Markdown deliverable validation, 6-link traceability (§16), honest execution evidence (§20).\n")
	if len(approvalPhases) > 0 {
		fmt.Fprintf(&b, "- User Approval Checkpoints (REVIEW_REQUIRED != APPROVED): %s\n", strings.Join(approvalPhases, ", "))
	}

	if len(proj.RiskAssessment) > 0 {
		keys := make([]string, 0, len(proj.RiskAssessment))
		for k := range proj.RiskAssessment {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var rParts []string
		for _, k := range keys {
			rParts = append(rParts, fmt.Sprintf("%s=%s", k, proj.RiskAssessment[k]))
		}
		fmt.Fprintf(&b, "- Initial Risks & Constraints (§3.2): %s\n", strings.Join(rParts, ", "))
	}
	return b.String()
}

