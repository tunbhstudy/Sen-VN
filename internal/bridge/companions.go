// Package bridge kết nối Sen-VN với hệ sinh thái kỹ năng (.agents/), quản lý gói đồng hành và xử lý JSON hook Antigravity.
package bridge

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/developerfs0110/Sen-VN/internal/ssds"
	"github.com/developerfs0110/Sen-VN/internal/storage"
	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// CompanionStatus ghi nhận trạng thái hiện diện của các gói kỹ năng nền tảng trong cây thư mục .agents/.
type CompanionStatus struct {
	Superpowers       bool
	SuperpowersPath   string
	SecurityAudit     bool
	SecurityAuditPath string
	VnLawCheck        bool
	VnLawCheckPath    string
	Dialectical       bool
	SkillCapture      bool
	AntigravityEnv    bool
}

// FormatCompact định dạng ngắn gọn trạng thái bật/tắt của 3 gói kỹ năng đồng hành cốt lõi trên một dòng.
func (c CompanionStatus) FormatCompact() string {
	yn := func(b bool) string {
		if b {
			return "on"
		}
		return "off"
	}
	return fmt.Sprintf("superpowers=%s security-audit=%s vn-law-check=%s",
		yn(c.Superpowers), yn(c.SecurityAudit), yn(c.VnLawCheck))
}

// dirExists kiểm tra đường dẫn tồn tại và là một thư mục hợp lệ.
func dirExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.IsDir()
}

// DetectCompanions dò ngược tối đa 4 cấp thư mục cha từ root để phát hiện superpowers, security-audit, vn-law-check và kỹ năng nội bộ.
func DetectCompanions(root string) CompanionStatus {
	var st CompanionStatus
	cur, err := filepath.Abs(root)
	if err != nil {
		cur = root
	}
	for depth := 0; depth <= 4 && cur != ""; depth++ {
		scanAgentsDirAtLevel(filepath.Join(cur, ".agents"), &st)
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return st
}

// GlobalAntigravityPluginsDir trả về đường dẫn thư mục plugin toàn cục (~/.gemini/config/plugins) nếu tồn tại trên máy.
func GlobalAntigravityPluginsDir() string {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return ""
	}
	p := filepath.Join(home, ".gemini", "config", "plugins")
	if dirExists(p) {
		return p
	}
	return ""
}

// scanAgentsDirAtLevel kiểm tra sự tồn tại của từng gói kỹ năng trong một thư mục .agents cụ thể.
func scanAgentsDirAtLevel(agentsDir string, st *CompanionStatus) {
	if dirExists(agentsDir) {
		st.AntigravityEnv = true
	}
	if !st.Superpowers {
		sp1 := filepath.Join(agentsDir, "plugins", "superpowers")
		sp2 := filepath.Join(agentsDir, "skills", "brainstorming")
		if dirExists(sp1) {
			st.Superpowers = true
			st.SuperpowersPath = sp1
		} else if dirExists(sp2) {
			st.Superpowers = true
			st.SuperpowersPath = sp2
		}
	}
	if !st.SecurityAudit {
		if sa := filepath.Join(agentsDir, "skills", "security-audit"); dirExists(sa) {
			st.SecurityAudit = true
			st.SecurityAuditPath = sa
		}
	}
	if !st.VnLawCheck {
		if vn := filepath.Join(agentsDir, "skills", "vn-law-check"); dirExists(vn) {
			st.VnLawCheck = true
			st.VnLawCheckPath = vn
		}
	}
	if dirExists(filepath.Join(agentsDir, "skills", "sen-dialectical")) {
		st.Dialectical = true
	}
	if dirExists(filepath.Join(agentsDir, "skills", "sen-skill-capture")) {
		st.SkillCapture = true
	}
}

// ReadVerifiedRuntimeConfig đọc .sen/config.json và đối chiếu chữ ký SHA-256 + HMAC-SHA256 để chống Agent sửa/xóa trộm cấu hình.
func ReadVerifiedRuntimeConfig(root string) (bool, string, bool) {
	defaultProf := workspace.DetectDomainProfile(root)
	if strings.TrimSpace(root) == "" {
		return false, defaultProf, false
	}
	cfg, exists, err := workspace.VerifySignedConfig(root)
	if err != nil {
		return false, defaultProf, true
	}
	if !exists || cfg == nil {
		return false, defaultProf, false
	}
	return cfg.ExpressMode, workspace.ResolveDomainProfile(root, cfg.DomainProfile), false
}

// ConfigAbsenceTamperReason trả về lý do (rỗng nếu không có) khiến việc vắng .sen/config.json phải coi là bị xóa trộm thay
// vì dự án mới: còn bản sao cấu hình đã ký ngoài workspace, còn khóa HMAC của dự án, còn bản sao tự hành, hoặc state.db đã
// có hồ sơ SSDS. Trả về rỗng khi một trong 3 tệp cấu hình còn tồn tại (trường hợp đó do VerifySignedConfig xử lý).
func ConfigAbsenceTamperReason(root string) string {
	if strings.TrimSpace(root) == "" {
		return ""
	}
	for _, name := range []string{"config.json", "config.sha256", "config.hmac"} {
		if _, err := os.Stat(filepath.Join(root, ".sen", name)); err == nil {
			return ""
		}
	}
	// Cả ba tệp cấu hình đều vắng: tìm dấu vết dự án đã từng tồn tại (bản sao ký, khóa HMAC, bản sao tự hành, hồ sơ SSDS).
	switch {
	case workspace.ConfigBackupExists(root):
		return "a signed config backup for this project exists in the Sen key directory"
	case workspace.ProjectHMACKeyExists(root):
		return "the project HMAC key still exists in the Sen key directory"
	}
	if p := harnessMirrorPath(root, ".autonomy"); p != "" {
		if _, err := os.Stat(p); err == nil {
			return "the autonomy mirror for this project still exists in the Sen key directory"
		}
	}
	dbPath := filepath.Join(root, ".sen", "state.db")
	if _, err := os.Stat(dbPath); err == nil {
		if st, oErr := storage.Open(dbPath); oErr == nil {
			proj, _ := st.GetSSDSProject()
			_ = st.Close()
			if proj != nil {
				return ".sen/state.db already holds an SSDS project"
			}
		}
	}
	return ""
}

// configRepairHint là câu hướng dẫn phục hồi duy nhất cho cấu hình hỏng chữ ký hoặc bị xóa.
const configRepairHint = "run `sen status --repair-config` yourself in an interactive terminal to review the diff, re-sign a safe config (autonomy off) and archive the tamper log"

// loadConfigForHookWrite nạp cấu hình đã ký để hook cập nhật (fail-closed): chữ ký hỏng hoặc cấu hình bị xóa trong khi dự án
// còn dấu vết cũ thì ghi tamper và từ chối; chỉ dự án mới hoàn toàn (không dấu vết) mới được dựng cấu hình mặc định.
func loadConfigForHookWrite(root, label string) (workspace.RuntimeConfig, error) {
	existing, exists, err := workspace.VerifySignedConfig(root)
	if err != nil {
		RecordHarnessTamper(root, []string{label + ": config HMAC verification failed, hook refused to re-sign: " + err.Error()})
		return workspace.RuntimeConfig{}, fmt.Errorf("refusing to re-sign unverified .sen/config.json (%v); %s", err, configRepairHint)
	}
	if exists && existing != nil {
		return *existing, nil
	}
	if reason := ConfigAbsenceTamperReason(root); reason != "" {
		RecordHarnessTamper(root, []string{label + ": .sen/config.json was deleted while " + reason + "; hook refused to recreate it"})
		return workspace.RuntimeConfig{}, fmt.Errorf("refusing to recreate a deleted .sen/config.json (%s); %s", reason, configRepairHint)
	}
	return workspace.RuntimeConfig{Version: "1.3", TimeoutSeconds: 120, DomainProfile: "auto"}, nil
}

// ConfigTamperAlert là cảnh báo hiển thị khi hook từ chối ghi cấu hình (trỏ đúng lệnh phục hồi).
const ConfigTamperAlert = "SECURITY TAMPER ALERT: .sen/config.json failed HMAC verification or was deleted; the hook refused to re-sign it. Tell the user to " + configRepairHint + ".\n"

// WriteSignedRuntimeConfig cập nhật express_mode và domain_profile vào .sen/config.json (fail-closed: không bao giờ ký lại cấu
// hình bị sửa trộm hay dựng lại cấu hình đã bị xóa).
func WriteSignedRuntimeConfig(root string, expressMode bool, domainProfile string) error {
	cfg, err := loadConfigForHookWrite(root, "hook express write")
	if err != nil {
		return err
	}
	if cfg.Version == "" || cfg.Version == "1.0" || cfg.Version == "1.1" || cfg.Version == "1.2" {
		cfg.Version = "1.3"
	}
	cfg.ExpressMode = expressMode
	if strings.TrimSpace(domainProfile) != "" {
		cfg.DomainProfile = strings.ToLower(strings.TrimSpace(domainProfile))
	}
	return workspace.SaveSignedConfig(root, cfg)
}

// ExpressPromptRefusedHint là gợi ý cho người dùng khi câu nhắc có cụm express nhưng hook không được phép tự bật express.
const ExpressPromptRefusedHint = "[SEN EXPRESS] The prompt contains an express phrase, but express mode was NOT enabled: this project is enterprise or WF_STANDARD/WF_CRITICAL, where only the user may loosen settings. Ask the user to run `sen status --express` in an interactive terminal (it asks for the console code)."

// expressFromPromptRefused báo việc bật express từ câu nhắc (hook UserPromptSubmit, không có TTY) là nới lỏng trên dự án chặt:
// governance enterprise hoặc tier WF_STANDARD/WF_CRITICAL, trong khi express đang tắt (review P1/P2, B1). Payload hook có thể
// do agent tự pipe vào `sen brief --hook`, nên ở đó chỉ người dùng ở terminal mới bật được express. Config không xác minh được
// thì trả về false để đường ghi fail-closed sẵn có báo tamper như cũ.
func expressFromPromptRefused(root, workflowTier string) bool {
	cfg, exists, err := workspace.VerifySignedConfig(root)
	if err != nil {
		return false
	}
	gov := ""
	if exists && cfg != nil {
		if cfg.ExpressMode {
			return false
		}
		gov = cfg.GovernanceMode
	}
	tier := strings.ToUpper(strings.TrimSpace(workflowTier))
	return strings.EqualFold(strings.TrimSpace(gov), "enterprise") || tier == "WF_STANDARD" || tier == "WF_CRITICAL"
}

// WriteSignedSSDSConfig cập nhật project_id và ssds_version vào .sen/config.json (fail-closed như WriteSignedRuntimeConfig).
func WriteSignedSSDSConfig(root, projectID, ssdsVersion string, expressMode *bool) error {
	cfg, err := loadConfigForHookWrite(root, "hook SSDS write")
	if err != nil {
		return err
	}
	if cfg.Version == "" || cfg.Version == "1.0" || cfg.Version == "1.1" || cfg.Version == "1.2" {
		cfg.Version = "1.3"
	}
	if strings.TrimSpace(projectID) != "" {
		cfg.ProjectID = strings.TrimSpace(projectID)
	}
	if strings.TrimSpace(ssdsVersion) != "" {
		cfg.SSDSVersion = strings.TrimSpace(ssdsVersion)
	}
	if expressMode != nil {
		cfg.ExpressMode = *expressMode
	}
	return workspace.SaveSignedConfig(root, cfg)
}

// MatchRuleGlob kiểm tra xem đường dẫn tệp đang xét có khớp với mẫu path_glob của một luật dự án hay không.
func MatchRuleGlob(glob, targetPath string) bool {
	glob = strings.TrimSpace(glob)
	if glob == "" || glob == "*" || glob == "**" || targetPath == "" {
		return true
	}
	slash := filepath.ToSlash(targetPath)
	if ok, err := path.Match(glob, slash); err == nil && ok {
		return true
	}
	if ok, err := path.Match(glob, path.Base(slash)); err == nil && ok {
		return true
	}
	prefix := strings.TrimSuffix(glob, "/*")
	prefix = strings.TrimSuffix(prefix, "/**")
	if prefix != glob && strings.HasPrefix(slash, prefix+"/") {
		return true
	}
	return false
}

// FormatBrief kết xuất bản tóm tắt ngữ cảnh siêu gọn (<250 token) gồm profile, express, kỹ năng đồng hành, QUARANTINE và R_i.
func FormatBrief(st *storage.Store, root, activePath string) string {
	comp := DetectCompanions(root)
	express, prof, _ := ReadVerifiedRuntimeConfig(root)
	expLabel := "off"
	if express {
		expLabel = "on"
	}
	var b strings.Builder
	b.WriteString(fmt.Sprintf("[SEN BRIEF] profile=%s express=%s companions(%s)\n", prof, expLabel, comp.FormatCompact()))
	if notice := AutonomyMirrorUpgradeNotice(root); notice != "" {
		b.WriteString(notice)
	}
	if st == nil {
		b.WriteString("status: uninitialized (run `sen init`)\n")
		return b.String()
	}

	// Bước 1: Kết xuất thông tin phiên bản, phân loại và pha hiện hành của dự án SSDS (nếu đã kích hoạt).
	if proj, _ := st.GetSSDSProject(); proj != nil {
		phStatus := "IN_PROGRESS"
		primaryRole := "Technical Lead"
		if ph, pErr := st.GetSSDSPhase(proj.CurrentPhase); pErr == nil && ph != nil {
			phStatus = ph.Status
			primaryRole = ph.PrimaryRole
		}
		fmt.Fprintf(&b, "[SSDS v%s | cat=%s | wf=%s | phase=%s:%s | role=%s]\n",
			proj.AppliedSSDSVersion, proj.Category, proj.WorkflowTier, proj.CurrentPhase, phStatus, primaryRole)
		latestVer := ssds.LatestAvailableVersion()
		if ssds.CompareSemver(latestVer, proj.AppliedSSDSVersion) > 0 {
			fmt.Fprintf(&b, "ssds_notice: pinned v%s (v%s available — run 'sen sdlc version --check %s')\n",
				proj.AppliedSSDSVersion, latestVer, latestVer)
		}
	}

	// Bước 2: Tổng hợp cảnh báo task OPEN/QUARANTINE, danh sách luật dự án và chỉ thị đóng pha cho tập yêu cầu R_i.
	verifiedTasks := appendTaskBriefWarnings(&b, st, root)
	rules, _ := st.ListRules()
	if len(rules) > 0 {
		b.WriteString(fmt.Sprintf("rules (%d/%d):\n", len(rules), storage.MaxRules))
		for _, r := range rules {
			if MatchRuleGlob(r.PathGlob, activePath) {
				b.WriteString(fmt.Sprintf("  #%d [%s] %s\n", r.ID, r.PathGlob, r.RuleText))
			}
		}
	}

	// Bước 3: Đối chiếu độ phủ yêu cầu để nhắc nhở tiếp tục lập trình hoặc buộc đóng pha SDLC ngay lập tức.
	reqs, _ := st.ListRequirements()
	var pending []string
	for _, r := range reqs {
		if !verifiedTasks[r.ID] {
			pending = append(pending, fmt.Sprintf("%s:%s", r.ID, r.Summary))
		}
	}
	if len(pending) > 0 {
		b.WriteString("pending_reqs: " + strings.Join(pending, " | ") + "\n")
	} else if len(reqs) > 0 {
		b.WriteString(BuildClosureStatusLine(st, len(reqs)))
	} else {
		b.WriteString("reqs: none (capture user intent via `sen intake --quote ... --req ...`)\n")
	}
	return b.String()
}

// appendTaskBriefWarnings ghi cảnh báo task OPEN bị gián đoạn, trạng thái QUARANTINE (3/3) và gợi ý task kế tiếp.
func appendTaskBriefWarnings(b *strings.Builder, st *storage.Store, root string) map[string]bool {
	verified := make(map[string]bool)
	tasks, _ := st.ListTasks()
	nextTask := ""
	for _, t := range tasks {
		if t.Status == "OPEN" {
			if nextTask == "" {
				nextTask = fmt.Sprintf("%s (%s)", t.ID, t.Title)
			}
			failed, _ := workspace.ActiveFailedVerifyCount(st, root, t.ID)
			if failed >= workspace.MaxRepairRounds {
				b.WriteString(fmt.Sprintf(
					"QUARANTINE (3/3 failed verifies) on task %s! Stop blind retries and report objective dialectical root-cause to user (unlock via `sen status --approve` or rollback via `sen undo %s`).\n",
					t.ID, t.ID,
				))
			} else {
				b.WriteString(fmt.Sprintf(
					"WARNING: Interrupted OPEN task %s (%s, risk=%s)! Run `sen undo %s` to restore clean files or `sen verify %s -- <cmd>`.\n",
					t.ID, t.Kind, t.RiskAuto, t.ID, t.ID,
				))
			}
		} else if t.Status != "UNDONE" && t.Status != "VERIFIED" && nextTask == "" {
			nextTask = fmt.Sprintf("%s (%s)", t.ID, t.Title)
		}
		if t.Status == "VERIFIED" {
			for _, r := range t.ReqIDs {
				verified[r] = true
			}
		}
	}
	if nextTask != "" {
		fmt.Fprintf(b, "next_task: %s\n", nextTask)
	}
	return verified
}
