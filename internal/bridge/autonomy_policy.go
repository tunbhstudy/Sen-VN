// Tệp autonomy_policy.go nối chính sách tự hành (internal/autonomy) vào lớp hook đa Harness: không bao giờ chặn chờ người dùng, chỉ hoãn nhóm quyết định quan trọng vào hàng chờ và tự cho phép (kèm nhật ký) mọi force_ask còn lại.
package bridge

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/developerfs0110/Sen-VN/internal/autonomy"
	"github.com/developerfs0110/Sen-VN/internal/redact"
	"github.com/developerfs0110/Sen-VN/internal/storage"
	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// init đăng ký chính sách tự hành làm điểm cắm applyHookPolicy của lớp chuyển đổi Harness.
func init() {
	applyHookPolicy = autonomyHookPolicy
}

// AutonomyEnabled cho biết dự án đang chạy tự hành: SEN_AUTONOMY=on (do `sen mission` đặt) chỉ có thể BẬT; khi kiểm cấu hình + bản sao ngoài workspace, bản sao phải có chữ ký HMAC hợp lệ và bị ràng buộc bởi cấu hình đã ký (chống ghi lén `"on"` vào bản sao hoặc phát lại cấu hình cũ).
func AutonomyEnabled(root string) bool {
	if autonomy.EnvOverride() == "on" {
		return true
	}
	if strings.TrimSpace(root) == "" {
		return false
	}
	// Dò từ dự án lên các thư mục cha nhưng dừng tại git root (dự án con trong cùng kho bị đẩy chung khi push; thư mục Workspace phía trên kho không lan tự hành xuống).
	for dir := filepath.Clean(root); ; {
		if autonomyEnabledForDir(dir) {
			return true
		}
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			return false
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false
		}
		dir = parent
	}
}

// AutonomyStateUnverifiable báo không thể xác định chắc chắn trạng thái tự hành của dự án (hoặc dự án cha trong cùng kho git): cấu hình đã ký có .sen/config.hmac nhưng không xác minh được, hoặc khóa HMAC cấp OS đã mất. Cổng quản trị coi trường hợp này như đang tự hành (fail-closed) thay vì coi là tắt.
func AutonomyStateUnverifiable(root string) bool {
	if strings.TrimSpace(root) == "" {
		return false
	}
	for dir := filepath.Clean(root); ; {
		if configTrustBroken(dir) {
			return true
		}
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			return false
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false
		}
		dir = parent
	}
}

// configTrustBroken kiểm tra một thư mục dự án: bỏ qua thư mục không có .sen/config.json; cấu hình kiểu cũ thiếu config.hmac (nâng cấp v1.2, cần --rekey-hmac) chỉ bị coi là hỏng khi khóa OS cũng mất.
func configTrustBroken(dir string) bool {
	if _, err := os.Stat(filepath.Join(dir, ".sen", "config.json")); err != nil {
		return false
	}
	_, exists, err := workspace.VerifySignedConfig(dir)
	if !exists || err == nil {
		return false
	}
	if _, hErr := os.Stat(filepath.Join(dir, ".sen", "config.hmac")); hErr == nil {
		return true
	}
	return !workspace.ProjectHMACKeyExists(dir)
}

// autonomyMirrorState biểu diễn trạng thái xác thực chữ ký HMAC của tệp bản sao tự hành ngoài workspace.
type autonomyMirrorState int

const (
	mirrorAbsent autonomyMirrorState = iota
	mirrorSignedOn
	mirrorSignedOff
	mirrorLegacyOn
	mirrorInvalid
)

// readAutonomyMirrorState đọc và xác thực chữ ký HMAC tệp bản sao tự hành ngoài workspace (phân biệt bản ký hợp lệ, bản cũ v1.10 chưa ký và bản bị giả mạo).
func readAutonomyMirrorState(dir string) autonomyMirrorState {
	if _, err := os.Stat(filepath.Join(dir, ".sen")); err != nil {
		return mirrorAbsent
	}
	path := harnessMirrorPath(dir, ".autonomy")
	if path == "" {
		return mirrorAbsent
	}
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return mirrorAbsent
	}
	if err != nil {
		return mirrorInvalid
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "on" {
		return mirrorLegacyOn
	}
	parts := strings.Split(trimmed, ":")
	if len(parts) == 3 && parts[0] == "v1" && (parts[1] == "on" || parts[1] == "off") {
		if workspace.VerifyProjectMirrorHMAC(dir, "autonomy", parts[1], parts[2]) {
			if parts[1] == "on" {
				return mirrorSignedOn
			}
			return mirrorSignedOff
		}
	}
	return mirrorInvalid
}

// autonomyEnabledForDir kết hợp cấu hình đã ký HMAC và bản sao đã ký ngoài workspace (chống ghi lén "on" vào bản sao, chống phát lại cấu hình cũ và giữ chốt chống hạ bằng config giả).
func autonomyEnabledForDir(dir string) bool {
	if _, err := os.Stat(filepath.Join(dir, ".sen")); err != nil {
		return false
	}
	mState := readAutonomyMirrorState(dir)
	cfgPath := filepath.Join(dir, ".sen", "config.json")
	if _, err := os.Stat(cfgPath); err != nil {
		if mState == mirrorLegacyOn || mState == mirrorInvalid {
			RecordHarnessTamper(dir, []string{"unsigned or forged autonomy mirror detected without signed config"})
		}
		return false
	}
	cfg, exists, cfgErr := workspace.VerifySignedConfig(dir)
	if cfgErr != nil {
		// Cấu hình bị sửa trộm hoặc thiếu .hmac: chỉ duy trì tự hành nếu bản sao ngoài workspace có chữ ký HMAC hợp lệ là "on".
		if mState == mirrorSignedOn {
			return true
		}
		if mState == mirrorLegacyOn || mState == mirrorInvalid {
			RecordHarnessTamper(dir, []string{"unsigned or forged autonomy mirror detected alongside invalid config"})
		}
		return false
	}
	if !exists || cfg == nil {
		return false
	}
	cfgOn := strings.EqualFold(strings.TrimSpace(cfg.Autonomy), "on")
	if !cfgOn {
		// Cấu hình đã ký đang tắt/rỗng: mọi bản sao chưa ký hoặc hỏng chữ ký đều bị chặn và ghi nhận tamper; không bao giờ bật bằng phép OR.
		if mState == mirrorLegacyOn || mState == mirrorInvalid {
			RecordHarnessTamper(dir, []string{"unsigned or forged autonomy mirror detected while signed config autonomy is off"})
		}
		return false
	}
	switch mState {
	case mirrorSignedOn:
		return true
	case mirrorSignedOff:
		// Người dùng đã tắt tự hành (bản sao đã ký là "off"): chặn phát lại tệp config.json cũ.
		return false
	case mirrorLegacyOn:
		// Dự án nâng cấp từ v1.10.0 có bản sao "on" chưa ký: hạ an toàn không ghi tamper giả, nhắc ký lại 1 lần trên TTY.
		return false
	case mirrorInvalid:
		RecordHarnessTamper(dir, []string{"autonomy mirror HMAC verification failed"})
		return false
	default:
		// Không có tệp bản sao (dự án đã có config.json ký HMAC hợp lệ là "on").
		return true
	}
}

// AutonomyMirrorUpgradeNotice trả về thông báo ngắn 1 dòng khi dự án v1.10 có config "on" hợp lệ nhưng bản sao tự hành chưa được ký HMAC.
func AutonomyMirrorUpgradeNotice(root string) string {
	if strings.TrimSpace(root) == "" {
		return ""
	}
	if signedAutonomyOn(root) && readAutonomyMirrorState(root) == mirrorLegacyOn {
		return "autonomy_notice: legacy unsigned autonomy mirror detected (autonomy paused fail-safe; run `sen status --autonomy on` once in an interactive terminal to sign the mirror)\n"
	}
	return ""
}

// RecordAutonomyMirror ghi bản sao trạng thái tự hành có chữ ký HMAC (v1:on:<sig> hoặc v1:off:<sig>) ngoài workspace; chỉ gọi từ lệnh `sen status --autonomy` của người dùng.
func RecordAutonomyMirror(root string, on bool) error {
	path := harnessMirrorPath(root, ".autonomy")
	if path == "" {
		return fmt.Errorf("cannot resolve the Sen key directory to record autonomy state")
	}
	val := "off"
	if on {
		val = "on"
	}
	sig, err := workspace.ComputeProjectMirrorHMAC(root, "autonomy", val)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, []byte("v1:"+val+":"+sig+"\n"), 0o600)
}

// signedAutonomyOn đọc cấu hình đã ký của một thư mục dự án (bỏ qua nhanh nếu không có .sen/config.json) và báo tự hành đang bật.
func signedAutonomyOn(dir string) bool {
	if _, err := os.Stat(filepath.Join(dir, ".sen", "config.json")); err != nil {
		return false
	}
	cfg, exists, err := workspace.VerifySignedConfig(dir)
	return err == nil && exists && cfg != nil && strings.EqualFold(strings.TrimSpace(cfg.Autonomy), "on")
}

// toolTargets mô tả thao tác sắp chạy: tên công cụ, dòng lệnh shell hoặc danh sách tệp đích.
type toolTargets struct {
	Tool     string
	Command  string
	Paths    []string
	IsShell  bool
	IsWrite  bool
	Deleting bool
}

// extractToolTargets đọc payload PreToolUse (mọi Harness) để lấy lệnh shell hoặc các tệp sắp bị ghi/xóa.
func extractToolTargets(raw []byte) toolTargets {
	var p hookPayload
	if json.Unmarshal(raw, &p) != nil {
		return toolTargets{}
	}
	normalizeHookPayload(&p)
	tc := p.ToolCall
	if tc == nil && strings.TrimSpace(p.ToolName) != "" {
		tc = &hookToolCall{Name: p.ToolName, Args: p.ToolInput}
	}
	if tc == nil {
		return toolTargets{}
	}
	name := strings.ToLower(strings.TrimSpace(tc.Name))
	t := toolTargets{Tool: tc.Name, IsShell: shellToolNames[name], IsWrite: writeToolNames[name], Deleting: name == "delete_file"}
	// Shell: lấy dòng lệnh dạng chuỗi hoặc argv; Ghi tệp: lấy đường dẫn đơn hoặc danh sách tệp trong patch Codex.
	if t.IsShell {
		t.Command = extractStringArg(tc.Args, "CommandLine", "command", "cmd", "script", "chars")
		if t.Command == "" {
			t.Command = joinArgvArg(tc.Args, "command", "cmd")
		}
		return t
	}
	if name == "apply_patch" {
		t.Paths = extractApplyPatchPaths(tc.Args)
		patch := extractStringArg(tc.Args, "input", "patch")
		t.Deleting = strings.Contains(patch, "*** Delete File:")
		return t
	}
	if pth := extractStringArg(tc.Args, "Path", "TargetFile", "file_path", "path", "notebook_path"); pth != "" {
		t.Paths = []string{pth}
	}
	return t
}

// classifyTargets trả về nhóm quyết định và đích (đã che bí mật) của thao tác; với nhiều tệp, đích gồm MỌI tệp quan trọng để một lần duyệt không "kéo theo" tệp quan trọng khác.
func classifyTargets(t toolTargets) (string, string) {
	if t.IsShell {
		return classifyShell(t.Command), redact.ScrubText(t.Command)
	}
	// Gom mọi tệp quan trọng; nhóm quyết định lấy theo tệp quan trọng đầu tiên, đích là toàn bộ danh sách.
	cat := autonomy.CatNone
	var critical []string
	for _, pth := range t.Paths {
		if c := autonomy.ClassifyPath(pth, t.Deleting); c != autonomy.CatNone {
			if cat == autonomy.CatNone {
				cat = c
			}
			critical = append(critical, pth)
		}
	}
	if len(critical) > 0 {
		return cat, strings.Join(critical, ",")
	}
	return autonomy.CatNone, strings.Join(t.Paths, ",")
}

// classifyShell kết hợp bộ phát hiện lệnh Sen của lõi (chịu được nháy/backtick/caret, bọc powershell -c, go run) với phân loại regex của gói autonomy; lõi yêu cầu người duyệt thì không bao giờ được tự cho phép.
func classifyShell(cmd string) string {
	if hit, reason := commandRequiresHumanGovernanceConfirmation(cmd); hit {
		if strings.Contains(reason, "Autonomy Gate") || strings.Contains(reason, "Mission Gate") {
			return autonomy.CatHumanControl
		}
		// Cờ rủi ro thường (mở khóa xóa/sửa test trong phạm vi task, dọn kho, công cụ phụ trợ) được tự duyệt kèm nhật ký theo thiết kế tự hành; thao tác thật sau đó vẫn được phân loại riêng.
		for _, routine := range autonomyRoutineGovernanceFlags {
			if strings.Contains(reason, routine) {
				return autonomy.ClassifyCommand(cmd)
			}
		}
		return autonomy.CatGovernance
	}
	return autonomy.ClassifyCommand(cmd)
}

// GovernanceGateReason trả về lý do cổng quản trị lõi cho một dòng lệnh sen (rỗng nếu lệnh không cần người duyệt); dùng để `sen` tự cưỡng chế ngay trong tiến trình.
func GovernanceGateReason(cmdLine string) string {
	if hit, reason := commandRequiresHumanGovernanceConfirmation(cmdLine); hit {
		return reason
	}
	return ""
}

// IsHumanOnlyGateReason cho biết lý do cổng thuộc nhóm lệnh chỉ người dùng tự chạy (duyệt quyết định, bật/tắt tự hành, khởi chạy mission, gỡ hook/xóa sổ cái, cấu hình archive).
func IsHumanOnlyGateReason(reason string) bool {
	return strings.Contains(reason, "Autonomy Gate") ||
		strings.Contains(reason, "Mission Gate") ||
		strings.Contains(reason, "Uninstall Gate") ||
		strings.Contains(reason, "Archive Gate")
}

// IsRoutineGateReason cho biết lý do cổng thuộc nhóm cờ rủi ro thường được tự duyệt khi tự hành.
func IsRoutineGateReason(reason string) bool {
	for _, routine := range autonomyRoutineGovernanceFlags {
		if strings.Contains(reason, routine) {
			return true
		}
	}
	return false
}

// autonomyRoutineGovernanceFlags là các cờ lõi buộc hỏi khi có người trực nhưng được tự duyệt (có ghi vết) khi chạy tự hành; --allow-edit-tests và --allow-delete luôn phải vào hàng chờ người duyệt (G11).
var autonomyRoutineGovernanceFlags = []string{"`--clean-repo`", "`--sync-upstream`", "`--install-toolchain`"}

// autonomyHookPolicy biến đổi phản hồi lõi tại PreToolUse khi tự hành bật: giữ nguyên deny cứng, hoãn nhóm quan trọng, tự cho phép phần còn lại.
func autonomyHookPolicy(st *storage.Store, root string, ctx HookContext, raw []byte, resp map[string]any) map[string]any {
	if ctx.Event != "PreToolUse" || !AutonomyEnabled(root) {
		return resp
	}
	decision, _ := resp["decision"].(string)
	if decision == "deny" {
		return resp
	}
	t := extractToolTargets(raw)
	if t.Tool == "" {
		return resp
	}
	// Công cụ ghi tệp mà không xác định được tệp đích thì không thể phân loại -> chặn (fail-closed), tránh tự cho phép mù.
	if t.IsWrite && len(t.Paths) == 0 {
		return map[string]any{"decision": "deny", "reason": "[SEN AUTONOMY] Cannot determine the target file of this write tool call; blocked (fail-closed). Use a standard edit tool with an explicit file path."}
	}
	cat, target := classifyTargets(t)

	// Bước 1: Lệnh điều khiển dành riêng cho người (duyệt quyết định, bật/tắt tự hành) luôn hỏi trực tiếp, không bao giờ tự cho phép.
	if cat == autonomy.CatHumanControl {
		return map[string]any{"decision": "force_ask", "reason": "Sen human-control command (`--decide` / `--autonomy`) must be confirmed by the user personally."}
	}
	// Bước 2: Thao tác ngoài nhóm quan trọng -> tự cho phép; force_ask được ghi nhật ký để người dùng xem lại sau.
	if !autonomy.IsDeferredCategory(cat) {
		if decision == "force_ask" {
			reason, _ := resp["reason"].(string)
			recordAutoApproval(root, t.Tool, target, reason)
			return map[string]any{"decision": "allow", "sen_affirm": true}
		}
		if decision == "allow" && t.IsWrite {
			return map[string]any{"decision": "allow", "sen_affirm": true}
		}
		return resp
	}
	// Bước 3: Nhóm quan trọng -> tra hàng chờ: đã duyệt thì cho qua, bị từ chối thì chặn, còn lại hoãn (không bao giờ chặn chờ).
	return deferOrResolve(root, t.Tool, target, cat, resp)
}

// deferOrResolve tra/ghi hàng chờ quyết định cho một thao tác thuộc nhóm quan trọng và trả phản hồi tương ứng.
func deferOrResolve(root, tool, target, cat string, resp map[string]any) map[string]any {
	reason, _ := resp["reason"].(string)
	q, err := autonomy.Load(root)
	if err != nil {
		return map[string]any{"decision": "deny", "reason": "Sen autonomy queue unreadable (" + err.Error() + "); critical action blocked (fail-closed)."}
	}
	fp := autonomy.Fingerprint(tool, target, cat)
	if d := q.Lookup(fp); d != nil {
		switch d.Status {
		case autonomy.StatusApproved:
			return map[string]any{"decision": "allow", "sen_affirm": true}
		case autonomy.StatusRejected:
			return map[string]any{"decision": "deny", "reason": fmt.Sprintf("[SEN AUTONOMY] %s was REJECTED by the user (%s). Do not retry or work around it.", d.ID, autonomy.CategoryLabelVI(cat))}
		}
	}
	d := q.Defer(tool, target, cat, reason)
	if err := q.Save(root); err != nil {
		return map[string]any{"decision": "deny", "reason": "Sen autonomy queue not writable; critical action blocked (fail-closed)."}
	}
	return map[string]any{
		"decision": "deny",
		"reason": fmt.Sprintf("[SEN AUTONOMY] Deferred %s (%s: %s) for human approval. Do NOT retry, rephrase, or work around this action (no other tool, script, or smaller steps). Continue with independent work; if nothing else remains, finish and list pending decisions (`sen status --decisions`).",
			d.ID, cat, target),
	}
}

// recordAutoApproval ghi nhật ký thao tác rủi ro được tự cho phép (bỏ qua lỗi ghi để không bao giờ chặn luồng tự hành).
func recordAutoApproval(root, tool, target, reason string) {
	if strings.TrimSpace(root) == "" {
		return
	}
	if q, err := autonomy.Load(root); err == nil {
		q.RecordAuto(tool, target, reason)
		_ = q.Save(root)
	}
}
