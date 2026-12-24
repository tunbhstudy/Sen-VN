// Tệp autonomy_policy.go nối chính sách tự hành (internal/autonomy) vào lớp hook đa Harness: không bao giờ chặn chờ người dùng, chỉ hoãn nhóm quyết định quan trọng vào hàng chờ và tự cho phép (kèm nhật ký) mọi force_ask còn lại.
package bridge

import (
	"encoding/json"
	"errors"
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

// AutonomyEnabled cho biết dự án đang chạy tự hành: SEN_AUTONOMY=on (do `sen mission` đặt) chỉ có thể BẬT; ngoài ra cấu hình đã ký VÀ bản sao ký HMAC ngoài workspace phải cùng "on" và cùng nonce (ghi lén "on" vào một nơi, xóa bản sao hay làm hỏng config đều cho kết quả tắt; phát lại đồng bộ cả cặp cũ là giới hạn cùng tài khoản OS, xem autonomyEnabledForDir).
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

// configTrustBroken kiểm tra một thư mục dự án; xóa BẤT KỲ tổ hợp nào trong 3 tệp config đều phải cho kết quả "không xác minh
// được" (cổng quản trị fail-closed), trừ dự án mới thật sự (không dấu vết) và cấu hình kiểu cũ v1.2 thật sự (thiếu config.hmac,
// chưa từng được v1.10.1 ký: không có bản sao đã ký ngoài workspace, không có mirror tự hành, còn khóa OS -> cần --rekey-hmac).
func configTrustBroken(dir string) bool {
	senDir := filepath.Join(dir, ".sen")
	has := func(name string) bool { _, err := os.Stat(filepath.Join(senDir, name)); return err == nil }
	if !has("config.json") {
		if _, sErr := os.Stat(senDir); sErr != nil {
			return false
		}
		// Còn tệp băm hoặc chữ ký mà mất config.json -> xóa một phần; vắng cả 3 -> xét dấu vết dự án đã từng ký.
		if has("config.sha256") || has("config.hmac") {
			return true
		}
		return ConfigAbsenceTamperReason(dir) != ""
	}
	_, exists, err := workspace.VerifySignedConfig(dir)
	if !exists || err == nil {
		return false
	}
	if has("config.hmac") {
		return true
	}
	// Thiếu config.hmac: dự án đã có dấu vết ký của v1.10.1 thì đây là xóa trộm, không phải cấu hình kiểu cũ.
	if workspace.ConfigBackupExists(dir) {
		return true
	}
	if st, _ := readAutonomyMirrorState(dir); st != mirrorAbsent {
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

// autonomyMirrorValue ghép giá trị được ký của bản sao: trạng thái + mã nonce của lần bật/tắt (gắn bản sao với đúng cấu hình đã ký).
func autonomyMirrorValue(val, nonce string) string {
	return val + "|" + strings.TrimSpace(nonce)
}

// readAutonomyMirrorState đọc và xác thực bản sao tự hành ngoài workspace; trả về trạng thái và nonce đã ký. Định dạng hiện
// hành là `v2:<on|off>:<nonce>:<hmac>`; `on` trần (v1.10.0) và `v1:on:<sig>` (bản nháp v1.10.1 chưa phát hành) là bản cũ chưa
// gắn cấu hình, chỉ được coi là "cần người dùng ký lại", không bao giờ bật tự hành.
func readAutonomyMirrorState(dir string) (autonomyMirrorState, string) {
	if _, err := os.Stat(filepath.Join(dir, ".sen")); err != nil {
		return mirrorAbsent, ""
	}
	path := harnessMirrorPath(dir, ".autonomy")
	if path == "" {
		return mirrorAbsent, ""
	}
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return mirrorAbsent, ""
	}
	if err != nil {
		return mirrorInvalid, ""
	}
	// Phân loại theo định dạng: bản cũ (on trần, v1) không bao giờ bật tự hành; chỉ v2 có HMAC hợp lệ mới trả về nonce.
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "on" || strings.HasPrefix(trimmed, "v1:on:") {
		return mirrorLegacyOn, ""
	}
	if strings.HasPrefix(trimmed, "v1:off:") {
		return mirrorSignedOff, ""
	}
	parts := strings.Split(trimmed, ":")
	if len(parts) == 4 && parts[0] == "v2" && (parts[1] == "on" || parts[1] == "off") {
		if workspace.VerifyProjectMirrorHMAC(dir, "autonomy", autonomyMirrorValue(parts[1], parts[2]), parts[3]) {
			if parts[1] == "on" {
				return mirrorSignedOn, parts[2]
			}
			return mirrorSignedOff, parts[2]
		}
	}
	return mirrorInvalid, ""
}

// autonomyEnabledForDir chỉ bật tự hành khi CẢ HAI nguồn cùng hợp lệ và khớp nhau: cấu hình .sen/config.json xác minh được
// chữ ký và ghi "on", VÀ bản sao ngoài workspace ký HMAC là "on" với cùng nonce. Mọi trường hợp còn lại lấy giá trị chặt hơn
// (tắt); không có nhánh nào quyết định bằng một nguồn duy nhất.
//
// Giới hạn đã biết: agent chạy cùng tài khoản OS mà khôi phục được ĐỒNG THỜI cả bộ config cũ lẫn bản sao cũ (phát lại cả cặp)
// thì không phân biệt được với trạng thái thật; cơ chế này chỉ buộc phải khôi phục đồng bộ cả hai nơi.
func autonomyEnabledForDir(dir string) bool {
	if _, err := os.Stat(filepath.Join(dir, ".sen")); err != nil {
		return false
	}
	mState, mNonce := readAutonomyMirrorState(dir)
	cfg, exists, cfgErr := workspace.VerifySignedConfig(dir)
	// Nhánh 1: cấu hình không xác minh được -> luôn tắt (cổng quản trị đã fail-closed riêng qua AutonomyStateUnverifiable).
	if cfgErr != nil {
		switch {
		case errors.Is(cfgErr, workspace.ErrConfigReplayed):
			RecordHarnessTamper(dir, []string{"replayed .sen/config.json: validly signed but older than the signed backup outside the workspace"})
		case errors.Is(cfgErr, workspace.ErrConfigGenerationMissing):
			RecordHarnessTamper(dir, []string{".sen/config.json has no config generation although the project was already saved with one (written by an older Sen or copied back; review with `sen status --repair-config`)"})
		case errors.Is(cfgErr, workspace.ErrConfigTrailMissing):
			RecordHarnessTamper(dir, []string{"signed config backup or generation marker outside the workspace is missing (deleted)"})
		}
		if mState == mirrorInvalid {
			RecordHarnessTamper(dir, []string{"autonomy mirror HMAC verification failed alongside an unverifiable config"})
		}
		return false
	}
	// Nhánh 2: cấu hình vắng mặt -> tắt; còn bản sao tự hành mà mất cấu hình là dấu hiệu xóa trộm.
	if !exists || cfg == nil {
		if mState != mirrorAbsent {
			RecordHarnessTamper(dir, []string{"autonomy mirror present but the signed .sen/config.json is missing"})
		}
		return false
	}
	cfgOn := strings.EqualFold(strings.TrimSpace(cfg.Autonomy), "on")
	if !cfgOn {
		if mState == mirrorLegacyOn || mState == mirrorInvalid || mState == mirrorSignedOn {
			RecordHarnessTamper(dir, []string{"autonomy mirror says on (or is forged) while the signed config autonomy is off"})
		}
		return false
	}
	// Nhánh 3: cấu hình "on" -> bản sao phải là "on" đã ký với đúng nonce của cấu hình.
	switch mState {
	case mirrorSignedOn:
		if mNonce == strings.TrimSpace(cfg.AutonomyNonce) {
			return true
		}
		RecordHarnessTamper(dir, []string{"autonomy mirror nonce does not match the signed config (stale mirror or replayed config)"})
		return false
	case mirrorSignedOff:
		RecordHarnessTamper(dir, []string{"signed config says autonomy on but the signed mirror says off (replayed config)"})
		return false
	case mirrorInvalid:
		RecordHarnessTamper(dir, []string{"autonomy mirror HMAC verification failed"})
		return false
	default:
		// Bản sao cũ chưa ký (nâng cấp từ v1.10.0) hoặc vắng bản sao: tạm dừng an toàn, nhắc người dùng ký lại trên TTY.
		return false
	}
}

// AutonomyMirrorUpgradeNotice trả về thông báo 1 dòng khi cấu hình ký "on" nhưng bản sao tự hành vắng mặt hoặc là bản cũ chưa
// gắn cấu hình (tự hành đang tạm dừng an toàn cho tới khi người dùng chạy lại `sen status --autonomy on` trên terminal).
func AutonomyMirrorUpgradeNotice(root string) string {
	if strings.TrimSpace(root) == "" || !signedAutonomyOn(root) {
		return ""
	}
	if st, _ := readAutonomyMirrorState(root); st == mirrorLegacyOn || st == mirrorAbsent {
		return "autonomy_notice: autonomy mirror is missing or unsigned (autonomy paused fail-safe; run `sen status --autonomy on` once in an interactive terminal to re-sign it)\n"
	}
	return ""
}

// RecordAutonomyMirror ghi bản sao trạng thái tự hành `v2:<on|off>:<nonce>:<hmac>` ngoài workspace, lấy nonce từ cấu hình đã
// ký hiện tại (cấu hình phải xác minh được và cùng trạng thái); chỉ gọi từ lệnh `sen status --autonomy` / `--repair-config`.
func RecordAutonomyMirror(root string, on bool) error {
	path := harnessMirrorPath(root, ".autonomy")
	if path == "" {
		return fmt.Errorf("cannot resolve the Sen key directory to record autonomy state")
	}
	val := "off"
	if on {
		val = "on"
	}
	// Bản sao chỉ được ký theo cấu hình đã xác minh: trạng thái phải khớp cấu hình và nonce lấy đúng từ cấu hình đó.
	cfg, exists, err := workspace.VerifySignedConfig(root)
	if err != nil {
		return fmt.Errorf("refusing to sign the autonomy mirror against an unverifiable config: %w", err)
	}
	nonce := ""
	if exists && cfg != nil {
		if on != strings.EqualFold(strings.TrimSpace(cfg.Autonomy), "on") {
			return fmt.Errorf("autonomy mirror (%s) must match the signed config (autonomy=%q)", val, cfg.Autonomy)
		}
		nonce = strings.TrimSpace(cfg.AutonomyNonce)
	} else if on {
		return fmt.Errorf("cannot sign an autonomy=on mirror without a signed .sen/config.json")
	}
	if strings.ContainsAny(nonce, ":|\r\n") {
		return fmt.Errorf("invalid autonomy nonce in config")
	}
	sig, err := workspace.ComputeProjectMirrorHMAC(root, "autonomy", autonomyMirrorValue(val, nonce))
	if err != nil {
		return err
	}
	return workspace.WriteFileAtomic(path, []byte("v2:"+val+":"+nonce+":"+sig+"\n"), 0o600)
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
