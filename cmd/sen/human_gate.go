// Tệp human_gate.go cưỡng chế ngay trong tiến trình `sen` (không phụ thuộc hook) rằng lệnh dành riêng cho người chỉ chạy từ terminal tương tác ngoài mission, và lệnh quản trị không thể bị agent tự chạy khi đang tự hành.
package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/developerfs0110/Sen-VN/internal/bridge"
	"github.com/developerfs0110/Sen-VN/internal/mission"
	"github.com/developerfs0110/Sen-VN/internal/storage"
)

// gateConfirmedHuman ghi nhận lần chạy lệnh hiện tại đã qua thử thách mã ở cổng chung, để cổng nới lỏng trong lệnh không hỏi mã lần hai.
// RunInDir đặt lại cờ này ở đầu và cuối mỗi lần chạy.
var gateConfirmedHuman bool

// stdinIsTerminal báo stdin là console/terminal thật (agent chạy lệnh qua pipe thì không phải); biến gói để kiểm thử thay thế.
var stdinIsTerminal = func() bool {
	fi, err := os.Stdin.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// runnerNonceEnv là biến môi trường mang mã một lần cho runner mission chạy nền do chính `sen mission start --detach` sinh ra.
const runnerNonceEnv = "SEN_RUNNER_NONCE"

// insideMission cho biết tiến trình đang chạy bên trong agent của một mission (môi trường do runner đặt).
func insideMission() bool {
	return strings.TrimSpace(os.Getenv("SEN_MISSION")) != ""
}

// enforceHumanGate chặn lệnh cần người dùng thật trước khi định tuyến: lệnh chỉ-dành-cho-người, ký lại HMAC và lệnh quản trị khi tự hành bật đều cần terminal ngoài mission VÀ vượt qua thử thách gõ lại mã ngẫu nhiên trên console hiển thị (console ẩn do agent tự mở không qua được).
func enforceHumanGate(root, cmd string, rest []string) error {
	if cmd == "brief" {
		return nil
	}
	// Kiểm tra trực tiếp argv (không dựng lại chuỗi lệnh) để đối số chứa ; | & hay dấu nháy không thể che các cờ phía sau.
	reason := bridge.SenArgsGateReason(append([]string{cmd}, rest...))
	if reason == "" || bridge.IsRoutineGateReason(reason) {
		return nil
	}
	interactive := stdinIsTerminal() && !insideMission()
	// `--repair-config` đứng một mình: chỉ cần terminal tương tác ở đây; thử thách mã được chạy bên trong lệnh SAU khi người dùng
	// đã thấy khác biệt cấu hình (một lần gõ mã). Đi kèm cờ quản trị khác thì vẫn qua cổng thường bên dưới.
	// `--accept-hooks` đứng một mình cũng vậy: mã được hỏi SAU khi người dùng đã thấy danh sách hook sẽ ký (review delta, D1).
	if flag := onlySelfChallengingGate(cmd, rest); flag != "" {
		if !interactive {
			return fmt.Errorf("refused: `sen status %s` must be typed by the human in an interactive terminal (not by an AI agent, script, or mission). %s", flag, reason)
		}
		return nil
	}
	// Lệnh chỉ dành cho người: duyệt quyết định, bật/tắt tự hành, khởi chạy mission (ngoại lệ: runner nền có mã một lần hợp lệ).
	if bridge.IsHumanOnlyGateReason(reason) {
		if cmd == "mission" && consumeRunnerNonce(root, rest) {
			return nil
		}
		if !interactive {
			return fmt.Errorf("refused: this command must be typed by the human in an interactive terminal (not by an AI agent, script, or mission). %s", reason)
		}
		return confirmHumanForGate(reason)
	}
	// Ký lại HMAC (kể cả cấu hình kiểu cũ thiếu config.hmac) luôn cần người ở terminal: agent không được tự hợp thức hóa một config đã sửa.
	if requestsRekey(cmd, rest) {
		if !interactive {
			return fmt.Errorf("refused: `sen status --rekey-hmac` re-signs the project config and must be typed by the human in an interactive terminal. %s", reason)
		}
		return confirmHumanForGate(reason)
	}
	// Cờ bỏ qua cổng an ninh, đặt lại baseline hoặc tự phê duyệt (H1) luôn cần người ở terminal bất kể chế độ tự hành bật hay tắt.
	if requestsCriticalBypass(cmd, rest) {
		if !interactive {
			return fmt.Errorf("refused: critical governance bypass must be typed by the human in an interactive terminal (not by an AI agent, script, or mission). %s", reason)
		}
		return confirmHumanForGate(reason)
	}
	// Lệnh quản trị khác: khi tự hành bật hoặc đang chạy trong mission không có người duyệt từng lệnh, nên agent không được tự chạy.
	if bridge.AutonomyEnabled(root) || insideMission() {
		if !interactive {
			return fmt.Errorf("refused while unattended autonomy is on: run this governance command yourself in a terminal. %s", reason)
		}
		return confirmHumanForGate(reason)
	}
	// Fail-closed: cấu hình ký bị sửa hoặc khóa OS bị xóa thì không biết tự hành đang bật hay tắt, nên xử lý như đang bật.
	if bridge.AutonomyStateUnverifiable(root) {
		if !interactive {
			return fmt.Errorf("refused: the signed Sen config or project key cannot be verified, so unattended autonomy cannot be ruled out; run this governance command yourself in a terminal. %s", reason)
		}
		return confirmHumanForGate(reason)
	}
	return nil
}

// confirmHumanForGate chạy thử thách mã của cổng chung và ghi nhận kết quả cho lần chạy hiện tại.
func confirmHumanForGate(reason string) error {
	if err := confirmHuman(reason); err != nil {
		return err
	}
	gateConfirmedHuman = true
	return nil
}

// requireHumanForLoosening buộc mọi thao tác nới lỏng thiết lập quản trị đã ký (hạ governance, tắt chuẩn kiểm, bật express/tự hành,
// cấp quyền push main, hạ tier SDLC) phải do người gõ ở terminal tương tác ngoài mission và qua thử thách mã, kể cả khi tự hành tắt
// và không có hook (Kiểm R1, P1). Danh sách rỗng (không đổi hoặc chỉ nâng lên mức chặt hơn) thì không hỏi gì.
func requireHumanForLoosening(action string, loosened []string) error {
	if len(loosened) == 0 {
		return nil
	}
	what := strings.Join(loosened, "; ")
	if !stdinIsTerminal() || insideMission() {
		return fmt.Errorf("refused: %s would loosen signed governance settings (%s); only the human may loosen them, typed in an interactive terminal (not by an AI agent, script, or mission). Tightening needs no confirmation", action, what)
	}
	if gateConfirmedHuman {
		return nil
	}
	return confirmHumanForGate("Sen Governance Loosening Gate: " + action + " loosens " + what + ".")
}

// governanceModeRank xếp hạng độ chặt của governance_mode (rỗng coi như auto).
func governanceModeRank(v string) int {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "personal":
		return 0
	case "enterprise":
		return 2
	}
	return 1
}

// triStateRank xếp hạng độ chặt của chuẩn tri-state seo/comments/web-guard (rỗng coi như auto).
func triStateRank(v string) int {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "off":
		return 0
	case "on":
		return 2
	}
	return 1
}

// normProfile chuẩn hóa domain_profile (rỗng coi như auto).
func normProfile(v string) string {
	p := strings.ToLower(strings.TrimSpace(v))
	if p == "" {
		return "auto"
	}
	return p
}

// profileChangeIsTightening chỉ coi là nâng mức khi giữ nguyên, khi chọn hồ sơ cụ thể (trừ docs) thay cho auto, hoặc code -> web
// (web thêm SEO và Web Guard). Mọi đổi hồ sơ khác có thể bỏ bớt kiểm tra nên được xử lý thận trọng là nới lỏng.
func profileChangeIsTightening(oldP, newP string) bool {
	o, n := normProfile(oldP), normProfile(newP)
	return o == n || (o == "auto" && n != "docs") || (o == "code" && n == "web")
}

// loosenedConfigFields liệt kê các trường của cấu hình mới lỏng hơn cấu hình cũ, dạng `trường: "cũ" -> "mới"`.
// timeout_seconds không được tính: nó chỉ giới hạn thời gian chạy tiến trình con, không đổi kết luận của bất kỳ cổng kiểm nào.
func loosenedConfigFields(oldCfg, newCfg Config) []string {
	var out []string
	add := func(field string, a, b any) {
		out = append(out, fmt.Sprintf("%s: %q -> %q", field, fmt.Sprint(a), fmt.Sprint(b)))
	}
	// Nhóm cổng kiểm: hạ mức quản trị, tắt chuẩn SEO/comment/web guard, bật express hay tự hành, đổi chuyên ngành hoặc suite verify.
	if governanceModeRank(newCfg.GovernanceMode) < governanceModeRank(oldCfg.GovernanceMode) {
		add("governance_mode", oldCfg.GovernanceMode, newCfg.GovernanceMode)
	}
	for _, f := range []struct {
		name     string
		old, new string
	}{
		{"seo_standard", oldCfg.SEOStandard, newCfg.SEOStandard},
		{"comment_standard", oldCfg.CommentStandard, newCfg.CommentStandard},
		{"web_guard_standard", oldCfg.WebGuardStandard, newCfg.WebGuardStandard},
	} {
		if triStateRank(f.new) < triStateRank(f.old) {
			add(f.name, f.old, f.new)
		}
	}
	if newCfg.ExpressMode && !oldCfg.ExpressMode {
		add("express_mode", false, true)
	}
	if strings.EqualFold(strings.TrimSpace(newCfg.Autonomy), "on") && !strings.EqualFold(strings.TrimSpace(oldCfg.Autonomy), "on") {
		add("autonomy", oldCfg.Autonomy, newCfg.Autonomy)
	}
	if !profileChangeIsTightening(oldCfg.DomainProfile, newCfg.DomainProfile) {
		add("domain_profile", oldCfg.DomainProfile, newCfg.DomainProfile)
	}
	if strings.Join(newCfg.ProjectVerifyCmd, "\x00") != strings.Join(oldCfg.ProjectVerifyCmd, "\x00") {
		add("project_verify_cmd", strings.Join(oldCfg.ProjectVerifyCmd, " "), strings.Join(newCfg.ProjectVerifyCmd, " "))
	}
	// Nhóm thực thi và đẩy mã: thêm binary được chạy, bật auto-push (kể cả lên main), tắt theo dõi CI hoặc nới số vòng sửa CI.
	for _, b := range newCfg.AllowedBinaries {
		if !containsFold(oldCfg.AllowedBinaries, b) {
			add("allowed_binaries", "", "+"+b)
		}
	}
	if newCfg.GitAutoPush && !oldCfg.GitAutoPush {
		add("git_auto_push", false, true)
	}
	if newCfg.GitAutoPushMain && (!oldCfg.GitAutoPushMain ||
		newCfg.GitMainApprovedRemoteURL != oldCfg.GitMainApprovedRemoteURL || newCfg.GitMainApprovedBranch != oldCfg.GitMainApprovedBranch) {
		add("git_auto_push_main", oldCfg.GitMainApprovedBranch+"@"+oldCfg.GitMainApprovedRemoteURL, newCfg.GitMainApprovedBranch+"@"+newCfg.GitMainApprovedRemoteURL)
	}
	if oldCfg.GitWatchCI && !newCfg.GitWatchCI {
		add("git_watch_ci", true, false)
	}
	if newCfg.MaxCIRepairRounds > oldCfg.MaxCIRepairRounds && oldCfg.MaxCIRepairRounds > 0 {
		add("max_ci_repair_rounds", oldCfg.MaxCIRepairRounds, newCfg.MaxCIRepairRounds)
	}
	return out
}

// workflowTierRank xếp hạng độ chặt của tier SDLC; -1 với giá trị lạ (lệnh classify tự báo lỗi tier không tồn tại).
func workflowTierRank(v string) int {
	switch strings.ToUpper(strings.TrimSpace(v)) {
	case "WF_FAST":
		return 0
	case "WF_MICRO":
		return 1
	case "WF_STANDARD":
		return 2
	case "WF_CRITICAL":
		return 3
	}
	return -1
}

// workflowTierLoosening báo `sen sdlc classify --workflow X` sẽ hạ tier của dự án SSDS đã có (ví dụ WF_CRITICAL -> WF_FAST).
func workflowTierLoosening(root, cmd string, rest []string) []string {
	if cmd != "sdlc" || len(rest) == 0 || !strings.EqualFold(strings.TrimSpace(rest[0]), "classify") {
		return nil
	}
	valued := map[string]bool{"prompt": true, "name": true, "category": true, "workflow": true, "ssds-version": true}
	fs := flag.NewFlagSet("sdlc classify gate", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	for name := range valued {
		fs.String(name, "", "")
	}
	if err := fs.Parse(reorderFlagsFirst(rest[1:], valued)); err != nil {
		return nil
	}
	// So tier đích với tier đang ghi trong sổ cái; không có dự án SSDS hoặc tier lạ thì không coi là nới lỏng.
	target := strings.ToUpper(strings.TrimSpace(fs.Lookup("workflow").Value.String()))
	dbPath := filepath.Join(root, ".sen", "state.db")
	if target == "" || workflowTierRank(target) < 0 || !fileExists(dbPath) {
		return nil
	}
	st, err := storage.Open(dbPath)
	if err != nil {
		return nil
	}
	defer st.Close()
	proj, _ := st.GetSSDSProject()
	if proj == nil || workflowTierRank(target) >= workflowTierRank(proj.WorkflowTier) {
		return nil
	}
	return []string{fmt.Sprintf("workflow_tier: %q -> %q", proj.WorkflowTier, target)}
}

// requestsRekey báo argv có cờ --rekey-hmac ở bất kỳ dạng viết nào (dựa trên bộ quét cổng, nên giá trị của cờ văn bản tự do không bị tính).
func requestsRekey(cmd string, rest []string) bool {
	for _, r := range bridge.SenArgsGateReasons(append([]string{cmd}, rest...)) {
		if strings.Contains(r, "`--rekey-hmac`") {
			return true
		}
	}
	return false
}

// onlyRepairConfigGate báo lệnh là `status` và lý do cổng DUY NHẤT tìm thấy là của `--repair-config`.
func onlyRepairConfigGate(cmd string, rest []string) bool {
	return onlyStatusFlagGate(cmd, rest, "`--repair-config`")
}

// onlySelfChallengingGate trả về tên cờ khi lệnh chỉ chứa đúng một cờ tự hỏi mã bên trong lệnh (sau khi hiện nội dung cho
// người dùng xem): `--repair-config` hoặc `--accept-hooks`; ngược lại trả về chuỗi rỗng (đi qua cổng thường).
func onlySelfChallengingGate(cmd string, rest []string) string {
	switch {
	case onlyRepairConfigGate(cmd, rest):
		return "--repair-config"
	case onlyStatusFlagGate(cmd, rest, "`--accept-hooks`"):
		return "--accept-hooks"
	}
	return ""
}

// onlyStatusFlagGate báo lệnh là `status` và mọi lý do cổng tìm thấy đều thuộc cờ marker (ví dụ "`--repair-config`").
func onlyStatusFlagGate(cmd string, rest []string, marker string) bool {
	if cmd != "status" {
		return false
	}
	reasons := bridge.SenArgsGateReasons(append([]string{cmd}, rest...))
	if len(reasons) == 0 {
		return false
	}
	for _, r := range reasons {
		if !strings.Contains(r, marker) {
			return false
		}
	}
	return true
}

// requestsCriticalBypass nhận diện các cờ vượt cổng nghiêm trọng (--skip-security, --sync-baseline) phải luôn do người dùng trực tiếp gõ ở terminal (H1).
func requestsCriticalBypass(cmd string, rest []string) bool {
	for _, r := range bridge.SenArgsGateReasons(append([]string{cmd}, rest...)) {
		if strings.Contains(r, "`--skip-security`") || strings.Contains(r, "`--sync-baseline`") {
			return true
		}
	}
	return false
}

// runnerNoncePath trả về đường dẫn tệp mã một lần của runner nền cho mission.
func runnerNoncePath(root, id string) string {
	return filepath.Join(mission.Dir(root, id), "runner.nonce")
}

// issueRunnerNonce sinh mã ngẫu nhiên một lần, ghi vào thư mục mission (0600) và trả về để truyền qua biến môi trường cho runner nền.
func issueRunnerNonce(root, id string) (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	nonce := hex.EncodeToString(buf)
	return nonce, os.WriteFile(runnerNoncePath(root, id), []byte(nonce), 0o600)
}

// consumeRunnerNonce chấp nhận `mission run <id>` khi mã trong môi trường khớp tệp mã một lần (so sánh hằng thời gian) rồi xóa tệp.
func consumeRunnerNonce(root string, rest []string) bool {
	given := strings.TrimSpace(os.Getenv(runnerNonceEnv))
	if given == "" || len(rest) < 2 || rest[0] != "run" || mission.ValidID(rest[1]) != nil {
		return false
	}
	p := runnerNoncePath(root, rest[1])
	want, err := os.ReadFile(p)
	if err != nil || subtle.ConstantTimeCompare([]byte(strings.TrimSpace(string(want))), []byte(given)) != 1 {
		return false
	}
	_ = os.Remove(p)
	return true
}
