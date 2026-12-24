// Tệp human_gate.go cưỡng chế ngay trong tiến trình `sen` (không phụ thuộc hook) rằng lệnh dành riêng cho người chỉ chạy từ terminal tương tác ngoài mission, và lệnh quản trị không thể bị agent tự chạy khi đang tự hành.
package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/developerfs0110/Sen-VN/internal/bridge"
	"github.com/developerfs0110/Sen-VN/internal/mission"
)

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
		return confirmHuman(reason)
	}
	// Ký lại HMAC (kể cả cấu hình kiểu cũ thiếu config.hmac) luôn cần người ở terminal: agent không được tự hợp thức hóa một config đã sửa.
	if requestsRekey(cmd, rest) {
		if !interactive {
			return fmt.Errorf("refused: `sen status --rekey-hmac` re-signs the project config and must be typed by the human in an interactive terminal. %s", reason)
		}
		return confirmHuman(reason)
	}
	// Cờ bỏ qua cổng an ninh, đặt lại baseline hoặc tự phê duyệt (H1) luôn cần người ở terminal bất kể chế độ tự hành bật hay tắt.
	if requestsCriticalBypass(cmd, rest) {
		if !interactive {
			return fmt.Errorf("refused: critical governance bypass must be typed by the human in an interactive terminal (not by an AI agent, script, or mission). %s", reason)
		}
		return confirmHuman(reason)
	}
	// Lệnh quản trị khác: khi tự hành bật hoặc đang chạy trong mission không có người duyệt từng lệnh, nên agent không được tự chạy.
	if bridge.AutonomyEnabled(root) || insideMission() {
		if !interactive {
			return fmt.Errorf("refused while unattended autonomy is on: run this governance command yourself in a terminal. %s", reason)
		}
		return confirmHuman(reason)
	}
	// Fail-closed: cấu hình ký bị sửa hoặc khóa OS bị xóa thì không biết tự hành đang bật hay tắt, nên xử lý như đang bật.
	if bridge.AutonomyStateUnverifiable(root) {
		if !interactive {
			return fmt.Errorf("refused: the signed Sen config or project key cannot be verified, so unattended autonomy cannot be ruled out; run this governance command yourself in a terminal. %s", reason)
		}
		return confirmHuman(reason)
	}
	return nil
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
