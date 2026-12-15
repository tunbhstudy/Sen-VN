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

// enforceHumanGate chặn lệnh cần người dùng thật trước khi định tuyến: lệnh chỉ-dành-cho-người cần terminal và không ở trong mission; lệnh quản trị khi tự hành đang bật cũng cần terminal.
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
	// Lệnh chỉ dành cho người: duyệt quyết định, bật/tắt tự hành, khởi chạy mission (ngoại lệ: runner nền có mã một lần hợp lệ).
	if bridge.IsHumanOnlyGateReason(reason) {
		if cmd == "mission" && consumeRunnerNonce(root, rest) {
			return nil
		}
		if !interactive {
			return fmt.Errorf("refused: this command must be typed by the human in an interactive terminal (not by an AI agent, script, or mission; on Git Bash/mintty use `winpty sen ...` or a real console such as Windows Terminal/PowerShell). %s", reason)
		}
		return nil
	}
	// Lệnh quản trị khác: khi tự hành bật không có người duyệt từng lệnh, nên agent không được tự chạy.
	if !interactive && bridge.AutonomyEnabled(root) {
		return fmt.Errorf("refused while unattended autonomy is on: run this governance command yourself in a terminal. %s", reason)
	}
	// Fail-closed: cấu hình ký bị sửa hoặc khóa OS bị xóa thì không biết tự hành đang bật hay tắt, nên xử lý như đang bật.
	if !interactive && bridge.AutonomyStateUnverifiable(root) {
		return fmt.Errorf("refused: the signed Sen config or project key cannot be verified, so unattended autonomy cannot be ruled out; run this governance command yourself in a terminal. %s", reason)
	}
	return nil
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
