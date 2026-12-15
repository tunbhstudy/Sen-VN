// Tệp human_challenge.go cài đặt thử thách người dùng cho lệnh chỉ-dành-cho-người: in một mã ngẫu nhiên ra thiết bị console và buộc gõ lại trong thời hạn, để agent tự mở console ẩn (Start-Process -WindowStyle Hidden, start, conhost) không thể tự duyệt.
package main

import (
	"bufio"
	"crypto/rand"
	"crypto/subtle"
	"fmt"
	"io"
	"strings"
	"time"
)

// humanChallengeTimeout là thời gian tối đa chờ người dùng gõ lại mã xác nhận.
const humanChallengeTimeout = 120 * time.Second

// challengeAlphabet bỏ các ký tự dễ nhầm (0/O, 1/I) để người dùng gõ lại chính xác.
const challengeAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// challengeCodeLength là số ký tự của mã xác nhận (32^6 ≈ 1 tỷ khả năng, không đoán được trong một lần nhập).
const challengeCodeLength = 6

// humanConsole là cặp thiết bị console điều khiển (CONIN$/CONOUT$ hoặc /dev/tty), không phụ thuộc stdin/stdout có thể bị chuyển hướng.
type humanConsole struct {
	in    io.Reader
	out   io.Writer
	check func() error
	close func()
}

// confirmHuman mở console điều khiển và chạy thử thách người dùng; biến gói để bộ test thay bằng bản giả.
var confirmHuman = func(reason string) error {
	con, err := openHumanConsole()
	if err != nil {
		return fmt.Errorf("refused: cannot open the controlling console to confirm a human is present (%v). %s", err, reason)
	}
	defer con.close()
	return runHumanChallenge(con, humanChallengeTimeout, reason)
}

// newChallengeCode sinh mã xác nhận ngẫu nhiên bằng crypto/rand.
func newChallengeCode() (string, error) {
	buf := make([]byte, challengeCodeLength)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	out := make([]byte, challengeCodeLength)
	for i, b := range buf {
		out[i] = challengeAlphabet[int(b)%len(challengeAlphabet)]
	}
	return string(out), nil
}

// runHumanChallenge kiểm tra cửa sổ console (nếu đo được), in mã, đọc một dòng trong thời hạn rồi so sánh hằng thời gian (không phân biệt hoa thường); kiểm tra cửa sổ lần nữa sau khi nhập.
func runHumanChallenge(con humanConsole, timeout time.Duration, reason string) error {
	// Bước 1: Console cổ điển bị ẩn, thu nhỏ hoặc không ở foreground nghĩa là không có người đang nhìn.
	if con.check != nil {
		if err := con.check(); err != nil {
			return fmt.Errorf("refused: %v; run this command yourself in a visible terminal window. %s", err, reason)
		}
	}
	code, err := newChallengeCode()
	if err != nil {
		return fmt.Errorf("refused: cannot generate a confirmation code: %v", err)
	}
	// Bước 2: In mã ra thiết bị console (không phải stdout) để agent chuyển hướng đầu ra không đọc được.
	fmt.Fprintf(con.out, "\n[Sen-VN] Human confirmation required: %s\nType the code %s and press Enter within %d seconds: ", reason, code, int(timeout/time.Second))
	lines := make(chan string, 1)
	go func() {
		s, _ := bufio.NewReader(con.in).ReadString('\n')
		lines <- s
	}()
	// Bước 3: Đọc câu trả lời có thời hạn; hết hạn hoặc sai mã đều từ chối.
	var answer string
	select {
	case answer = <-lines:
	case <-time.After(timeout):
		fmt.Fprintln(con.out)
		return fmt.Errorf("refused: no confirmation code was typed within %d seconds. %s", int(timeout/time.Second), reason)
	}
	answer = strings.ToUpper(strings.TrimSpace(answer))
	if subtle.ConstantTimeCompare([]byte(answer), []byte(code)) != 1 {
		return fmt.Errorf("refused: the confirmation code did not match. %s", reason)
	}
	if con.check != nil {
		if err := con.check(); err != nil {
			return fmt.Errorf("refused: %v; run this command yourself in a visible terminal window. %s", err, reason)
		}
	}
	return nil
}
