// Tệp human_challenge_test.go kiểm thử đối kháng thử thách người dùng: mã sai, hết hạn, cửa sổ ẩn, mã không lộ ra stdout, và mọi lối đi của cổng dành cho người đều gọi thử thách.
package main

import (
	"bytes"
	"errors"
	"io"
	"regexp"
	"strings"
	"testing"
	"time"
)

// answerAfterPrompt là bộ đọc giả: chờ lời nhắc được ghi rồi trả lời bằng hàm answer(mã vừa in).
type answerAfterPrompt struct {
	out    *syncBuffer
	answer func(code string) string
	done   bool
}

// syncBuffer là bộ đệm ghi có tín hiệu khi đã có dữ liệu.
type syncBuffer struct {
	bytes.Buffer
	ready chan struct{}
}

// Write ghi dữ liệu và báo hiệu lần ghi đầu tiên.
func (s *syncBuffer) Write(p []byte) (int, error) {
	n, err := s.Buffer.Write(p)
	select {
	case <-s.ready:
	default:
		close(s.ready)
	}
	return n, err
}

var reChallengeCode = regexp.MustCompile(`Type the code ([A-Z0-9]{6}) `)

// Read đợi lời nhắc rồi trả về một dòng trả lời.
func (a *answerAfterPrompt) Read(p []byte) (int, error) {
	if a.done {
		return 0, io.EOF
	}
	<-a.out.ready
	m := reChallengeCode.FindStringSubmatch(a.out.String())
	code := ""
	if m != nil {
		code = m[1]
	}
	a.done = true
	return copy(p, a.answer(code)+"\r\n"), nil
}

// newFakeConsole tạo console giả với hàm trả lời và hàm kiểm tra cửa sổ tùy chọn.
func newFakeConsole(answer func(string) string, check func() error) (humanConsole, *syncBuffer) {
	out := &syncBuffer{ready: make(chan struct{})}
	return humanConsole{in: &answerAfterPrompt{out: out, answer: answer}, out: out, check: check, close: func() {}}, out
}

// TestHumanChallengeAcceptsTypedCode kiểm tra người gõ đúng mã (kể cả chữ thường) được chấp nhận.
func TestHumanChallengeAcceptsTypedCode(t *testing.T) {
	con, _ := newFakeConsole(strings.ToLower, nil)
	if err := runHumanChallenge(con, 5*time.Second, "test"); err != nil {
		t.Fatalf("correct code must pass: %v", err)
	}
}

// TestHumanChallengeRejectsWrongOrEmptyCode kiểm tra mã sai, rỗng hoặc đoán mò đều bị từ chối.
func TestHumanChallengeRejectsWrongOrEmptyCode(t *testing.T) {
	for _, guess := range []func(string) string{
		func(string) string { return "" },
		func(string) string { return "AAAAAA" },
		func(c string) string { return c + "X" },
		func(c string) string { return "y" },
	} {
		con, _ := newFakeConsole(guess, nil)
		if err := runHumanChallenge(con, 5*time.Second, "test"); err == nil || !strings.Contains(err.Error(), "did not match") {
			t.Fatalf("wrong answer must be refused, got %v", err)
		}
	}
}

// blockingReader không bao giờ trả dữ liệu (console ẩn không có ai gõ).
type blockingReader struct{ ch chan struct{} }

// Read chặn mãi mãi.
func (b blockingReader) Read([]byte) (int, error) { <-b.ch; return 0, io.EOF }

// TestHumanChallengeTimesOut kiểm tra không ai gõ thì hết hạn và từ chối.
func TestHumanChallengeTimesOut(t *testing.T) {
	out := &syncBuffer{ready: make(chan struct{})}
	con := humanConsole{in: blockingReader{ch: make(chan struct{})}, out: out, close: func() {}}
	err := runHumanChallenge(con, 50*time.Millisecond, "test")
	if err == nil || !strings.Contains(err.Error(), "within") {
		t.Fatalf("silence must time out, got %v", err)
	}
}

// TestHumanChallengeRefusesHiddenWindowBeforePrompt kiểm tra console ẩn bị từ chối trước khi in mã (agent không thấy mã).
func TestHumanChallengeRefusesHiddenWindowBeforePrompt(t *testing.T) {
	con, out := newFakeConsole(func(c string) string { return c }, func() error { return errors.New("the console window is hidden") })
	err := runHumanChallenge(con, 5*time.Second, "test")
	if err == nil || !strings.Contains(err.Error(), "hidden") {
		t.Fatalf("hidden window must be refused, got %v", err)
	}
	if strings.Contains(out.String(), "Type the code") {
		t.Fatal("code must not be printed when the window check fails")
	}
}

// TestHumanChallengeRechecksWindowAfterInput kiểm tra cửa sổ bị ẩn trong lúc nhập vẫn bị từ chối.
func TestHumanChallengeRechecksWindowAfterInput(t *testing.T) {
	calls := 0
	check := func() error {
		calls++
		if calls > 1 {
			return errors.New("the console window is not in the foreground")
		}
		return nil
	}
	con, _ := newFakeConsole(func(c string) string { return c }, check)
	if err := runHumanChallenge(con, 5*time.Second, "test"); err == nil {
		t.Fatal("window lost after input must be refused")
	}
}

// TestChallengeCodesAreRandom kiểm tra mã có đúng độ dài, đúng bảng chữ và không lặp lại.
func TestChallengeCodesAreRandom(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		c, err := newChallengeCode()
		if err != nil || len(c) != challengeCodeLength || strings.Trim(c, challengeAlphabet) != "" {
			t.Fatalf("bad code %q err=%v", c, err)
		}
		seen[c] = true
	}
	if len(seen) < 195 {
		t.Fatalf("codes repeat too often: %d unique of 200", len(seen))
	}
}

// TestEveryHumanGatePathRunsChallenge kiểm tra lệnh chỉ-dành-cho-người, ký lại HMAC và quản trị khi tự hành bật đều phải qua thử thách dù stdin là console.
func TestEveryHumanGatePathRunsChallenge(t *testing.T) {
	withTerminal(t, true)
	prev := confirmHuman
	called := 0
	confirmHuman = func(string) error { called++; return errors.New("refused: challenge failed") }
	t.Cleanup(func() { confirmHuman = prev })
	root := t.TempDir()
	cases := []struct {
		cmd  string
		rest []string
	}{
		{"status", []string{"--decide", "all=approve"}},
		{"status", []string{"--autonomy=on"}},
		{"status", []string{"--rekey-hmac"}},
	}
	for _, c := range cases {
		if err := enforceHumanGate(root, c.cmd, c.rest); err == nil {
			t.Errorf("%s %q must be refused when the challenge fails", c.cmd, c.rest)
		}
	}
	t.Setenv("SEN_AUTONOMY", "on")
	if err := enforceHumanGate(root, "done", []string{"--skip-security"}); err == nil {
		t.Error("governance under autonomy must be refused when the challenge fails")
	}
	if called != len(cases)+1 {
		t.Fatalf("challenge must run on every human path, ran %d times", called)
	}
	// Lệnh thường không bị hỏi mã.
	called = 0
	t.Setenv("SEN_AUTONOMY", "off")
	if err := enforceHumanGate(root, "verify", []string{"T1", "--", "go", "test"}); err != nil || called != 0 {
		t.Fatalf("routine command must not be challenged: err=%v called=%d", err, called)
	}
}

// TestRefusalDoesNotSuggestConsoleWorkaround kiểm tra thông báo từ chối không gợi ý cách lách (winpty, Start-Process).
func TestRefusalDoesNotSuggestConsoleWorkaround(t *testing.T) {
	withTerminal(t, false)
	err := enforceHumanGate(t.TempDir(), "status", []string{"--decide", "all=approve"})
	if err == nil || !strings.Contains(err.Error(), "interactive terminal") {
		t.Fatalf("must be refused, got %v", err)
	}
	for _, hint := range []string{"winpty", "Start-Process", "conhost"} {
		if strings.Contains(err.Error(), hint) {
			t.Fatalf("refusal must not suggest %q: %v", hint, err)
		}
	}
}
