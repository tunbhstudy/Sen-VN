// Tệp rekey_terminal_test.go kiểm thử đối kháng: `sen status --rekey-hmac` ở mọi dạng viết đều cần terminal tương tác ngoài mission, kể cả khi tự hành tắt và cấu hình hợp lệ.
package main

import (
	"strings"
	"testing"
)

// TestRekeyRequiresInteractiveTerminal xác minh agent/script không tự ký lại cấu hình được, còn người dùng ở terminal thì được.
func TestRekeyRequiresInteractiveTerminal(t *testing.T) {
	dir := initFollowupProject(t)
	spellings := [][]string{
		{"--rekey-hmac"},
		{"--rekey-hmac=true"},
		{"-rekey-hmac"},
		{"--gc", "--rekey-hmac"},
		{"--notes", "x", "--rekey-hmac"},
	}
	for _, args := range spellings {
		err := enforceHumanGate(dir, "status", args)
		if err == nil || !strings.Contains(err.Error(), "interactive terminal") {
			t.Fatalf("expected non-interactive refusal for status %v, got %v", args, err)
		}
	}
	// Giá trị của cờ văn bản tự do không bị tính là yêu cầu rekey.
	if err := enforceHumanGate(dir, "intake", []string{"--quote", "--rekey-hmac", "--req", "x"}); err != nil {
		t.Fatalf("free-text value must not trigger the rekey gate, got %v", err)
	}
	stdinIsTerminal = func() bool { return true }
	if err := enforceHumanGate(dir, "status", []string{"--rekey-hmac"}); err != nil {
		t.Fatalf("human at a terminal must be allowed to rekey, got %v", err)
	}
	// Bên trong mission (agent headless) thì terminal cũng không đủ.
	t.Setenv("SEN_MISSION", "M-1")
	if err := enforceHumanGate(dir, "status", []string{"--rekey-hmac"}); err == nil {
		t.Fatalf("rekey inside a mission must be refused even with a terminal")
	}
}
