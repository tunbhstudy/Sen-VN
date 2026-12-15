// Tệp human_gate_argv_test.go kiểm thử đối kháng vòng 4: đối số chứa ; | & ' hoặc xuống dòng không thể che cờ quản trị phía sau khi cổng kiểm argv trực tiếp.
package main

import (
	"strings"
	"testing"
)

// TestHumanGateArgvMetacharactersCannotHideFlags kiểm tra cờ chỉ-dành-cho-người vẫn bị chặn khi đứng sau đối số chứa ký tự đặc biệt của shell.
func TestHumanGateArgvMetacharactersCannotHideFlags(t *testing.T) {
	root := t.TempDir()
	withTerminal(t, false)
	cases := []struct {
		cmd  string
		rest []string
	}{
		{"status", []string{"x;", "--decide", "all=approve"}},
		{"status", []string{"a|b", "--decide=all=approve"}},
		{"status", []string{"it's", "--autonomy=on"}},
		{"status", []string{"line\nbreak", "-decide", "D-1=approve"}},
		{"status", []string{"&", "--decide", "all=approve"}},
		{"status", []string{`"`, "--decide", "all=approve"}},
		{"mission", []string{"--note=a;b'", "start", "--goal", "g"}},
	}
	for _, c := range cases {
		err := enforceHumanGate(root, c.cmd, c.rest)
		if err == nil || !strings.Contains(err.Error(), "interactive terminal") {
			t.Errorf("%s %q must be refused, got %v", c.cmd, c.rest, err)
		}
	}
}

// TestHumanGateArgvGovernanceUnderAutonomy kiểm tra cờ quản trị đứng sau đối số có ký tự đặc biệt vẫn bị chặn khi tự hành bật.
func TestHumanGateArgvGovernanceUnderAutonomy(t *testing.T) {
	root := t.TempDir()
	withTerminal(t, false)
	t.Setenv("SEN_AUTONOMY", "on")
	for _, rest := range [][]string{{"x;", "--skip-security"}, {"a'b", "--allow-main"}, {"|", "--approve"}} {
		if err := enforceHumanGate(root, "done", rest); err == nil {
			t.Errorf("done %q must be refused under autonomy", rest)
		}
	}
}

// TestHumanGateRefusalMentionsRealConsole kiểm tra thông báo từ chối yêu cầu người tự gõ ở terminal tương tác (không gợi ý công cụ mở console mà agent có thể lạm dụng).
func TestHumanGateRefusalMentionsRealConsole(t *testing.T) {
	withTerminal(t, false)
	err := enforceHumanGate(t.TempDir(), "status", []string{"--decide", "all=approve"})
	if err == nil || !strings.Contains(err.Error(), "interactive terminal") || strings.Contains(err.Error(), "winpty") {
		t.Fatalf("refusal must ask for an interactive terminal without suggesting winpty, got %v", err)
	}
}
