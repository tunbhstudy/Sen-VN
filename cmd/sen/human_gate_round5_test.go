// Tệp human_gate_round5_test.go kiểm thử đối kháng vòng 5: cờ "thường" đặt trước không che được cờ chỉ-dành-cho-người/quản trị, và giá trị văn bản tự do không bị nhầm là lệnh con.
package main

import (
	"testing"
)

// TestRoutineFlagFirstCannotMaskGatedFlag kiểm tra các tổ hợp người rà soát đã chứng minh lách được (cờ thường trước, cờ cấm sau) đều bị từ chối khi không có terminal.
func TestRoutineFlagFirstCannotMaskGatedFlag(t *testing.T) {
	root := t.TempDir()
	withTerminal(t, false)
	t.Setenv("SEN_AUTONOMY", "on")
	cases := []struct {
		cmd  string
		rest []string
	}{
		{"status", []string{"--clean-repo", "--decide", "all=approve"}},
		{"status", []string{"--clean-repo", "--autonomy", "off"}},
		{"status", []string{"--clean-repo", "--approve"}},
		{"init", []string{"--sync-upstream", "--express"}},
		{"init", []string{"--install-toolchain", "go", "--mode", "personal"}},
		{"begin", []string{"T1", "--allow-delete", "--express"}},
		{"sdlc", []string{"--allow-delete", "approve"}},
		{"done", []string{"--allow-edit-tests", "--skip-security"}},
	}
	for _, c := range cases {
		if err := enforceHumanGate(root, c.cmd, c.rest); err == nil {
			t.Errorf("%s %q must be refused (routine flag first must not mask a gated flag)", c.cmd, c.rest)
		}
	}
}

// TestFreeTextValuesAreNotSubcommands kiểm tra `intake --quote mission --req run` và ghi chú chứa từ khóa không bị chặn nhầm, còn cờ thật sau giá trị vẫn bị bắt.
func TestFreeTextValuesAreNotSubcommands(t *testing.T) {
	root := t.TempDir()
	withTerminal(t, false)
	t.Setenv("SEN_AUTONOMY", "on")
	for _, rest := range [][]string{
		{"--quote", "mission", "--req", "run"},
		{"--quote", "please approve this", "--req", "--approve wording only"},
	} {
		if err := enforceHumanGate(root, "intake", rest); err != nil {
			t.Errorf("free-text intake %q wrongly refused: %v", rest, err)
		}
	}
	if err := enforceHumanGate(root, "intake", []string{"--quote", "x", "--express"}); err == nil {
		t.Errorf("a real gated flag after a free-text value must still be refused")
	}
}
