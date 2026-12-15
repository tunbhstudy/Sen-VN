// Tệp human_gate_test.go kiểm thử đối kháng cổng người dùng trong tiến trình sen: agent gọi sen gián tiếp (python/biến/Invoke-Expression đều đi tới đây) không thể tự duyệt, bật tự hành hay khởi chạy mission.
package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// withTerminal đặt giả lập stdin có/không phải terminal trong phạm vi một test.
func withTerminal(t *testing.T, tty bool) {
	t.Helper()
	prev := stdinIsTerminal
	stdinIsTerminal = func() bool { return tty }
	t.Cleanup(func() { stdinIsTerminal = prev })
}

// TestHumanOnlyCommandsRefusedWithoutTerminalOrInsideMission kiểm tra --decide/--autonomy/mission start|run bị từ chối khi không có terminal hoặc đang trong mission.
func TestHumanOnlyCommandsRefusedWithoutTerminalOrInsideMission(t *testing.T) {
	root := t.TempDir()
	cases := []struct {
		cmd  string
		rest []string
	}{
		{"status", []string{"--decide", "all=approve"}},
		{"status", []string{"--autonomy=on"}},
		{"mission", []string{"start", "--goal", "x y", "--permission", "bypass", "--detach"}},
		{"mission", []string{"run", "261214-230000"}},
	}
	withTerminal(t, false)
	for _, c := range cases {
		if err := enforceHumanGate(root, c.cmd, c.rest); err == nil || !strings.Contains(err.Error(), "interactive terminal") {
			t.Errorf("non-tty %s %v must be refused, got %v", c.cmd, c.rest, err)
		}
	}
	withTerminal(t, true)
	t.Setenv("SEN_MISSION", "1")
	for _, c := range cases {
		if err := enforceHumanGate(root, c.cmd, c.rest); err == nil {
			t.Errorf("inside-mission %s %v must be refused even with a tty", c.cmd, c.rest)
		}
	}
	t.Setenv("SEN_MISSION", "")
	for _, c := range cases {
		if err := enforceHumanGate(root, c.cmd, c.rest); err != nil {
			t.Errorf("human at a terminal must be allowed %s %v: %v", c.cmd, c.rest, err)
		}
	}
	if err := enforceHumanGate(root, "mission", []string{"status"}); err != nil {
		t.Errorf("mission status must stay free: %v", err)
	}
}

// TestGovernanceRefusedOnlyUnderAutonomyWithoutTerminal kiểm tra lệnh quản trị bị chặn khi tự hành bật mà không có người ở terminal; phiên thường giữ nguyên luồng duyệt của IDE.
func TestGovernanceRefusedOnlyUnderAutonomyWithoutTerminal(t *testing.T) {
	root := t.TempDir()
	withTerminal(t, false)
	t.Setenv("SEN_AUTONOMY", "off")
	if err := enforceHumanGate(root, "done", []string{"--skip-security", "--push"}); err != nil {
		t.Fatalf("supervised session keeps IDE-confirmed flow: %v", err)
	}
	t.Setenv("SEN_AUTONOMY", "on")
	for _, rest := range [][]string{{"--skip-security", "--push"}, {"--allow-main"}} {
		if err := enforceHumanGate(root, "done", rest); err == nil {
			t.Errorf("autonomous agent must not run done %v", rest)
		}
	}
	if err := enforceHumanGate(root, "status", []string{"--approve"}); err == nil {
		t.Errorf("autonomous agent must not self-approve")
	}
	if err := enforceHumanGate(root, "begin", []string{"T1", "--reqs", "R1", "--files", "a_test.go", "--allow-edit-tests"}); err != nil {
		t.Errorf("routine flag stays auto-approved under autonomy: %v", err)
	}
}

// TestDetachedRunnerNonceIsSingleUse kiểm tra runner nền chỉ chạy được với mã một lần khớp, mã dùng xong bị hủy và mã sai bị từ chối.
func TestDetachedRunnerNonceIsSingleUse(t *testing.T) {
	root := t.TempDir()
	id := "261214-230000"
	_ = os.MkdirAll(filepath.Join(root, ".sen", "mission", id), 0o755)
	withTerminal(t, false)
	nonce, err := issueRunnerNonce(root, id)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(runnerNonceEnv, "wrong")
	if enforceHumanGate(root, "mission", []string{"run", id}) == nil {
		t.Fatalf("wrong nonce accepted")
	}
	t.Setenv(runnerNonceEnv, nonce)
	if err := enforceHumanGate(root, "mission", []string{"run", "../../x"}); err == nil {
		t.Fatalf("nonce must not authorize a traversal id")
	}
	if err := enforceHumanGate(root, "mission", []string{"run", id}); err != nil {
		t.Fatalf("valid nonce refused: %v", err)
	}
	if enforceHumanGate(root, "mission", []string{"run", id}) == nil {
		t.Fatalf("nonce must be single-use")
	}
}

// TestRunInDirBlocksHumanOnlyFromAgentShell kiểm tra cổng nằm trong RunInDir (đường đi chung của mọi lời gọi sen, kể cả gián tiếp).
func TestRunInDirBlocksHumanOnlyFromAgentShell(t *testing.T) {
	withTerminal(t, false)
	var out, errb bytes.Buffer
	code := RunInDir(t.TempDir(), []string{"status", "--decide", "all=approve"}, strings.NewReader(""), &out, &errb)
	if code == 0 || !strings.Contains(errb.String(), "interactive terminal") {
		t.Fatalf("expected refusal, code=%d stderr=%s", code, errb.String())
	}
}
