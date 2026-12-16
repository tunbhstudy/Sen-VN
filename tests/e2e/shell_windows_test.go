//go:build windows

// Tệp shell_windows_test.go dựng lệnh shell cho kiểm thử hook e2e trên Windows qua cmd.exe, giữ nguyên cách trích dẫn như harness thật.
package e2e_test

import (
	"os/exec"
	"syscall"
)

// newHookShellCommand trả về lệnh cmd.exe chạy chuỗi hook trong thư mục dir, đặt CmdLine thô để giữ nguyên dấu nháy.
func newHookShellCommand(dir string, shellCommand string) *exec.Cmd {
	cmd := exec.Command("cmd.exe")
	cmd.Dir = dir
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CmdLine: `cmd.exe /d /s /c "` + shellCommand + `"`,
	}
	return cmd
}

