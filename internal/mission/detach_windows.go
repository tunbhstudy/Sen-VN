//go:build windows

// Tệp detach_windows.go tách tiến trình runner mission khỏi console trên Windows để nó tiếp tục chạy khi người dùng đóng terminal.
package mission

import (
	"os/exec"
	"syscall"
)

// ProcessAlive kiểm tra tiến trình PID còn chạy (dùng cho khoá runner mission) qua OpenProcess + GetExitCodeProcess.
func ProcessAlive(pid int) bool {
	const queryLimited = 0x1000
	const stillActive = 259
	h, err := syscall.OpenProcess(queryLimited, false, uint32(pid))
	if err != nil {
		return false
	}
	defer syscall.CloseHandle(h)
	var code uint32
	if err := syscall.GetExitCodeProcess(h, &code); err != nil {
		return false
	}
	return code == stillActive
}

// Cờ tạo tiến trình Windows: không gắn console và nhóm tiến trình riêng (không nhận Ctrl+C của terminal cha).
const (
	detachedProcess       = 0x00000008
	createNewProcessGroup = 0x00000200
)

// ConfigureDetached cấu hình lệnh chạy nền tách rời khỏi terminal hiện tại.
func ConfigureDetached(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: detachedProcess | createNewProcessGroup, HideWindow: true}
}
