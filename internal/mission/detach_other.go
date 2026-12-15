//go:build !windows

// Tệp detach_other.go tách tiến trình runner mission khỏi phiên terminal trên Unix (setsid) để nó sống sót khi đóng terminal.
package mission

import (
	"os/exec"
	"syscall"
)

// ProcessAlive kiểm tra tiến trình PID còn chạy (dùng cho khoá runner mission) bằng tín hiệu 0.
func ProcessAlive(pid int) bool {
	return pid > 0 && syscall.Kill(pid, 0) == nil
}

// ConfigureDetached cấu hình lệnh chạy nền trong phiên mới, không nhận SIGHUP của terminal cha.
func ConfigureDetached(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}
