//go:build windows

// Tệp rclone_windows.go ẩn cửa sổ console khi tiến trình nền Sen gọi rclone.exe trên Windows.
package archive

import (
	"os/exec"
	"syscall"
)

// hideWindow cấu hình tiến trình con không tạo hoặc hiển thị cửa sổ console trên Windows.
func hideWindow(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
}
