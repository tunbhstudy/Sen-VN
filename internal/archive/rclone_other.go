//go:build !windows

// Tệp rclone_other.go cung cấp hàm giữ tương thích đa nền tảng cho lệnh gọi rclone trên Unix/macOS.
package archive

import "os/exec"

// hideWindow không cần thao tác bổ sung trên Unix/macOS.
func hideWindow(_ *exec.Cmd) {}
