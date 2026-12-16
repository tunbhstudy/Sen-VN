//go:build windows

// Tệp hookbin_windows.go lấy tên ngắn 8.3 của đường dẫn sen để lệnh hook không cần dấu nháy (giống trình cài đặt -ConfigureHooks).
package bridge

import (
	"syscall"

	"golang.org/x/sys/windows"
)

// shortPathName trả về tên ngắn 8.3 của path; trả về path gốc nếu ổ đĩa tắt tên 8.3 hoặc API lỗi.
func shortPathName(path string) string {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return path
	}
	buf := make([]uint16, 512)
	for {
		n, err := windows.GetShortPathName(p, &buf[0], uint32(len(buf)))
		if err != nil || n == 0 {
			return path
		}
		if int(n) < len(buf) {
			return windows.UTF16ToString(buf[:n])
		}
		buf = make([]uint16, n+1)
	}
}
