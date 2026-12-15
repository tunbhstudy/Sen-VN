//go:build windows

// Tệp finalpath_windows.go phân giải đường dẫn vật lý cuối cùng qua GetFinalPathNameByHandle: ổ subst, ổ mạng ánh xạ, Junction và tên 8.3 đều quy về cùng một đường dẫn thật (cùng khóa HMAC, cùng bản sao trạng thái).
package workspace

import (
	"syscall"

	"golang.org/x/sys/windows"
)

// Cờ GetFinalPathNameByHandle theo Win32 API (FILE_NAME_NORMALIZED = 0x0, VOLUME_NAME_DOS = 0x0): đường dẫn chuẩn hóa có ký tự ổ đĩa thật.
const (
	fileNameNormalized = 0x0
	volumeNameDOS      = 0x0
)

// osFinalPath mở thư mục/tệp (không cần quyền đọc nội dung) và trả về đường dẫn cuối cùng dạng DOS do hệ điều hành phân giải.
func osFinalPath(path string) (string, bool) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return "", false
	}
	h, err := windows.CreateFile(p, 0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return "", false
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, 1024)
	for {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), fileNameNormalized|volumeNameDOS)
		if err != nil || n == 0 {
			return "", false
		}
		if int(n) < len(buf) {
			return windows.UTF16ToString(buf[:n]), true
		}
		buf = make([]uint16, n+1)
	}
}
