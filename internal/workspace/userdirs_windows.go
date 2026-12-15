//go:build windows

// Tệp userdirs_windows.go phân giải thư mục người dùng qua Known Folder API của Windows (đọc hồ sơ người dùng, KHÔNG đọc biến APPDATA/USERPROFILE mà agent có thể tự đặt).
package workspace

import (
	"golang.org/x/sys/windows"
)

// osTrustedConfigDir trả về %APPDATA% (Roaming) thật của tài khoản đang chạy.
func osTrustedConfigDir() (string, error) {
	return windows.KnownFolderPath(windows.FOLDERID_RoamingAppData, 0)
}

// osTrustedHomeDir trả về thư mục hồ sơ người dùng thật (C:\Users\<tên>).
func osTrustedHomeDir() (string, error) {
	return windows.KnownFolderPath(windows.FOLDERID_Profile, 0)
}

// osProtectedInstallDirs trả về các thư mục cài đặt cần quyền quản trị để ghi (Program Files).
func osProtectedInstallDirs() []string {
	var out []string
	for _, id := range []*windows.KNOWNFOLDERID{windows.FOLDERID_ProgramFiles, windows.FOLDERID_ProgramFilesX86, windows.FOLDERID_ProgramFilesX64} {
		if p, err := windows.KnownFolderPath(id, 0); err == nil && p != "" {
			out = append(out, p)
		}
	}
	return out
}
