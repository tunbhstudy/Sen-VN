//go:build !windows

// Tệp userdirs_other.go phân giải thư mục người dùng trên Unix từ cơ sở dữ liệu tài khoản (os/user), KHÔNG đọc HOME/XDG_CONFIG_HOME mà agent có thể tự đặt.
package workspace

import (
	"errors"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
)

// osTrustedHomeDir trả về thư mục home của tài khoản đang chạy theo cơ sở dữ liệu người dùng.
func osTrustedHomeDir() (string, error) {
	u, err := user.Current()
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(u.HomeDir) == "" {
		return "", errors.New("current user has no home directory")
	}
	return u.HomeDir, nil
}

// osTrustedConfigDir trả về thư mục cấu hình mặc định của nền tảng dưới home thật.
func osTrustedConfigDir() (string, error) {
	home, err := osTrustedHomeDir()
	if err != nil {
		return "", err
	}
	if runtime.GOOS == "darwin" {
		return filepath.Join(home, "Library", "Application Support"), nil
	}
	return filepath.Join(home, ".config"), nil
}

// osProtectedInstallDirs trả về các thư mục hệ thống thường chỉ root ghi được.
func osProtectedInstallDirs() []string {
	return []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin"}
}
