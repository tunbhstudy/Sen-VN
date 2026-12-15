//go:build sentest

// Tệp keydir_sentest.go chỉ có trong bản build kiểm thử (-tags=sentest): binary sen do bộ test E2E dựng đọc SEN_TEST_KEY_DIR để đặt khóa vào thư mục tạm; bản phát hành không biên dịch tệp này.
package workspace

import (
	"os"
	"strings"
)

// init áp dụng thư mục khóa tạm của bộ test E2E nếu biến môi trường được đặt.
func init() {
	if dir := strings.TrimSpace(os.Getenv("SEN_TEST_KEY_DIR")); dir != "" {
		trustedConfigDirOverride = dir
	}
}
