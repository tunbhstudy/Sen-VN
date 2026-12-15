// Tệp keydir_isolation_test.go (gói gốc) trỏ thư mục khóa của Sen vào thư mục tạm cố định cho cả test trong tiến trình lẫn binary sen E2E (build -tags=sentest đọc SEN_TEST_KEY_DIR); thư mục được làm sạch ở đầu mỗi lần chạy.
package senmvp_test

import (
	"os"
	"path/filepath"

	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// init chạy trước TestMain của gói nên mọi tiến trình sen con đều thừa hưởng biến môi trường này.
func init() {
	dir := filepath.Join(os.TempDir(), "sen-vn-test-keys")
	_ = os.RemoveAll(dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	_ = os.Setenv("SEN_TEST_KEY_DIR", dir)
	workspace.SetTrustedConfigDirForTesting(dir)
}
