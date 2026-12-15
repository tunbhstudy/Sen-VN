// Tệp keydir_isolation_test.go trỏ thư mục khóa HMAC và bản sao của Sen vào thư mục tạm suốt bộ test của gói, để test không để lại khóa rác trong thư mục khóa thật của người dùng.
package workspace

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// TestMain tạo thư mục khóa tạm, chạy toàn bộ test của gói rồi xóa thư mục đó.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "sen-test-keys-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "cannot create temp key dir:", err)
		os.Exit(1)
	}
	restore := SetTrustedConfigDirForTesting(dir)
	code := m.Run()
	restore()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// TestTestingKeyDirOverrideAndRestore xác minh khóa của test nằm trong thư mục tạm, và khôi phục đưa đường dẫn về giá trị trước đó.
func TestTestingKeyDirOverrideAndRestore(t *testing.T) {
	root := t.TempDir()
	tmp := t.TempDir()
	before, err := ProjectHMACKeyPath(root)
	if err != nil {
		t.Fatal(err)
	}
	restore := SetTrustedConfigDirForTesting(tmp)
	got, err := ProjectHMACKeyPath(root)
	restore()
	if err != nil || !strings.HasPrefix(got, tmp) {
		t.Fatalf("expected key under %s, got %s (err=%v)", tmp, got, err)
	}
	if after, _ := ProjectHMACKeyPath(root); after != before {
		t.Fatalf("restore must bring back the previous key dir: %s != %s", after, before)
	}
	// Agent đặt SEN_TEST_KEY_DIR khi tiến trình đang chạy không đổi được thư mục khóa (bản sentest chỉ đọc lúc khởi động, bản phát hành không đọc).
	t.Setenv("SEN_TEST_KEY_DIR", tmp)
	if again, _ := ProjectHMACKeyPath(root); again != before {
		t.Fatalf("env var set at runtime must not move the key dir: %s", again)
	}
}
