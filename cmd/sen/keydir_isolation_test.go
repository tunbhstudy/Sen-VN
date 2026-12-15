// Tệp keydir_isolation_test.go trỏ thư mục khóa HMAC và bản sao của Sen vào thư mục tạm suốt bộ test của gói, để test không để lại khóa rác trong thư mục khóa thật của người dùng.
package main

import (
	"fmt"
	"os"
	"testing"

	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// TestMain tạo thư mục khóa tạm, chạy toàn bộ test của gói rồi xóa thư mục đó; thử thách người dùng được thay bằng bản luôn đạt (test riêng kiểm tra bản thật qua runHumanChallenge).
func TestMain(m *testing.M) {
	confirmHuman = func(string) error { return nil }
	dir, err := os.MkdirTemp("", "sen-test-keys-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "cannot create temp key dir:", err)
		os.Exit(1)
	}
	restore := workspace.SetTrustedConfigDirForTesting(dir)
	code := m.Run()
	restore()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}
