//go:build !windows

// Tệp shell_unix_test.go dựng lệnh shell cho kiểm thử hook e2e trên Linux/macOS qua `sh -c`, giống cách harness thật gọi hook.
package e2e_test

import "os/exec"

// newHookShellCommand trả về lệnh `sh -c` chạy chuỗi hook trong thư mục dir.
func newHookShellCommand(dir string, shellCommand string) *exec.Cmd {
	cmd := exec.Command("sh", "-c", shellCommand)
	cmd.Dir = dir
	return cmd
}

