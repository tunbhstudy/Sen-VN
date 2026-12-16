//go:build !windows

// Tệp hookbin_other.go: ngoài Windows không có tên ngắn 8.3, nên giữ nguyên đường dẫn.
package bridge

// shortPathName giữ nguyên path vì chỉ Windows có tên ngắn 8.3.
func shortPathName(path string) string {
	return path
}
