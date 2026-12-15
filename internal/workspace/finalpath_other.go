//go:build !windows

// Tệp finalpath_other.go: trên Unix, EvalSymlinks trong canonicalProjectPath đã phân giải đầy đủ đường dẫn thật nên không cần bước bổ sung.
package workspace

// osFinalPath không có bước phân giải bổ sung ngoài Windows.
func osFinalPath(path string) (string, bool) {
	return "", false
}
