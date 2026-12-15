//go:build !windows && !linux && !darwin && !freebsd && !netbsd && !openbsd && !dragonfly

// Tệp terminal_fallback.go dùng cho nền tảng không có cách nhận diện TTY tin cậy: luôn coi là không tương tác (fail-closed), lệnh chỉ-dành-cho-người bị từ chối.
package main

// init thay bộ nhận diện mặc định bằng phiên bản fail-closed.
func init() {
	stdinIsTerminal = stdinIsConsole
}

// stdinIsConsole luôn trả false trên nền tảng không hỗ trợ.
func stdinIsConsole() bool {
	return false
}
