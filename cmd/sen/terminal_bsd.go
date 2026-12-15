//go:build darwin || freebsd || netbsd || openbsd || dragonfly

// Tệp terminal_bsd.go nhận diện stdin là TTY thật qua ioctl TIOCGETA trên macOS/BSD: /dev/null, tệp và pipe đều bị coi là không tương tác.
package main

import (
	"os"

	"golang.org/x/sys/unix"
)

// init thay bộ nhận diện mặc định bằng kiểm tra termios.
func init() {
	stdinIsTerminal = stdinIsConsole
}

// stdinIsConsole báo stdin có termios (TTY thật); /dev/null là thiết bị ký tự nhưng không có termios.
func stdinIsConsole() bool {
	_, err := unix.IoctlGetTermios(int(os.Stdin.Fd()), unix.TIOCGETA)
	return err == nil
}
