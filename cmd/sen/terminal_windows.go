//go:build windows

// Tệp terminal_windows.go nhận diện stdin là console thật của Windows qua GetConsoleMode: NUL, tệp và pipe đều bị coi là không tương tác (ModeCharDevice không đủ vì NUL cũng là thiết bị ký tự).
package main

import (
	"os"

	"golang.org/x/sys/windows"
)

// init thay bộ nhận diện mặc định bằng kiểm tra console thật.
func init() {
	stdinIsTerminal = stdinIsConsole
}

// stdinIsConsole báo stdin gắn với console (Windows Terminal, PowerShell, cmd, ConPTY của IDE); GetConsoleMode thất bại với NUL, tệp và pipe.
func stdinIsConsole() bool {
	var mode uint32
	return windows.GetConsoleMode(windows.Handle(os.Stdin.Fd()), &mode) == nil
}
