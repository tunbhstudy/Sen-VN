//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

// Tệp human_challenge_unix.go mở /dev/tty (terminal điều khiển của tiến trình) cho thử thách người dùng, bỏ qua stdin/stdout đã bị chuyển hướng.
package main

import "os"

// openHumanConsole mở terminal điều khiển; tiến trình không có terminal điều khiển (chạy nền, setsid) sẽ thất bại và bị từ chối.
func openHumanConsole() (humanConsole, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return humanConsole{}, err
	}
	return humanConsole{in: tty, out: tty, close: func() { _ = tty.Close() }}, nil
}
