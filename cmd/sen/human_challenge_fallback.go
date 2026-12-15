//go:build !windows && !linux && !darwin && !freebsd && !netbsd && !openbsd && !dragonfly

// Tệp human_challenge_fallback.go dùng cho nền tảng không có console điều khiển tin cậy: thử thách người dùng luôn thất bại (fail-closed).
package main

import "errors"

// openHumanConsole luôn trả lỗi trên nền tảng không hỗ trợ.
func openHumanConsole() (humanConsole, error) {
	return humanConsole{}, errors.New("no controlling console on this platform")
}
