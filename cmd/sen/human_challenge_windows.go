//go:build windows

// Tệp human_challenge_windows.go mở CONIN$/CONOUT$ cho thử thách người dùng và kiểm tra cửa sổ console cổ điển có hiển thị, không thu nhỏ và đang ở foreground.
package main

import (
	"errors"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32DLL             = windows.NewLazySystemDLL("kernel32.dll")
	user32DLL               = windows.NewLazySystemDLL("user32.dll")
	procGetConsoleWindow    = kernel32DLL.NewProc("GetConsoleWindow")
	procIsWindowVisible     = user32DLL.NewProc("IsWindowVisible")
	procIsIconic            = user32DLL.NewProc("IsIconic")
	procGetForegroundWindow = user32DLL.NewProc("GetForegroundWindow")
	procGetClassNameW       = user32DLL.NewProc("GetClassNameW")
)

// classicConsoleClass là lớp cửa sổ của conhost cổ điển; ConPTY (Windows Terminal, terminal IDE) dùng cửa sổ giả luôn ẩn nên không đo được trạng thái hiển thị.
const classicConsoleClass = "ConsoleWindowClass"

// openHumanConsole mở thiết bị nhập/xuất của console đang gắn, bỏ qua stdin/stdout đã bị chuyển hướng.
func openHumanConsole() (humanConsole, error) {
	in, err := os.OpenFile("CONIN$", os.O_RDWR, 0)
	if err != nil {
		return humanConsole{}, err
	}
	out, err := os.OpenFile("CONOUT$", os.O_RDWR, 0)
	if err != nil {
		_ = in.Close()
		return humanConsole{}, err
	}
	return humanConsole{in: in, out: out, check: consoleWindowCheck, close: func() { _ = in.Close(); _ = out.Close() }}, nil
}

// consoleWindowCheck từ chối console cổ điển bị ẩn (Start-Process -WindowStyle Hidden, winpty), thu nhỏ hoặc không ở foreground.
func consoleWindowCheck() error {
	hwnd, _, _ := procGetConsoleWindow.Call()
	// Console không có cửa sổ (tiến trình agent tạo với CREATE_NO_WINDOW) không ai nhìn thấy được; ConPTY và console cổ điển luôn có handle cửa sổ.
	if hwnd == 0 {
		return errors.New("the console has no window, so no human can be present")
	}
	if windowClassName(hwnd) != classicConsoleClass {
		return nil
	}
	if visible, _, _ := procIsWindowVisible.Call(hwnd); visible == 0 {
		return errors.New("the console window is hidden")
	}
	if iconic, _, _ := procIsIconic.Call(hwnd); iconic != 0 {
		return errors.New("the console window is minimized")
	}
	if fg, _, _ := procGetForegroundWindow.Call(); fg != hwnd {
		return errors.New("the console window is not in the foreground")
	}
	return nil
}

// windowClassName trả về tên lớp của cửa sổ (rỗng nếu không đọc được).
func windowClassName(hwnd uintptr) string {
	buf := make([]uint16, 256)
	n, _, _ := procGetClassNameW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}
