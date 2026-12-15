// Tệp terminal_test.go kiểm thử đối kháng: stdin chuyển hướng từ NUL//dev/null, tệp hay pipe không được coi là terminal tương tác của người dùng.
package main

import (
	"os"
	"path/filepath"
	"testing"
)

// withStdin thay os.Stdin trong thời gian chạy fn rồi khôi phục.
func withStdin(t *testing.T, f *os.File, fn func()) {
	t.Helper()
	prev := os.Stdin
	os.Stdin = f
	defer func() { os.Stdin = prev }()
	fn()
}

// TestStdinIsConsoleRejectsRedirections xác minh NUL (thiết bị ký tự), tệp thường và pipe đều không qua được bộ nhận diện console.
func TestStdinIsConsoleRejectsRedirections(t *testing.T) {
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	if fi, _ := null.Stat(); fi == nil || fi.Mode()&os.ModeCharDevice == 0 {
		t.Logf("note: %s is not reported as a char device on this OS", os.DevNull)
	}
	withStdin(t, null, func() {
		if stdinIsConsole() {
			t.Fatalf("stdin redirected from %s must not count as an interactive terminal", os.DevNull)
		}
	})

	p := filepath.Join(t.TempDir(), "in.txt")
	if err := os.WriteFile(p, []byte("y\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	withStdin(t, file, func() {
		if stdinIsConsole() {
			t.Fatalf("stdin from a regular file must not count as an interactive terminal")
		}
	})

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	withStdin(t, r, func() {
		if stdinIsConsole() {
			t.Fatalf("stdin from a pipe must not count as an interactive terminal")
		}
	})
}
