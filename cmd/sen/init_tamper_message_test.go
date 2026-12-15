// Tệp init_tamper_message_test.go kiểm thử sen init luôn báo đã xóa nhật ký can thiệp hook hay chưa, kèm lý do cụ thể khi không được xóa.
package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/developerfs0110/Sen-VN/internal/bridge"
)

// runInitOutput chạy lại sen init trong dự án và trả về stdout.
func runInitOutput(t *testing.T, dir string) string {
	t.Helper()
	var out, errBuf bytes.Buffer
	if code := RunInDir(dir, []string{"init"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("sen init failed (code=%d): %s %s", code, out.String(), errBuf.String())
	}
	return out.String()
}

// TestInitReportsWhyTamperLogIsNotCleared kiểm tra agent không có console thấy lý do và nhật ký còn nguyên; người dùng ở console thật được báo đã xóa; lần sau không in gì thêm.
func TestInitReportsWhyTamperLogIsNotCleared(t *testing.T) {
	dir := initFollowupProject(t)
	t.Setenv("SEN_MISSION", "")
	bridge.RecordHarnessTamper(dir, []string{"test event"})
	// Dọn nhật ký và bản sao ngoài workspace kể cả khi test hỏng giữa chừng.
	t.Cleanup(func() { bridge.ClearHarnessTamper(dir) })
	if n := bridge.HarnessTamperEvents(dir); n != 1 {
		t.Fatalf("expected 1 recorded event, got %d", n)
	}

	// Bước 1: Không có console thật (agent) -> không xóa, in rõ lý do.
	out := runInitOutput(t, dir)
	if !strings.Contains(out, "Harness tamper log NOT cleared (1 event(s))") || !strings.Contains(out, "stdin is not an interactive console") {
		t.Fatalf("expected a not-cleared message with the console reason, got:\n%s", out)
	}
	if n := bridge.HarnessTamperEvents(dir); n != 1 {
		t.Fatalf("tamper log must stay when stdin is not a console, got %d event(s)", n)
	}

	// Bước 2: Người dùng ở console thật -> xóa và xác nhận.
	stdinIsTerminal = func() bool { return true }
	out = runInitOutput(t, dir)
	if !strings.Contains(out, "Harness tamper log cleared (1 event(s))") || !strings.Contains(out, "Re-run `sen verify`") {
		t.Fatalf("expected a cleared message, got:\n%s", out)
	}
	if n := bridge.HarnessTamperEvents(dir); n != 0 {
		t.Fatalf("tamper log must be gone after a human init, got %d event(s)", n)
	}

	// Bước 3: Không còn nhật ký -> không in dòng nào về nó.
	if out = runInitOutput(t, dir); strings.Contains(out, "tamper log") {
		t.Fatalf("no tamper message expected when the log is empty, got:\n%s", out)
	}
}

// TestHarnessTamperClearBlockerReasons kiểm tra từng lý do chặn: không nối harness, đang trong mission, stdin không phải console.
func TestHarnessTamperClearBlockerReasons(t *testing.T) {
	prev := stdinIsTerminal
	t.Cleanup(func() { stdinIsTerminal = prev })
	stdinIsTerminal = func() bool { return true }
	t.Setenv("SEN_MISSION", "")
	if r := harnessTamperClearBlocker(true); r != "" {
		t.Fatalf("human console with hooks wired must be allowed, got %q", r)
	}
	if r := harnessTamperClearBlocker(false); !strings.Contains(r, "no harness hooks") {
		t.Fatalf("expected the no-harness reason, got %q", r)
	}
	t.Setenv("SEN_MISSION", "M-1")
	if r := harnessTamperClearBlocker(true); !strings.Contains(r, "inside a mission") {
		t.Fatalf("expected the mission reason, got %q", r)
	}
	t.Setenv("SEN_MISSION", "")
	stdinIsTerminal = func() bool { return false }
	if r := harnessTamperClearBlocker(true); !strings.Contains(r, "not an interactive console") {
		t.Fatalf("expected the console reason, got %q", r)
	}
}
