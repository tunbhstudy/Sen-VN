// Tệp preflight_test.go kiểm thử mission dừng ngay (không giao thêm việc cho agent) khi kiểm tra an toàn trước lượt thất bại, ví dụ hook Sen đã bị gỡ.
package mission

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// TestPreflightFailureStopsMission kiểm tra lỗi preflight dừng mission ở trạng thái STOPPED, ghi chú lý do và không gọi agent.
func TestPreflightFailureStopsMission(t *testing.T) {
	m := newTestMission(t, "x")
	l := &fakeLedger{status: map[string]string{}}
	b := &fakeBackend{name: "claude", act: func(string, int) (string, error) { return "", nil }}
	var slept time.Duration
	h := testHooks(l, &slept)
	h.Preflight = func() error { return errors.New("hooks tampered") }
	err := Run(context.Background(), m, []Backend{b}, h, Options{})
	if err == nil || m.Status != StatusStopped || b.calls != 0 || len(m.Notes) == 0 || !strings.Contains(m.Notes[0], "hooks tampered") {
		t.Fatalf("err=%v status=%s calls=%d notes=%v", err, m.Status, b.calls, m.Notes)
	}
}
