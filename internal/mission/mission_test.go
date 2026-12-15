// Tệp mission_test.go kiểm thử bộ điều phối mission bằng backend giả và sổ cái giả: chấm điểm VERIFIED, xoay vòng khi hết hạn mức, cách ly, chặn chờ quyết định, STOP/hạn giờ.
package mission

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

// fakeLedger mô phỏng sổ cái Sen: tập task theo trạng thái.
type fakeLedger struct {
	status  map[string]string
	undone  []string
	pending int
}

// inspect trả về các task theo tiền tố giống cách lệnh mission đọc sổ cái thật.
func (l *fakeLedger) inspect(prefix string) (LedgerView, error) {
	var v LedgerView
	for id, st := range l.status {
		if strings.HasPrefix(id, prefix) {
			if st == "VERIFIED" {
				v.Verified = append(v.Verified, id)
			} else if st == "OPEN" {
				v.Open = append(v.Open, id)
			}
		}
	}
	return v, nil
}

// fakeBackend chạy hàm hành vi tuỳ biến thay cho agent thật.
type fakeBackend struct {
	name  string
	calls int
	act   func(prompt string, call int) (string, error)
}

// Name trả về tên backend giả.
func (f *fakeBackend) Name() string { return f.name }

// Run ghi nhận lượt gọi và thực thi hành vi giả lập.
func (f *fakeBackend) Run(_ context.Context, _, prompt string, _ io.Writer) (string, error) {
	f.calls++
	return f.act(prompt, f.calls)
}

// newTestMission tạo mission tạm với các mục cho trước.
func newTestMission(t *testing.T, texts ...string) *Mission {
	t.Helper()
	m := &Mission{ID: "261214-230000", Root: t.TempDir(), Goal: "test goal", Status: StatusPlanned, CreatedAt: time.Now()}
	for i, s := range texts {
		m.Items = append(m.Items, Item{Index: i + 1, Text: s, Status: ItemPending})
	}
	return m
}

// testHooks dựng hook với sổ cái giả và đồng hồ giả không ngủ thật.
func testHooks(l *fakeLedger, slept *time.Duration) Hooks {
	now := time.Date(2026, 12, 14, 23, 0, 0, 0, time.UTC)
	return Hooks{
		Inspect:          l.inspect,
		Undo:             func(id string) error { l.undone = append(l.undone, id); delete(l.status, id); return nil },
		PendingDecisions: func() int { return l.pending },
		Now:              func() time.Time { return now },
		Sleep:            func(d time.Duration) { *slept += d; now = now.Add(d) },
	}
}

// TestParseChecklistAndPrefix kiểm tra trích checklist (Markdown + đánh số, bỏ dòng rác) và tiền tố task.
func TestParseChecklistAndPrefix(t *testing.T) {
	items := ParseChecklist("Here is the plan:\n- [ ] Add login\n* [x] Add logout\n2) Write docs\n- not an item\n- [ ]   \n", 0)
	if len(items) != 3 || items[0].Text != "Add login" || items[2].Text != "Write docs" || items[2].Index != 3 {
		t.Fatalf("unexpected items: %+v", items)
	}
	if got := ParseChecklist("- [ ] a\n- [ ] b\n- [ ] c", 2); len(got) != 2 {
		t.Fatalf("max not applied: %d", len(got))
	}
	m := &Mission{ID: "261214-230500"}
	if p := m.TaskPrefix(Item{Index: 3}); p != "M230500-03" {
		t.Fatalf("prefix = %s", p)
	}
	if p := ItemPrompt(m, Item{Index: 3, Text: "x", LastError: "boom"}, []string{"M230500-03-A"}); !strings.Contains(p, "M230500-03") || !strings.Contains(p, "boom") || !strings.Contains(p, "still OPEN") {
		t.Fatalf("prompt missing context: %s", p)
	}
}

// TestRunCompletesOnlyWhenVerified kiểm tra mục chỉ DONE khi có task VERIFIED và không còn task OPEN; lời "đã xong" suông không được tính.
func TestRunCompletesOnlyWhenVerified(t *testing.T) {
	m := newTestMission(t, "item one", "item two")
	l := &fakeLedger{status: map[string]string{}}
	b := &fakeBackend{name: "claude", act: func(prompt string, call int) (string, error) {
		switch call {
		case 1: // Lượt 1: agent tuyên bố xong nhưng không có bằng chứng.
			return "All done! Tests pass.", nil
		case 2:
			l.status[m.TaskPrefix(m.Items[0])+"-A"] = "VERIFIED"
		default:
			l.status[m.TaskPrefix(m.Items[1])+"-A"] = "VERIFIED"
		}
		return "ok", nil
	}}
	var slept time.Duration
	if err := Run(context.Background(), m, []Backend{b}, testHooks(l, &slept), Options{}); err != nil {
		t.Fatal(err)
	}
	if m.Status != StatusCompleted || m.Items[0].Status != ItemDone || m.Items[0].Attempts != 2 || m.Items[1].Status != ItemDone {
		t.Fatalf("unexpected state: %+v", m)
	}
	if !strings.Contains(m.Items[0].TaskIDs[0], "-01-A") {
		t.Fatalf("task ids not recorded: %+v", m.Items[0])
	}
	if _, err := os.Stat(Dir(m.Root, m.ID) + "/MISSION.md"); err != nil {
		t.Fatalf("MISSION.md not written: %v", err)
	}
}

// TestRateLimitRotatesAgentsWithoutCountingAttempt kiểm tra hết hạn mức chuyển sang agent khác và không tính lần thử.
func TestRateLimitRotatesAgentsWithoutCountingAttempt(t *testing.T) {
	m := newTestMission(t, "only item")
	l := &fakeLedger{status: map[string]string{}}
	claude := &fakeBackend{name: "claude", act: func(string, int) (string, error) {
		return "Claude AI usage limit reached|1765000000", errors.New("exit status 1")
	}}
	codex := &fakeBackend{name: "codex", act: func(string, int) (string, error) {
		l.status[m.TaskPrefix(m.Items[0])+"-A"] = "VERIFIED"
		return "done", nil
	}}
	var slept time.Duration
	if err := Run(context.Background(), m, []Backend{claude, codex}, testHooks(l, &slept), Options{}); err != nil {
		t.Fatal(err)
	}
	if m.Items[0].Status != ItemDone || m.Items[0].Attempts != 1 || m.Items[0].Agent != "codex" || claude.calls != 1 {
		t.Fatalf("rotation failed: %+v claude=%d", m.Items[0], claude.calls)
	}
}

// TestAllAgentsRateLimitedSleepsThenResumes kiểm tra khi mọi agent hết hạn mức thì runner ngủ tới lúc hồi rồi tiếp tục.
func TestAllAgentsRateLimitedSleepsThenResumes(t *testing.T) {
	m := newTestMission(t, "only item")
	l := &fakeLedger{status: map[string]string{}}
	b := &fakeBackend{name: "claude", act: func(_ string, call int) (string, error) {
		if call == 1 {
			return "429 Too Many Requests", errors.New("exit status 1")
		}
		l.status[m.TaskPrefix(m.Items[0])+"-A"] = "VERIFIED"
		return "", nil
	}}
	var slept time.Duration
	if err := Run(context.Background(), m, []Backend{b}, testHooks(l, &slept), Options{Cooldown: 10 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	if slept != 10*time.Minute || m.Items[0].Status != ItemDone {
		t.Fatalf("slept=%s state=%+v", slept, m.Items[0])
	}
}

// TestIsRateLimitedIgnoresSuccessfulRateLimitWork kiểm tra không nhận nhầm agent vừa viết tính năng "rate limiting" thành công.
func TestIsRateLimitedIgnoresSuccessfulRateLimitWork(t *testing.T) {
	if IsRateLimited("Implemented rate limiting middleware (429 Too Many Requests).", nil) {
		t.Fatal("successful run must never be treated as rate-limited")
	}
	if IsRateLimited("compile error in main.go", errors.New("exit status 1")) {
		t.Fatal("ordinary failure misclassified as rate limit")
	}
	if !IsRateLimited("ERROR: You've hit your usage limit.", errors.New("exit status 1")) {
		t.Fatal("codex usage limit not detected")
	}
}

// TestQuarantineAfterMaxAttemptsUndoesOpenTasks kiểm tra mục thất bại 3 lần bị cách ly, task OPEN bị undo và mục sau vẫn chạy.
func TestQuarantineAfterMaxAttemptsUndoesOpenTasks(t *testing.T) {
	m := newTestMission(t, "hard item", "easy item")
	l := &fakeLedger{status: map[string]string{}}
	b := &fakeBackend{name: "claude", act: func(prompt string, _ int) (string, error) {
		if strings.Contains(prompt, "hard item\n\nRules") {
			l.status[m.TaskPrefix(m.Items[0])+"-A"] = "OPEN"
			return "tests failing", errors.New("exit status 1")
		}
		l.status[m.TaskPrefix(m.Items[1])+"-A"] = "VERIFIED"
		return "", nil
	}}
	var slept time.Duration
	if err := Run(context.Background(), m, []Backend{b}, testHooks(l, &slept), Options{}); err != nil {
		t.Fatal(err)
	}
	it := m.Items[0]
	if it.Status != ItemQuarantined || it.Attempts != MaxAttemptsPerItem || len(l.undone) != 1 || !strings.Contains(it.LastError, "still OPEN") {
		t.Fatalf("quarantine failed: %+v undone=%v", it, l.undone)
	}
	if m.Items[1].Status != ItemDone || m.Status != StatusCompleted {
		t.Fatalf("mission must continue past quarantined item: %+v", m)
	}
}

// TestBlockedOnDeferredDecision kiểm tra mục bị đánh dấu chờ quyết định khi agent tạo quyết định mới mà chưa VERIFIED.
func TestBlockedOnDeferredDecision(t *testing.T) {
	m := newTestMission(t, "migrate schema", "other")
	l := &fakeLedger{status: map[string]string{}}
	b := &fakeBackend{name: "claude", act: func(prompt string, _ int) (string, error) {
		if strings.Contains(prompt, "migrate schema\n\nRules") {
			l.pending++
			return "[SEN AUTONOMY] Deferred D-1", nil
		}
		l.status[m.TaskPrefix(m.Items[1])+"-A"] = "VERIFIED"
		return "", nil
	}}
	var slept time.Duration
	if err := Run(context.Background(), m, []Backend{b}, testHooks(l, &slept), Options{}); err != nil {
		t.Fatal(err)
	}
	if m.Items[0].Status != ItemBlocked || m.Items[0].Attempts != 1 || m.Items[1].Status != ItemDone {
		t.Fatalf("unexpected: %+v", m.Items)
	}
}

// TestStopFileAndDeadline kiểm tra tệp STOP và hạn --until dừng mission trước khi giao mục.
func TestStopFileAndDeadline(t *testing.T) {
	m := newTestMission(t, "x")
	l := &fakeLedger{status: map[string]string{}}
	b := &fakeBackend{name: "claude", act: func(string, int) (string, error) { return "", nil }}
	var slept time.Duration
	if err := os.MkdirAll(Dir(m.Root, m.ID), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(StopFile(m.Root, m.ID), []byte("stop"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Run(context.Background(), m, []Backend{b}, testHooks(l, &slept), Options{}); err != nil || m.Status != StatusStopped || b.calls != 0 {
		t.Fatalf("STOP ignored: err=%v status=%s calls=%d", err, m.Status, b.calls)
	}
	m2 := newTestMission(t, "x")
	m2.Until = time.Date(2026, 12, 14, 22, 0, 0, 0, time.UTC)
	if err := Run(context.Background(), m2, []Backend{b}, testHooks(l, &slept), Options{}); err != nil || m2.Status != StatusDeadline || b.calls != 0 {
		t.Fatalf("deadline ignored: status=%s calls=%d", m2.Status, b.calls)
	}
}

// TestPlanAndReport kiểm tra lượt lập kế hoạch nạp checklist từ đầu ra agent và báo cáo liệt kê mục.
func TestPlanAndReport(t *testing.T) {
	m := newTestMission(t)
	m.MaxItems = 5
	empty := &fakeBackend{name: "claude", act: func(string, int) (string, error) { return "I cannot plan", nil }}
	good := &fakeBackend{name: "codex", act: func(prompt string, _ int) (string, error) {
		if !strings.Contains(prompt, "DO NOT modify") {
			t.Errorf("plan prompt must forbid edits")
		}
		return "- [ ] Build API\n- [ ] Build UI | page\n", nil
	}}
	var slept time.Duration
	l := &fakeLedger{status: map[string]string{}}
	if err := Plan(context.Background(), m, []Backend{empty, good}, testHooks(l, &slept), Options{}); err != nil {
		t.Fatal(err)
	}
	if len(m.Items) != 2 || m.Status != StatusPlanned {
		t.Fatalf("plan failed: %+v", m)
	}
	rep := BuildReport(m)
	if !strings.Contains(rep, "Build API") || !strings.Contains(rep, `Build UI \| page`) || !strings.Contains(rep, "sen status --decide") {
		t.Fatalf("report incomplete:\n%s", rep)
	}
	if _, err := WriteReport(m); err != nil {
		t.Fatal(err)
	}
}

// TestNoBackend kiểm tra runner từ chối chạy khi không có agent nào.
func TestNoBackend(t *testing.T) {
	m := newTestMission(t, "x")
	var slept time.Duration
	if err := Run(context.Background(), m, nil, testHooks(&fakeLedger{}, &slept), Options{}); !errors.Is(err, ErrNoBackend) {
		t.Fatalf("err = %v", err)
	}
}
