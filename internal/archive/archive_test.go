// Tệp archive_test.go kiểm thử đầy đủ cơ chế phát hiện transcript đa Harness, ẩn bí mật, ngưỡng 4h không tương tác, kết xuất .senchat.md, đồng bộ rclone và khôi phục ngữ cảnh.
package archive

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestSweepArchivesIdleConversationsAndRedactsSecrets xác minh Sweep bỏ qua hội thoại mới (<4h), sao lưu hội thoại rảnh >=4h thành 1 tệp .senchat.md, ẩn bí mật và gọi rclone đúng đích.
func TestSweepArchivesIdleConversationsAndRedactsSecrets(t *testing.T) {
	cfgDir := t.TempDir()
	homeDir := t.TempDir()
	outDir := filepath.Join(t.TempDir(), "cloud-archives")
	restore := SetDirsForTesting(cfgDir, homeDir)
	defer restore()

	// Bước 1: Tạo 2 cuộc trò chuyện Antigravity giả lập (1 rảnh 5h, 1 mới hoạt động 10 phút trước).
	oldDir := filepath.Join(homeDir, ".gemini", "antigravity", "brain", "conv-old-12345678", ".system_generated", "logs")
	newDir := filepath.Join(homeDir, ".gemini", "antigravity", "brain", "conv-new-99999999", ".system_generated", "logs")
	if err := os.MkdirAll(oldDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(newDir, 0o755); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	fiveHoursAgo := now.Add(-5 * time.Hour)
	tenMinsAgo := now.Add(-10 * time.Minute)

	oldLines := strings.Join([]string{
		`{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","created_at":"2026-12-18T06:00:00Z","content":"<USER_REQUEST>\nFix auth in F:\\Workspace\\Projects\\DemoApp with key sk-proj-1234567890abcdefghij\n</USER_REQUEST>"}`,
		`{"step_index":1,"source":"SYSTEM_SDK","type":"SYSTEM_MESSAGE","created_at":"2026-12-18T06:00:01Z","content":"hook noise"}`,
		`{"step_index":2,"source":"MODEL","type":"PLANNER_RESPONSE","created_at":"2026-12-18T06:05:00Z","tool_calls":[{"name":"edit_file","args":{"Path":"\"F:\\\\Workspace\\\\Projects\\\\DemoApp\\\\auth.go\""}},{"name":"run_command","args":{"CommandLine":"\"go test ./...\"","toolSummary":"\"Run unit tests\""}}]}`,
		`{"step_index":3,"source":"MODEL","type":"GENERIC","created_at":"2026-12-18T06:10:00Z","content":"[c4]\n[Sen-VN v1.8.1]\nĐã sửa lỗi xác thực tại auth.go và toàn bộ test đều PASS."}`,
		`{"step_index":4,"source":"USER_EXPLICIT","type":"USER_INPUT","created_at":"2026-12-18T06:50:00Z","content":"<USER_REQUEST>\nThêm log audit cho đăng nhập thất bại\n</USER_REQUEST>"}`,
		`{"step_index":5,"source":"MODEL","type":"GENERIC","created_at":"2026-12-18T07:00:00Z","content":"Đã bổ sung audit log đăng nhập thất bại và kiểm chứng xong."}`,
	}, "\n") + "\n"
	oldPath := filepath.Join(oldDir, "transcript.jsonl")
	if err := os.WriteFile(oldPath, []byte(oldLines), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(oldPath, fiveHoursAgo, fiveHoursAgo)

	newPath := filepath.Join(newDir, "transcript.jsonl")
	newLines := `{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","created_at":"2026-12-18T11:50:00Z","content":"<USER_REQUEST>\nĐang trao đổi dở\n</USER_REQUEST>"}` + "\n"
	if err := os.WriteFile(newPath, []byte(newLines), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(newPath, tenMinsAgo, tenMinsAgo)

	// Bước 2: Giả lập rclone sync và chạy Sweep với ngưỡng 4h.
	var syncedLocal, syncedDest string
	prevSync := runRcloneSync
	runRcloneSync = func(_ context.Context, localFile, remoteDest string) error {
		syncedLocal, syncedDest = localFile, remoteDest
		return nil
	}
	defer func() { runRcloneSync = prevSync }()

	cfg := Config{Dir: outDir, IdleHours: 4.0, RcloneRemote: "gdrive:Sen-VN-Archives", Enabled: true}
	res, err := Sweep(context.Background(), cfg, SweepOptions{Now: now})
	if err != nil {
		t.Fatalf("Sweep error: %v", err)
	}
	if len(res.Archived) != 1 || res.Skipped != 1 {
		t.Fatalf("expected 1 archived & 1 skipped, got archived=%d skipped=%d", len(res.Archived), res.Skipped)
	}
	if syncedLocal == "" || syncedDest != "gdrive:Sen-VN-Archives/DemoApp" {
		t.Fatalf("unexpected rclone sync target: local=%q dest=%q", syncedLocal, syncedDest)
	}

	// Bước 3: Kiểm tra nội dung .senchat.md có đủ 4 phần, không lộ bí mật và khôi phục được qua FormatRestoreBrief.
	rawOut, err := os.ReadFile(res.Archived[0].OutputPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(rawOut)
	if strings.Contains(text, "sk-proj-1234567890abcdefghij") {
		t.Fatalf("secret leaked into .senchat.md archive")
	}
	for _, want := range []string{
		"schema: sen-chat-archive/v1",
		"project: DemoApp",
		"## 1. Bài toán ban đầu",
		"## 2. Diễn biến chi tiết từng vòng",
		"Vòng 1", "Vòng 2",
		"auth.go",
		"## 3. Kết quả cuối cùng",
		"## 4. Bản ghi khôi phục toàn phần",
		"Thêm log audit cho đăng nhập thất bại",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("expected %q in .senchat.md, got:\n%s", want, text)
		}
	}
	brief, err := FormatRestoreBrief(res.Archived[0].OutputPath)
	if err != nil || !strings.Contains(brief, "[SEN ARCHIVE RESTORE]") {
		t.Fatalf("FormatRestoreBrief failed: err=%v", err)
	}

	// Bước 4: Quét lại lần 2 khi transcript chưa đổi -> bỏ qua (idempotent, không ghi/đẩy lại).
	res2, err := Sweep(context.Background(), cfg, SweepOptions{Now: now.Add(30 * time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	if len(res2.Archived) != 0 {
		t.Fatalf("expected second unchanged sweep to archive 0, got %d", len(res2.Archived))
	}
}
