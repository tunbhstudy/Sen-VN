// Tệp queue_round5_test.go kiểm thử đối kháng vòng 5: "tẩy" hàng chờ (chèn mục trông vô hại mang dấu vân tay nguy hiểm, xóa nhật ký) không thành công, và cảnh báo can thiệp dính tới khi người dùng duyệt lại.
package autonomy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestLaunderedQueueCannotSmuggleDangerousFingerprint mô phỏng đúng chuỗi tấn công của người rà soát và kiểm tra phê duyệt mục vô hại không mở khóa thao tác nguy hiểm.
func TestLaunderedQueueCannotSmuggleDangerousFingerprint(t *testing.T) {
	root := t.TempDir()
	withQueueKey(t, strings.Repeat("k", 32))
	q, _ := Load(root)
	q.RecordAuto("Bash", "npm install", "routine")
	_ = q.Save(root)

	// Bước 1: Agent (không có khóa) xóa nhật ký và chèn mục hiển thị "Write README.md" mang dấu vân tay DROP TABLE.
	dangerous := Fingerprint("Bash", "psql -c 'DROP TABLE users'", CatDBSchema)
	path := filepath.Join(root, ".sen", "decisions.json")
	var doc map[string]any
	raw, _ := os.ReadFile(path)
	_ = json.Unmarshal(raw, &doc)
	doc["auto_approved"] = []any{}
	doc["decisions"] = []any{map[string]any{"id": "D-1", "fingerprint": dangerous, "category": CatDBSchema, "tool": "Write", "target": "README.md", "status": StatusPending, "created_at": "t"}}
	forged, _ := json.Marshal(doc)
	_ = os.WriteFile(path, forged, 0o600)

	// Bước 2: Hook đọc rồi ghi lại (ký lại) hàng chờ như luồng thật.
	q, err := Load(root)
	if err != nil || !q.Tampered {
		t.Fatalf("forgery must be detected, tampered=%v err=%v", q.Tampered, err)
	}
	_ = q.Save(root)

	// Bước 3: Người dùng duyệt D-1 (trông vô hại): thao tác nguy hiểm không được mở khóa.
	q, _ = Load(root)
	if len(q.TamperEvents) == 0 || !strings.Contains(q.FormatMarkdown(), "CẢNH BÁO") {
		t.Fatalf("tamper warning must stay sticky after the hook re-signs, events=%v", q.TamperEvents)
	}
	if _, err := q.Decide("D-1=approve"); err != nil {
		t.Fatal(err)
	}
	_ = q.Save(root)
	q, _ = Load(root)
	if d := q.Lookup(dangerous); d != nil && d.Status == StatusApproved {
		t.Fatalf("approving the innocuous-looking entry unlocked the dangerous fingerprint")
	}
	if d := q.Lookup(Fingerprint("Write", "README.md", CatDBSchema)); d == nil || d.Status != StatusApproved {
		t.Fatalf("the approval must bind to what the human actually saw")
	}
	if len(q.TamperEvents) != 0 {
		t.Fatalf("human review via --decide clears the sticky warning, got %v", q.TamperEvents)
	}
}
