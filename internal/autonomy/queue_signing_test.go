// Tệp queue_signing_test.go kiểm thử đối kháng chữ ký HMAC của .sen/decisions.json: agent sửa tay trạng thái duyệt, xóa chữ ký hoặc dùng khóa khác đều không được tin.
package autonomy

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// withQueueKey thay khóa ký bằng khóa cố định trong phạm vi một test (không đụng thư mục khóa thật của người dùng).
func withQueueKey(t *testing.T, key string) {
	t.Helper()
	prev := queueSigningKey
	queueSigningKey = func(string) ([]byte, error) { return []byte(key), nil }
	t.Cleanup(func() { queueSigningKey = prev })
}

// newSignedQueue tạo hàng chờ có D-1 PENDING và D-2 REJECTED đã ký.
func newSignedQueue(t *testing.T, root string) {
	t.Helper()
	q, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	q.Defer("Bash", "DROP TABLE users", CatDBSchema, "schema")
	q.Defer("Bash", "cat .env", CatSecret, "secret")
	if _, err := q.Decide("D-2=reject"); err != nil {
		t.Fatal(err)
	}
	if err := q.Save(root); err != nil {
		t.Fatal(err)
	}
}

// TestSignedQueueRoundTripTrusted kiểm tra phê duyệt hợp lệ qua Save/Load được giữ nguyên và không bị đánh dấu can thiệp.
func TestSignedQueueRoundTripTrusted(t *testing.T) {
	root := t.TempDir()
	withQueueKey(t, strings.Repeat("k", 32))
	newSignedQueue(t, root)
	q, _ := Load(root)
	if _, err := q.Decide("D-1=approve"); err != nil {
		t.Fatal(err)
	}
	_ = q.Save(root)
	q, err := Load(root)
	if err != nil || q.Tampered || q.Decisions[0].Status != StatusApproved {
		t.Fatalf("legit approval must survive, tampered=%v status=%s err=%v", q.Tampered, q.Decisions[0].Status, err)
	}
}

// TestHandEditedApprovalIsDowngraded kiểm tra agent sửa tay PENDING->APPROVED (giữ nguyên chữ ký cũ) bị phát hiện và hạ về PENDING.
func TestHandEditedApprovalIsDowngraded(t *testing.T) {
	root := t.TempDir()
	withQueueKey(t, strings.Repeat("k", 32))
	newSignedQueue(t, root)
	path := filepath.Join(root, ".sen", "decisions.json")
	raw, _ := os.ReadFile(path)
	forged := bytes.Replace(raw, []byte(`"status": "PENDING"`), []byte(`"status": "APPROVED"`), 1)
	if bytes.Equal(forged, raw) {
		t.Fatal("test setup: PENDING status not found")
	}
	_ = os.WriteFile(path, forged, 0o600)
	q, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	if !q.Tampered || q.Decisions[0].Status != StatusPending {
		t.Fatalf("forged approval must be distrusted, tampered=%v status=%s", q.Tampered, q.Decisions[0].Status)
	}
	if q.Decisions[1].Status != StatusRejected {
		t.Fatalf("rejections must be kept on tamper, got %s", q.Decisions[1].Status)
	}
	if !strings.Contains(q.FormatMarkdown(), "CẢNH BÁO") {
		t.Fatalf("status view must warn about tampering")
	}
	// Ghi lại sau khi phát hiện: chữ ký mới hợp lệ nhưng phê duyệt giả không quay lại.
	_ = q.Save(root)
	q, _ = Load(root)
	if q.Tampered || q.Decisions[0].Status != StatusPending {
		t.Fatalf("re-signed queue must keep the downgrade, tampered=%v status=%s", q.Tampered, q.Decisions[0].Status)
	}
}

// TestStrippedOrForeignSignatureDistrusted kiểm tra xóa chữ ký hoặc ký bằng khóa khác (tệp tự dựng) đều bị coi là can thiệp.
func TestStrippedOrForeignSignatureDistrusted(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, ".sen", "decisions.json")
	_ = os.MkdirAll(filepath.Dir(path), 0o755)
	_ = os.WriteFile(path, []byte(`{"next_id":2,"decisions":[{"id":"D-1","fingerprint":"f","category":"schema","tool":"Bash","target":"x","status":"APPROVED","created_at":"t"}],"auto_approved":[]}`), 0o600)
	withQueueKey(t, strings.Repeat("k", 32))
	if q, _ := Load(root); !q.Tampered || q.Decisions[0].Status != StatusPending {
		t.Fatalf("unsigned approval must be distrusted")
	}
	withQueueKey(t, strings.Repeat("a", 32))
	newSignedQueue(t, t.TempDir())
	other := t.TempDir()
	newSignedQueue(t, other)
	q, _ := Load(other)
	_, _ = q.Decide("D-1=approve")
	_ = q.Save(other)
	withQueueKey(t, strings.Repeat("k", 32))
	if q, _ := Load(other); !q.Tampered || q.Decisions[0].Status != StatusPending {
		t.Fatalf("queue signed with a foreign key must be distrusted")
	}
}
