// Tệp queue.go lưu hàng chờ quyết định (.sen/decisions.json): quyết định bị hoãn (PENDING), người dùng duyệt/từ chối (APPROVED/REJECTED) và nhật ký các thao tác được tự cho phép (AUTO_APPROVED).
package autonomy

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// Trạng thái của một quyết định trong hàng chờ.
const (
	StatusPending  = "PENDING"
	StatusApproved = "APPROVED"
	StatusRejected = "REJECTED"
)

// maxAuditEntries giới hạn số dòng nhật ký tự cho phép được giữ lại (FIFO).
const maxAuditEntries = 500

// Decision là một quyết định quan trọng bị hoãn chờ người dùng.
type Decision struct {
	ID          string `json:"id"`
	Fingerprint string `json:"fingerprint"`
	Category    string `json:"category"`
	Tool        string `json:"tool"`
	Target      string `json:"target"`
	Reason      string `json:"reason,omitempty"`
	Status      string `json:"status"`
	CreatedAt   string `json:"created_at"`
	DecidedAt   string `json:"decided_at,omitempty"`
}

// AuditEntry ghi lại một thao tác rủi ro đã được tự cho phép trong chế độ tự hành (để người dùng xem lại).
type AuditEntry struct {
	At     string `json:"at"`
	Tool   string `json:"tool"`
	Target string `json:"target"`
	Reason string `json:"reason,omitempty"`
}

// Queue là toàn bộ nội dung tệp .sen/decisions.json (kèm chữ ký HMAC nhúng để phát hiện agent tự sửa tay trạng thái duyệt).
type Queue struct {
	NextID    int          `json:"next_id"`
	Decisions []Decision   `json:"decisions"`
	Audit     []AuditEntry `json:"auto_approved"`
	// TamperEvents là nhật ký dính (được ký) các lần phát hiện chữ ký sai; chỉ lệnh --decide của người dùng mới xóa.
	TamperEvents []string `json:"tamper_events,omitempty"`
	HMAC         string   `json:"hmac,omitempty"`
	// Tampered báo tệp có chữ ký sai/thiếu: mọi APPROVED đã bị hạ về PENDING (fail-closed), không lưu ra tệp.
	Tampered bool `json:"-"`
}

// queueSigningKey trả về khóa HMAC của dự án (lưu ngoài workspace, cùng khóa ký .sen/config.hmac); biến gói để kiểm thử thay thế.
var queueSigningKey = workspace.EnsureProjectHMACKey

// signature tính HMAC-SHA256 trên bản JSON chuẩn của hàng chờ với trường hmac để trống.
func (q *Queue) signature(key []byte) (string, error) {
	clone := *q
	clone.HMAC = ""
	data, err := json.Marshal(&clone)
	if err != nil {
		return "", err
	}
	return workspace.ComputeHMAC(data, key), nil
}

// queuePath trả về đường dẫn tệp hàng chờ quyết định của dự án.
func queuePath(root string) string {
	return filepath.Join(root, ".sen", "decisions.json")
}

// Fingerprint tạo dấu vân tay ổn định cho một thao tác (công cụ + đích đã chuẩn hóa + nhóm) để chống trùng và ghi nhớ quyết định.
func Fingerprint(tool, target, category string) string {
	norm := strings.ToLower(strings.Join(strings.Fields(strings.ReplaceAll(target, "\\", "/")), " "))
	sum := sha256.Sum256([]byte(strings.ToLower(tool) + "\x00" + norm + "\x00" + category))
	return hex.EncodeToString(sum[:12])
}

// Load đọc hàng chờ; tệp chưa tồn tại thì trả về hàng chờ rỗng.
func Load(root string) (*Queue, error) {
	q := &Queue{NextID: 1}
	raw, err := os.ReadFile(queuePath(root))
	if os.IsNotExist(err) {
		return q, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, q); err != nil {
		return nil, fmt.Errorf("corrupted .sen/decisions.json: %w", err)
	}
	// Xác thực chữ ký: sai/thiếu (sửa tay, khóa khác) thì không tin bất kỳ phê duyệt nào -> hạ APPROVED về PENDING.
	key, err := queueSigningKey(root)
	if err != nil {
		return nil, fmt.Errorf("cannot load Sen HMAC key to verify .sen/decisions.json: %w", err)
	}
	if want, sErr := q.signature(key); sErr != nil || q.HMAC == "" || !hmacHexEqual(want, q.HMAC) {
		q.Tampered = true
		q.TamperEvents = append(q.TamperEvents, time.Now().UTC().Format(time.RFC3339)+" invalid or missing HMAC on .sen/decisions.json")
		for i := range q.Decisions {
			d := &q.Decisions[i]
			if d.Status == StatusApproved {
				d.Status = StatusPending
				d.DecidedAt = ""
			}
			// Không tin dấu vân tay lưu sẵn: tính lại từ công cụ/đích/nhóm hiển thị để mục trông vô hại không thể mang dấu vân tay của thao tác nguy hiểm.
			d.Fingerprint = Fingerprint(d.Tool, d.Target, d.Category)
		}
	}
	if q.NextID < 1 {
		q.NextID = len(q.Decisions) + 1
	}
	return q, nil
}

// hmacHexEqual so sánh hai chữ ký hex theo thời gian hằng số.
func hmacHexEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(strings.ToLower(strings.TrimSpace(a))), []byte(strings.ToLower(strings.TrimSpace(b)))) == 1
}

// Save ghi hàng chờ nguyên tử (ghi tệp tạm rồi đổi tên) với quyền 0600.
func (q *Queue) Save(root string) error {
	path := queuePath(root)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	// Ký lại toàn bộ nội dung bằng khóa dự án; chữ ký nằm trong cùng tệp nên ghi-đổi-tên vẫn nguyên tử.
	key, err := queueSigningKey(root)
	if err != nil {
		return fmt.Errorf("cannot load Sen HMAC key to sign .sen/decisions.json: %w", err)
	}
	if q.HMAC, err = q.signature(key); err != nil {
		return err
	}
	q.Tampered = false
	data, err := json.MarshalIndent(q, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Lookup tìm quyết định theo dấu vân tay (nil nếu chưa có).
func (q *Queue) Lookup(fp string) *Decision {
	for i := range q.Decisions {
		if q.Decisions[i].Fingerprint == fp {
			return &q.Decisions[i]
		}
	}
	return nil
}

// Defer thêm một quyết định PENDING (idempotent theo dấu vân tay) và trả về bản ghi hiện hành.
func (q *Queue) Defer(tool, target, category, reason string) *Decision {
	fp := Fingerprint(tool, target, category)
	if existing := q.Lookup(fp); existing != nil {
		return existing
	}
	d := Decision{
		ID:          "D-" + strconv.Itoa(q.NextID),
		Fingerprint: fp,
		Category:    category,
		Tool:        tool,
		Target:      truncate(target, 300),
		Reason:      truncate(reason, 300),
		Status:      StatusPending,
		CreatedAt:   time.Now().UTC().Format(time.RFC3339),
	}
	q.NextID++
	q.Decisions = append(q.Decisions, d)
	return &q.Decisions[len(q.Decisions)-1]
}

// RecordAuto ghi nhật ký một thao tác rủi ro được tự cho phép (giữ tối đa maxAuditEntries dòng gần nhất).
func (q *Queue) RecordAuto(tool, target, reason string) {
	q.Audit = append(q.Audit, AuditEntry{
		At: time.Now().UTC().Format(time.RFC3339), Tool: tool, Target: truncate(target, 300), Reason: truncate(reason, 300),
	})
	if len(q.Audit) > maxAuditEntries {
		q.Audit = q.Audit[len(q.Audit)-maxAuditEntries:]
	}
}

// Decide đặt trạng thái APPROVED/REJECTED cho danh sách quyết định dạng "D-1=approve,D-2=reject" hoặc "all=approve".
func (q *Queue) Decide(spec string) ([]string, error) {
	var changed []string
	for _, part := range strings.Split(spec, ",") {
		// Bước 1: Tách từng cặp <id>=<approve|reject> và chuẩn hóa trạng thái đích.
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			return changed, fmt.Errorf("invalid --decide item %q (expected D-<n>=approve|reject)", part)
		}
		id, verdict := strings.ToUpper(strings.TrimSpace(kv[0])), strings.ToLower(strings.TrimSpace(kv[1]))
		status := ""
		switch verdict {
		case "approve", "approved", "yes", "ok":
			status = StatusApproved
		case "reject", "rejected", "no", "deny":
			status = StatusRejected
		default:
			return changed, fmt.Errorf("invalid verdict %q for %s (use approve|reject)", verdict, id)
		}
		// Bước 2: Áp trạng thái cho đúng mã (hoặc mọi quyết định PENDING khi id=ALL).
		found := false
		for i := range q.Decisions {
			d := &q.Decisions[i]
			if d.ID == id || (id == "ALL" && d.Status == StatusPending) {
				d.Status = status
				d.DecidedAt = time.Now().UTC().Format(time.RFC3339)
				changed = append(changed, d.ID+"="+status)
				found = true
			}
		}
		if !found && id != "ALL" {
			return changed, fmt.Errorf("unknown decision %s", id)
		}
	}
	// Người dùng đã xem và duyệt lại hàng chờ: xóa cảnh báo can thiệp dính.
	q.TamperEvents = nil
	return changed, nil
}

// Pending trả về danh sách quyết định đang chờ, sắp theo mã tăng dần.
func (q *Queue) Pending() []Decision {
	var out []Decision
	for _, d := range q.Decisions {
		if d.Status == StatusPending {
			out = append(out, d)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return idNum(out[i].ID) < idNum(out[j].ID) })
	return out
}

// FormatMarkdown kết xuất hàng chờ quyết định thành bảng Markdown tiếng Việt cho báo cáo/sen status.
func (q *Queue) FormatMarkdown() string {
	var sb strings.Builder
	pending := q.Pending()
	fmt.Fprintf(&sb, "### Hàng chờ quyết định (%d đang chờ, %d tự cho phép đã ghi nhật ký)\n\n", len(pending), len(q.Audit))
	if q.Tampered || len(q.TamperEvents) > 0 {
		sb.WriteString("> **CẢNH BÁO:** `.sen/decisions.json` bị sửa ngoài Sen (chữ ký HMAC sai/thiếu). Mọi phê duyệt cũ đã bị hạ về PENDING; hãy xem xét và duyệt lại.\n\n")
	}
	if len(q.Decisions) == 0 {
		sb.WriteString("Không có quyết định nào bị hoãn.\n")
		return sb.String()
	}
	sb.WriteString("| Mã | Trạng thái | Nhóm | Công cụ | Đích |\n|---|---|---|---|---|\n")
	for _, d := range q.Decisions {
		fmt.Fprintf(&sb, "| `%s` | %s | %s | `%s` | `%s` |\n", d.ID, d.Status, CategoryLabelVI(d.Category), d.Tool, strings.ReplaceAll(d.Target, "|", "\\|"))
	}
	if len(pending) > 0 {
		sb.WriteString("\nDuyệt: `sen status --decide D-1=approve,D-2=reject` (hoặc `--decide all=approve`).\n")
	}
	return sb.String()
}

// idNum trích phần số của mã quyết định D-<n> để sắp xếp.
func idNum(id string) int {
	n, _ := strconv.Atoi(strings.TrimPrefix(id, "D-"))
	return n
}

// truncate cắt chuỗi quá dài để giữ tệp hàng chờ gọn và tránh lưu nguyên văn dữ liệu lớn.
func truncate(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}
