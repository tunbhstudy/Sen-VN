// Tệp report.go kết xuất REPORT.md cho mission: bảng mục công việc, quyết định chờ duyệt, số lần tự phê duyệt và thay đổi Git để người dùng xem lại khi quay về.
package mission

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/developerfs0110/Sen-VN/internal/autonomy"
)

// ReportPath trả về đường dẫn REPORT.md của mission.
func ReportPath(root, id string) string { return filepath.Join(Dir(root, id), "REPORT.md") }

// BuildReport dựng nội dung báo cáo Markdown (tiếng Việt) của mission.
func BuildReport(m *Mission) string {
	// Bước 1: Tóm tắt trạng thái tổng và đếm mục theo trạng thái.
	counts := map[string]int{}
	for _, it := range m.Items {
		counts[it.Status]++
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "# Báo cáo mission %s\n\n", m.ID)
	fmt.Fprintf(&sb, "- **Trạng thái:** %s\n- **Mục tiêu:** %s\n- **Agent:** %s (quyền: %s)\n", m.Status, m.Goal, strings.Join(m.Agents, ", "), m.Permission)
	if m.Branch != "" {
		fmt.Fprintf(&sb, "- **Nhánh Git:** `%s`\n", m.Branch)
	}
	fmt.Fprintf(&sb, "- **Kết quả:** %d xong · %d chờ quyết định · %d cách ly · %d chưa làm (tổng %d)\n",
		counts[ItemDone], counts[ItemBlocked], counts[ItemQuarantined], counts[ItemPending], len(m.Items))
	for _, n := range m.Notes {
		fmt.Fprintf(&sb, "- _Ghi chú:_ %s\n", n)
	}
	// Bước 2: Bảng chi tiết từng mục (gồm thông tin Reviewer độc lập và số lần bị bác).
	sb.WriteString("\n## Các mục công việc\n\n| # | Trạng thái | Lần thử | Agent | Reviewer / Phán quyết | Task | Mục |\n|---|---|---|---|---|---|---|\n")
	for _, it := range m.Items {
		revCol := "-"
		if it.Reviewer != "" || it.ReviewVerdict != "" {
			revCol = fmt.Sprintf("%s: %s (bác: %d)", it.Reviewer, it.ReviewVerdict, it.RejectCount)
		}
		fmt.Fprintf(&sb, "| %02d | %s | %d | %s | %s | %s | %s |\n", it.Index, it.Status, it.Attempts, it.Agent, revCol,
			strings.Join(it.TaskIDs, ", "), strings.ReplaceAll(it.Text, "|", "\\|"))
	}
	for _, it := range m.Items {
		if it.Status == ItemQuarantined || it.Status == ItemBlocked {
			fmt.Fprintf(&sb, "\n### Mục %02d — %s\n\n```\n%s\n```\n", it.Index, it.Status, truncateTail(it.LastError, 1200))
		}
	}
	// Bước 3: Hàng đợi quyết định quan trọng và nhật ký tự phê duyệt.
	sb.WriteString("\n## Quyết định chờ bạn duyệt\n\n")
	if q, err := autonomy.Load(m.Root); err == nil {
		sb.WriteString(q.FormatMarkdown())
		fmt.Fprintf(&sb, "\nSố thao tác thường được Sen tự phê duyệt (có ghi vết): %d\n", len(q.Audit))
	} else {
		fmt.Fprintf(&sb, "(không đọc được hàng đợi: %v)\n", err)
	}
	sb.WriteString("\nDuyệt bằng: `sen status --decide \"D-1=approve,D-2=reject\"` rồi `sen mission run " + m.ID + "` để tiếp tục các mục bị chặn.\n")
	// Bước 4: Thống kê thay đổi Git (best-effort).
	if stat := gitOutput(m.Root, "diff", "--stat", "HEAD"); stat != "" {
		fmt.Fprintf(&sb, "\n## Thay đổi chưa commit (git diff --stat)\n\n```\n%s\n```\n", truncateTail(stat, 3000))
	}
	if m.Branch != "" {
		if log := gitOutput(m.Root, "log", "--oneline", "-20", m.Branch); log != "" {
			fmt.Fprintf(&sb, "\n## Commit trên nhánh mission\n\n```\n%s\n```\n", log)
		}
	}
	return sb.String()
}

// WriteReport ghi REPORT.md vào thư mục mission và trả về đường dẫn.
func WriteReport(m *Mission) (string, error) {
	p := ReportPath(m.Root, m.ID)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return "", err
	}
	return p, os.WriteFile(p, []byte(BuildReport(m)), 0o644)
}

// gitOutput chạy một lệnh git chỉ đọc và trả về đầu ra đã cắt khoảng trắng (rỗng nếu lỗi).
func gitOutput(root string, args ...string) string {
	cmd := exec.Command("git", args...)
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// truncateTail giữ phần cuối của chuỗi dài để báo cáo gọn.
func truncateTail(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return "..." + s[len(s)-max:]
}
