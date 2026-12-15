// Tệp checker.go cài đặt chuẩn SEN-STD-DOC-001 kiểm tra tính đồng bộ giữa CHANGELOG/tính năng mới và README.md / README.vi.md.
package docsync

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// DocSyncFinding ghi nhận một vi phạm thiếu đồng bộ tài liệu.
type DocSyncFinding struct {
	RuleID  string `json:"rule_id"`
	File    string `json:"file"`
	Topic   string `json:"topic"`
	Message string `json:"message"`
}

// DocSyncReport tổng hợp kết quả kiểm tra đồng bộ tài liệu dự án.
type DocSyncReport struct {
	Version      string           `json:"version"`
	Passed       bool             `json:"passed"`
	CheckedFiles int              `json:"checked_files"`
	Findings     []DocSyncFinding `json:"findings"`
}

// AuditProject kiểm định tính đồng bộ giữa CHANGELOG.md / tính năng mới và các tệp README.
func AuditProject(root string) (*DocSyncReport, error) {
	rep := &DocSyncReport{
		Version: "1.0.0",
		Passed:  true,
	}

	// 1. Kiểm tra sự tồn tại của README.md và README.vi.md
	enReadmePath := filepath.Join(root, "README.md")
	viReadmePath := filepath.Join(root, "README.vi.md")

	enExists := fileExists(enReadmePath)
	viExists := fileExists(viReadmePath)

	if !enExists {
		rep.Passed = false
		rep.Findings = append(rep.Findings, DocSyncFinding{
			RuleID:  "DOC-MISSING-README",
			File:    "README.md",
			Topic:   "README.md",
			Message: "Thiếu tệp README.md chính của dự án.",
		})
	}
	if !viExists {
		rep.Passed = false
		rep.Findings = append(rep.Findings, DocSyncFinding{
			RuleID:  "DOC-MISSING-README-VI",
			File:    "README.vi.md",
			Topic:   "README.vi.md",
			Message: "Thiếu tệp README.vi.md (tài liệu tiếng Việt) theo tiêu chuẩn bản địa hóa Sen-VN.",
		})
	}

	if !enExists || !viExists {
		return rep, nil
	}

	rep.CheckedFiles += 2

	enBytes, err := os.ReadFile(enReadmePath)
	if err != nil {
		return nil, fmt.Errorf("read README.md error: %w", err)
	}
	viBytes, err := os.ReadFile(viReadmePath)
	if err != nil {
		return nil, fmt.Errorf("read README.vi.md error: %w", err)
	}

	enContent := string(enBytes)
	viContent := string(viBytes)

	// 2. Trích xuất các tính năng mới từ CHANGELOG.md (nếu có)
	changelogPath := filepath.Join(root, "CHANGELOG.md")
	if fileExists(changelogPath) {
		rep.CheckedFiles++
		clBytes, clErr := os.ReadFile(changelogPath)
		if clErr == nil {
			topics := extractKeyTopicsFromChangelog(string(clBytes))
			for _, topic := range topics {
				topicNorm := strings.ToLower(strings.TrimSpace(topic))
				if topicNorm == "" || len(topicNorm) < 3 {
					continue
				}

				// Kiểm tra topic trong README.md
				if !strings.Contains(strings.ToLower(enContent), topicNorm) {
					rep.Passed = false
					rep.Findings = append(rep.Findings, DocSyncFinding{
						RuleID:  "DOC-SYNC-README-EN",
						File:    "README.md",
						Topic:   topic,
						Message: fmt.Sprintf("Tính năng mới %q trong CHANGELOG chưa được cập nhật vào README.md", topic),
					})
				}

				// Kiểm tra topic trong README.vi.md
				if !strings.Contains(strings.ToLower(viContent), topicNorm) {
					rep.Passed = false
					rep.Findings = append(rep.Findings, DocSyncFinding{
						RuleID:  "DOC-SYNC-README-VI",
						File:    "README.vi.md",
						Topic:   topic,
						Message: fmt.Sprintf("Tính năng mới %q trong CHANGELOG chưa được cập nhật vào README.vi.md", topic),
					})
				}
			}
		}
	}

	return rep, nil
}

// GateResult là kết quả cổng DOC-001 dùng trong sen verify/done: Blocking chặn tiến trình, Advisories chỉ nhắc nhở không chặn.
type GateResult struct {
	Blocking   []DocSyncFinding
	Advisories []DocSyncFinding
}

// AuditForGate áp dụng DOC-001 theo mức độ tương xứng: thiếu README chỉ là nhắc nhở (dự án nhỏ/không có tài liệu không bị chặn), lệch CHANGELOG<->README chỉ chặn ở bước bàn giao (delivery=true khi sen done).
func AuditForGate(root string, delivery bool) (*GateResult, error) {
	rep, err := AuditProject(root)
	if err != nil {
		return nil, err
	}
	res := &GateResult{}
	for _, f := range rep.Findings {
		missingFile := f.RuleID == "DOC-MISSING-README" || f.RuleID == "DOC-MISSING-README-VI"
		if missingFile || !delivery {
			res.Advisories = append(res.Advisories, f)
			continue
		}
		res.Blocking = append(res.Blocking, f)
	}
	// Khi chỉ có README.md (chưa có bản tiếng Việt) vẫn kiểm tra đồng bộ CHANGELOG với README.md ở bước bàn giao.
	if delivery && fileExists(filepath.Join(root, "README.md")) && !fileExists(filepath.Join(root, "README.vi.md")) {
		if clBytes, clErr := os.ReadFile(filepath.Join(root, "CHANGELOG.md")); clErr == nil {
			enBytes, _ := os.ReadFile(filepath.Join(root, "README.md"))
			enLower := strings.ToLower(string(enBytes))
			for _, topic := range extractKeyTopicsFromChangelog(string(clBytes)) {
				norm := strings.ToLower(strings.TrimSpace(topic))
				if len(norm) >= 3 && !strings.Contains(enLower, norm) {
					res.Blocking = append(res.Blocking, DocSyncFinding{
						RuleID:  "DOC-SYNC-README-EN",
						File:    "README.md",
						Topic:   topic,
						Message: fmt.Sprintf("Tính năng mới %q trong CHANGELOG chưa được cập nhật vào README.md", topic),
					})
				}
			}
		}
	}
	return res, nil
}

// FormatFindingsInline nén danh sách phát hiện thành một dòng ngắn để in kèm marker kiểm định.
func FormatFindingsInline(items []DocSyncFinding) string {
	var parts []string
	for _, f := range items {
		parts = append(parts, fmt.Sprintf("%s (%s): %s", f.RuleID, f.File, f.Message))
	}
	return strings.Join(parts, "; ")
}

// extractKeyTopicsFromChangelog bóc tách các từ khóa tính năng quan trọng trong khối phiên bản gần nhất hoặc [Unreleased].
func extractKeyTopicsFromChangelog(content string) []string {
	var topics []string
	lines := strings.Split(content, "\n")

	inScope := false
	reHeader := regexp.MustCompile(`(?i)^##\s+\[?v?([0-9]+\.[0-9]+|unreleased)`)
	reBullet := regexp.MustCompile(`^[-*]\s+\*\*([^*]+)\*\*`)
	reCodeTick := regexp.MustCompile("`" + `([a-zA-Z0-9_-]{3,})` + "`")

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if reHeader.MatchString(trimmed) {
			if inScope {
				// Đã đọc xong phiên bản mới nhất, dừng lại
				break
			}
			inScope = true
			continue
		}

		if !inScope {
			continue
		}

		// Lấy các tính năng bọc trong **Feature**
		if m := reBullet.FindStringSubmatch(trimmed); len(m) > 1 {
			topics = append(topics, strings.TrimSpace(m[1]))
		}
		// Lấy các mã/lệnh kỹ thuật bọc trong `backticks`
		for _, cm := range reCodeTick.FindAllStringSubmatch(trimmed, -1) {
			if len(cm) > 1 {
				name := strings.TrimSpace(cm[1])
				// Lọc các từ thông dụng không phải tên tính năng/lệnh
				if !isCommonNoiseWord(name) {
					topics = append(topics, name)
				}
			}
		}
	}

	return deduplicate(topics)
}

// isCommonNoiseWord kiểm tra một từ có phải là từ thông dụng không mang ý nghĩa định danh tính năng.
func isCommonNoiseWord(word string) bool {
	low := strings.ToLower(word)
	switch low {
	case "true", "false", "nil", "null", "none", "err", "error", "string", "int", "bool", "auto", "on", "off", "json", "yaml", "md":
		return true
	default:
		return false
	}
}

// deduplicate loại bỏ các chuỗi trùng lặp trong danh sách chủ đề trích xuất.
func deduplicate(items []string) []string {
	seen := make(map[string]bool)
	var result []string
	for _, it := range items {
		norm := strings.ToLower(strings.TrimSpace(it))
		if norm != "" && !seen[norm] {
			seen[norm] = true
			result = append(result, it)
		}
	}
	return result
}

func fileExists(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir()
}

// FormatReportMarkdown định dạng kết quả kiểm định đồng bộ tài liệu ra Markdown để hiển thị hoặc lưu báo cáo.
func FormatReportMarkdown(rep *DocSyncReport) string {
	if rep == nil {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("### Báo cáo kiểm định đồng bộ tài liệu (SEN-STD-DOC-001)\n\n")
	if rep.Passed {
		sb.WriteString("✅ **ĐẠT**: Tất cả tài liệu README.md và README.vi.md đã đồng bộ đầy đủ với tính năng mới.\n")
		return sb.String()
	}

	sb.WriteString(fmt.Sprintf("❌ **KHÔNG ĐẠT**: Phát hiện %d vi phạm thiếu đồng bộ tài liệu:\n\n", len(rep.Findings)))
	sb.WriteString("| Mã quy tắc | Tệp | Tính năng / Chủ đề | Chi tiết |\n")
	sb.WriteString("|---|---|---|---|\n")
	for _, f := range rep.Findings {
		sb.WriteString(fmt.Sprintf("| `%s` | `%s` | `%s` | %s |\n", f.RuleID, f.File, f.Topic, f.Message))
	}
	return sb.String()
}
