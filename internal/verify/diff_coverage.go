// Tệp diff_coverage.go triển khai cổng G4: phân tích hồ sơ coverage (`go test -coverprofile`) và tính tỷ lệ phủ dòng riêng trên các dòng vừa thêm/sửa.
package verify

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// DefaultDiffCoverageThreshold là ngưỡng phủ dòng mặc định (75%) áp dụng làm gate cứng cho WF_STANDARD và WF_CRITICAL (G4).
const DefaultDiffCoverageThreshold = 75.0

// ParseGoCoverProfile đọc tệp xuất từ `go test -coverprofile=...` thành bản đồ đường dẫn chuẩn hóa -> số dòng -> số lần thực thi.
func ParseGoCoverProfile(profilePath string) (map[string]map[int]int, error) {
	f, err := os.Open(profilePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	cov := map[string]map[int]int{}
	scanner := bufio.NewScanner(f)
	// Bước 1: Bỏ dòng tiêu đề `mode: ...` và phân tích từng khối `file:startLine.col,endLine.col stmts count`.
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "mode:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		count, err := strconv.Atoi(fields[2])
		if err != nil {
			continue
		}
		colon := strings.LastIndexByte(fields[0], ':')
		if colon <= 0 {
			continue
		}
		fileKey := filepath.ToSlash(fields[0][:colon])
		span := strings.Split(fields[0][colon+1:], ",")
		if len(span) != 2 {
			continue
		}
		startLine := parseCoverLineNum(span[0])
		endLine := parseCoverLineNum(span[1])
		if startLine <= 0 || endLine < startLine {
			continue
		}
		if cov[fileKey] == nil {
			cov[fileKey] = map[int]int{}
		}
		for ln := startLine; ln <= endLine; ln++ {
			if prev, exists := cov[fileKey][ln]; !exists || count > prev {
				cov[fileKey][ln] = count
			}
		}
	}
	return cov, scanner.Err()
}

// parseCoverLineNum tách số dòng đứng trước dấu chấm cột trong chuỗi `12.34` của coverprofile.
func parseCoverLineNum(token string) int {
	if dot := strings.IndexByte(token, '.'); dot > 0 {
		token = token[:dot]
	}
	n, _ := strconv.Atoi(token)
	return n
}

// ComputeDiffCoverage tính số dòng được phủ và tỷ lệ phần trăm chỉ trên các dòng mã thực thi nằm trong changedLines (bỏ qua dòng không thuộc biểu thức thực thi).
func ComputeDiffCoverage(changedLines map[string][]int, cov map[string]map[int]int) (int, int, float64) {
	covered, total := 0, 0
	// Bước 1: Duyệt từng tệp và dòng vừa sửa trong diff, đối chiếu số lần thực thi từ hồ sơ coverage.
	for rel, lines := range changedLines {
		normRel := strings.TrimPrefix(filepath.ToSlash(rel), "./")
		lineMap := findCoverFileMap(normRel, cov)
		if len(lineMap) == 0 {
			continue
		}
		for _, ln := range lines {
			hits, executable := lineMap[ln]
			if !executable {
				continue
			}
			total++
			if hits > 0 {
				covered++
			}
		}
	}
	if total == 0 {
		return 0, 0, 100.0
	}
	return covered, total, (float64(covered) * 100.0) / float64(total)
}

// findCoverFileMap khớp đường dẫn tệp tương đối với khóa có tiền tố tên module trong hồ sơ Go coverprofile.
func findCoverFileMap(normRel string, cov map[string]map[int]int) map[int]int {
	if m, ok := cov[normRel]; ok {
		return m
	}
	suffix := "/" + normRel
	for k, m := range cov {
		if strings.HasSuffix(k, suffix) {
			return m
		}
	}
	return nil
}

// EvaluateDiffCoverageGate đánh giá ngưỡng G4: cảnh báo (ADVISORY) ở WF_FAST, chặn cứng (FAIL) khi dưới ngưỡng ở WF_STANDARD/WF_CRITICAL.
func EvaluateDiffCoverageGate(wfTier string, covered, total int, threshold float64) (string, error) {
	if threshold <= 0 {
		threshold = DefaultDiffCoverageThreshold
	}
	if total == 0 {
		return "SKIP (no executable diff lines)", nil
	}
	pct := (float64(covered) * 100.0) / float64(total)
	summary := fmt.Sprintf("%.1f%% (%d/%d lines)", pct, covered, total)
	if pct >= threshold {
		return "PASS " + summary, nil
	}
	tier := strings.ToUpper(strings.TrimSpace(wfTier))
	if tier == "WF_STANDARD" || tier == "WF_CRITICAL" {
		return "FAIL " + summary, fmt.Errorf("G4 Diff Coverage Gate (%s): diff coverage %s is below required %.0f%%", tier, summary, threshold)
	}
	return "ADVISORY " + summary + fmt.Sprintf(" (< %.0f%%)", threshold), nil
}
