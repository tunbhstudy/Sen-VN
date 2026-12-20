// Tệp antiregression.go triển khai cổng G6 (chặn thêm mới t.Skip/.only/.skip và chặn giảm số lượng test) và cổng G2 (Red-before-green cho bài toán --bugfix).
package verify

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/developerfs0110/Sen-VN/internal/storage"
	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// skipOrOnlyPatterns liệt kê các biểu thức đánh dấu bỏ qua hoặc chạy cô lập test trên Go, Python, JS/TS, C# và Rust (G6).
var skipOrOnlyPatterns = []struct {
	label string
	re    *regexp.Regexp
}{
	{"t.Skip", regexp.MustCompile(`\b[a-zA-Z_][a-zA-Z0-9_]*\.Skip(?:f|Now)?\s*\(`)},
	{"pytest.skip", regexp.MustCompile(`(?:pytest\.mark\.skip|pytest\.skip|unittest\.skip)\b`)},
	{"js.only/skip", regexp.MustCompile(`\b(?:it|test|describe)\.(?:only|skip)\s*\(`)},
	{"js.xit/xdescribe", regexp.MustCompile(`\b(?:xit|xtest|xdescribe)\s*\(`)},
	{"csharp.Ignore", regexp.MustCompile(`\[(?:Ignore|Skip)\b`)},
	{"rust.ignore", regexp.MustCompile(`#\[\s*ignore\b`)},
}

// DetectNewSkipOrOnly kiểm tra các tệp kiểm thử trong phạm vi task xem có phát sinh thêm câu lệnh skip/.only mới so với bản chụp trước khi sửa hay không (G6).
func DetectNewSkipOrOnly(root string, scopeFiles []string, preSnapshots map[string][]byte) []string {
	var findings []string
	// Bước 1: Duyệt từng tệp kiểm thử trong phạm vi và so đếm số lần xuất hiện skip/.only trước và sau khi sửa.
	for _, rel := range scopeFiles {
		if !workspace.IsTestFile(rel) {
			continue
		}
		absPath := filepath.Join(root, filepath.FromSlash(rel))
		curBytes, err := os.ReadFile(absPath)
		if err != nil {
			continue
		}
		prevText := string(preSnapshots[filepath.ToSlash(rel)])
		curText := string(curBytes)
		for _, pat := range skipOrOnlyPatterns {
			prevCount := len(pat.re.FindAllStringIndex(prevText, -1))
			curCount := len(pat.re.FindAllStringIndex(curText, -1))
			if curCount > prevCount {
				findings = append(findings, fmt.Sprintf("%s: added %d new `%s` marker(s) (pass `--allow-edit-tests` with human approval for legitimate platform skip)", rel, curCount-prevCount, pat.label))
			}
		}
	}
	return findings
}

// CheckTestCountRegression báo lỗi khi tổng số bài kiểm thử thực thi giảm so với mốc baseline đã ghi nhận trước đó (G6).
func CheckTestCountRegression(baselineCount, currentCount int, allowEditTests bool) error {
	if allowEditTests || baselineCount <= 0 || currentCount <= 0 {
		return nil
	}
	if currentCount < baselineCount {
		return fmt.Errorf("G6 Anti-Regression Gate: test count regressed from baseline %d to %d (pass `--allow-edit-tests` with human confirmation if tests were intentionally consolidated)", baselineCount, currentCount)
	}
	return nil
}

// RunBugfixRedBeforeGreen xác minh cổng G2 cho bài toán `--bugfix`: tạo bản sao tạm mang mã nguồn trước khi sửa kèm tệp test mới/sửa và xác nhận bộ test phải FAIL trên mã cũ trước khi PASS trên mã mới.
func RunBugfixRedBeforeGreen(ctx context.Context, root string, allowedBins []string, preSnapshots map[string][]byte, cmdArgs []string, timeout time.Duration) error {
	if len(preSnapshots) == 0 || len(cmdArgs) == 0 {
		return nil
	}
	// Bước 1: Sao chép các tệp dự án (trừ .git, .sen, node_modules) vào thư mục tạm để chạy kiểm chứng không làm bẩn workspace thật.
	tmpDir, err := os.MkdirTemp("", "sen-g2-red-*")
	if err != nil {
		return fmt.Errorf("G2 red-before-green temp workspace: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	if err := copyWorkspaceForG2(root, tmpDir); err != nil {
		return fmt.Errorf("G2 copy workspace: %w", err)
	}
	// Bước 2: Khôi phục riêng các tệp mã nguồn (không phải tệp test) về bản chụp trước khi sửa (preSnapshots) để giữ nguyên bài test mới trên nền mã lỗi cũ.
	restoredSource := 0
	for rel, oldData := range preSnapshots {
		if workspace.IsTestFile(rel) || len(oldData) == 0 {
			continue
		}
		dst := filepath.Join(tmpDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			continue
		}
		if err := os.WriteFile(dst, oldData, 0o644); err == nil {
			restoredSource++
		}
	}
	if restoredSource == 0 {
		return nil
	}
	// Bước 3: Chạy đúng lệnh kiểm thử trên bản mã lỗi cũ — bắt buộc phải fail (exit != 0) mới chứng minh test tái hiện được lỗi.
	res, err := executeFilteredSubprocess(ctx, tmpDir, allowedBins, cmdArgs, timeout)
	if err == nil && res != nil && res.rawExitCode == 0 {
		return fmt.Errorf("G2 Red-Before-Green Gate: bugfix test suite already PASSED on pre-fix code (exit 0); add a regression test that fails before the fix and passes after")
	}
	return nil
}

// loadTaskPreSnapshots nạp nội dung bản chụp trước khi sửa từ `.sen/objects` cho từng tệp trong task phục vụ so sánh G6/G2.
func loadTaskPreSnapshots(st *storage.Store, root, taskID string) map[string][]byte {
	out := map[string][]byte{}
	if st == nil || strings.TrimSpace(taskID) == "" {
		return out
	}
	snaps, err := st.GetSnapshots(taskID)
	if err != nil {
		return out
	}
	for _, sn := range snaps {
		if !sn.ExistedBefore {
			continue
		}
		blobPath := strings.TrimSpace(sn.BackupPath)
		if blobPath == "" && strings.TrimSpace(sn.OrigSHA256) != "" {
			blobPath = filepath.Join(root, ".sen", "objects", sn.OrigSHA256)
		}
		if blobPath == "" {
			continue
		}
		if data, rErr := os.ReadFile(blobPath); rErr == nil {
			out[filepath.ToSlash(sn.RelPath)] = data
		}
	}
	return out
}

// copyWorkspaceForG2 sao chép tệp nguồn và tệp test từ kho thật sang thư mục tạm G2, bỏ qua thư mục lớn không cần thiết.
func copyWorkspaceForG2(srcRoot, dstRoot string) error {
	return filepath.WalkDir(srcRoot, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, rErr := filepath.Rel(srcRoot, p)
		if rErr != nil || rel == "." {
			return nil
		}
		if d.IsDir() {
			name := strings.ToLower(d.Name())
			if name == ".git" || name == ".sen" || name == "node_modules" || name == ".cache" {
				return filepath.SkipDir
			}
			return os.MkdirAll(filepath.Join(dstRoot, rel), 0o755)
		}
		data, readErr := os.ReadFile(p)
		if readErr != nil {
			return nil
		}
		return os.WriteFile(filepath.Join(dstRoot, rel), data, 0o644)
	})
}
