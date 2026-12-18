// Tệp checker.go điều phối kiểm định comment diff-aware SEN-STD-CODE-001 (CMT-FILE/FUNC/SYNC/BLOCK/NOISE) cho sen verify và sen done.
package comment

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/developerfs0110/Sen-VN/internal/storage"
)

// CommentFinding mô tả một vi phạm tiêu chuẩn comment tại tệp, ký hiệu và dòng cụ thể.
type CommentFinding struct {
	RuleID  string `json:"rule_id"`
	File    string `json:"file"`
	Symbol  string `json:"symbol,omitempty"`
	Line    int    `json:"line"`
	Message string `json:"message"`
}

// CommentReport tổng hợp kết quả kiểm định chuẩn SEN-STD-CODE-001 trên phạm vi mã nguồn.
type CommentReport struct {
	Version      string           `json:"version"`
	Passed       bool             `json:"passed"`
	CheckedFiles int              `json:"checked_files"`
	Findings     []CommentFinding `json:"findings"`
}

var (
	reComplexOps = regexp.MustCompile(`(?i)\b(?:regexp\.MustCompile|regexp\.Compile|SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\S+\s+SET|hmac\.New|sha256|aes\.New|sync\.Mutex|go\s+func)\b`)
	reNoiseOnly  = regexp.MustCompile(`(?i)^(?:todo|fixme|wip|fix|update|temp|test|hack|xxx|note)[\s:.\-!]*$`)
)

// AuditScopeFiles kiểm định toàn bộ tệp mã nguồn trong scopeFiles của task theo chế độ diff-aware đối chiếu với snapshot trước task.
func AuditScopeFiles(st *storage.Store, root, taskID string, scopeFiles []string) (*CommentReport, error) {
	rp, err := LoadRulepack(BundledLatestVersion)
	if err != nil {
		return nil, err
	}
	rep := &CommentReport{
		Version: rp.Version,
		Passed:  true,
	}
	snapMap := loadTaskSnapshotBackups(st, taskID)

	for _, rawRel := range scopeFiles {
		rel := filepath.ToSlash(filepath.Clean(rawRel))
		if shouldSkipCommentFile(rel) {
			continue
		}
		fullPath := filepath.Join(root, filepath.FromSlash(rel))
		curBytes, rErr := os.ReadFile(fullPath)
		if rErr != nil {
			continue
		}
		rep.CheckedFiles++

		oldSrc := ""
		if sn, ok := snapMap[strings.ToLower(rel)]; ok && sn.ExistedBefore && sn.BackupPath != "" {
			if b, bErr := os.ReadFile(sn.BackupPath); bErr == nil {
				oldSrc = string(b)
			}
		}
		auditSingleFile(rel, oldSrc, string(curBytes), rp.Thresholds, rep)
	}

	rep.Passed = len(rep.Findings) == 0
	return rep, nil
}

// AuditVerifiedTasks kiểm định lại toàn bộ tệp thuộc các task đã VERIFIED tại cổng sen done (tự động fallback qua bằng chứng comment_audit=PASS nếu snapshot đã bị --gc dọn).
func AuditVerifiedTasks(st *storage.Store, root string) (*CommentReport, error) {
	rp, err := LoadRulepack(BundledLatestVersion)
	if err != nil {
		return nil, err
	}
	rep := &CommentReport{
		Version: rp.Version,
		Passed:  true,
	}
	if st == nil {
		return rep, nil
	}
	tasks, err := st.ListTasks()
	if err != nil {
		return nil, err
	}
	evs, _ := st.ListEvidence()
	commentPassedByTask := make(map[string]bool)
	for _, ev := range evs {
		if ev.ExitCode == 0 && strings.Contains(ev.RedactedOutput, "[comment_audit=PASS]") {
			commentPassedByTask[ev.TaskID] = true
		}
	}

	// Duyệt các task đã VERIFIED từ mới nhất về cũ nhất để bản sửa mới không bao giờ bị che khuất bởi task cũ đã bị --gc.
	checkedPath := make(map[string]bool)
	for i := len(tasks) - 1; i >= 0; i-- {
		t := tasks[i]
		if t.Status != "VERIFIED" {
			continue
		}
		snapMap := loadTaskSnapshotBackups(st, t.ID)
		for _, rawRel := range t.ScopeFiles {
			rel := filepath.ToSlash(filepath.Clean(rawRel))
			lowerKey := strings.ToLower(rel)
			if checkedPath[lowerKey] || shouldSkipCommentFile(rel) {
				continue
			}
			fullPath := filepath.Join(root, filepath.FromSlash(rel))
			curBytes, rErr := os.ReadFile(fullPath)
			if rErr != nil {
				continue
			}
			checkedPath[lowerKey] = true
			rep.CheckedFiles++

			// Kiểm tra thực tế bản sao lưu trên đĩa: nếu đối tượng đã bị `sen status --gc` dọn nhưng task có bằng chứng comment_audit=PASS thì chỉ xác minh header.
			sn, hasSnap := snapMap[lowerKey]
			if !hasSnap {
				if commentPassedByTask[t.ID] {
					auditHeaderOnly(rel, string(curBytes), rp.Thresholds, rep)
				} else {
					auditSingleFile(rel, "", string(curBytes), rp.Thresholds, rep)
				}
				continue
			}
			if sn.ExistedBefore {
				backupMissing := sn.BackupPath == ""
				oldSrc := ""
				if !backupMissing {
					if b, bErr := os.ReadFile(sn.BackupPath); bErr == nil {
						oldSrc = string(b)
					} else if os.IsNotExist(bErr) {
						backupMissing = true
					}
				}
				if backupMissing && commentPassedByTask[t.ID] {
					auditHeaderOnly(rel, string(curBytes), rp.Thresholds, rep)
					continue
				}
				auditSingleFile(rel, oldSrc, string(curBytes), rp.Thresholds, rep)
				continue
			}
			auditSingleFile(rel, "", string(curBytes), rp.Thresholds, rep)
		}
	}

	rep.Passed = len(rep.Findings) == 0
	return rep, nil
}

// auditSingleFile chạy kiểm định 5 điều khoản CMT-FILE/FUNC/SYNC/BLOCK/NOISE cho một tệp nguồn dựa trên tập dòng thay đổi.
func auditSingleFile(rel, oldSrc, curSrc string, th Thresholds, rep *CommentReport) {
	curAnalyzed, ok := parseSupportedSource(rel, curSrc)
	if !ok || curAnalyzed == nil {
		return
	}
	var oldAnalyzed *analyzedFile
	if oldSrc != "" {
		oldAnalyzed, _ = parseSupportedSource(rel, oldSrc)
	}
	oldFuncByKey := make(map[string]analyzedFunc)
	if oldAnalyzed != nil {
		for _, f := range oldAnalyzed.Funcs {
			oldFuncByKey[f.Key] = f
		}
	}

	// 1. CMT-FILE-01: Kiểm tra header đầu tệp có nghĩa (>= 15 ký tự không trắng).
	checkFileHeader(rel, curAnalyzed, th, rep)

	// 2. Xác định các dòng thay đổi (diff-aware) để chỉ kiểm tra hàm mới thêm hoặc bị sửa thân/chữ ký.
	changed := computeChangedLines(oldSrc, curSrc)
	isTest := isCommentTestFile(rel)

	for _, fn := range curAnalyzed.Funcs {
		if !rangeOverlapsChanged(changed, fn.StartLine, fn.EndLine) {
			continue
		}
		// CMT-FUNC-01 & CMT-NOISE-01: Bắt buộc doc-comment có nghĩa với hàm có >= MinFuncBodyLines dòng thân.
		if fn.BodyNonBlank >= th.MinFuncBodyLines {
			if strings.TrimSpace(fn.DocText) == "" {
				addCommentFinding(rep, "CMT-FUNC-01", rel, fn.Name, fn.StartLine,
					fmt.Sprintf("added/modified function %q missing adjacent doc-comment", fn.Name))
			} else if noiseErr := validateCommentQuality(fn.DocText, fn.Name, th); noiseErr != "" {
				addCommentFinding(rep, "CMT-NOISE-01", rel, fn.Name, fn.DocStartLine,
					fmt.Sprintf("doc-comment for %q rejected: %s", fn.Name, noiseErr))
			}
		}

		// CMT-SYNC-01: Nếu chữ ký hàm thay đổi so với snapshot cũ thì doc-comment cũng phải được cập nhật theo.
		if prevFn, existed := oldFuncByKey[fn.Key]; existed && prevFn.Signature != fn.Signature {
			docUpdated := fn.DocStartLine > 0 && rangeOverlapsChanged(changed, fn.DocStartLine, fn.DocEndLine)
			if !docUpdated && strings.TrimSpace(fn.DocText) == strings.TrimSpace(prevFn.DocText) {
				addCommentFinding(rep, "CMT-SYNC-01", rel, fn.Name, fn.StartLine,
					fmt.Sprintf("signature of %q changed (%s -> %s) without updating its doc-comment", fn.Name, prevFn.Signature, fn.Signature))
			}
		}

		// CMT-BLOCK-01: Hàm non-test dài > 25 dòng hoặc phức tạp cao phải có section comment nội bộ có nghĩa.
		if !isTest {
			needsBlocks := fn.BodyNonBlank > th.BlockCommentLineThresh ||
				(fn.BodyNonBlank > th.ComplexBlockMinLines && (fn.MaxNesting >= th.ComplexNestingDepth || fn.HasComplexOps))
			if needsBlocks {
				requiredCount := fn.BodyNonBlank / th.BlockCommentLineThresh
				if requiredCount < 1 {
					requiredCount = 1
				}
				meaningful := 0
				for _, ic := range fn.InternalComments {
					if validateCommentQuality(ic, "", th) == "" {
						meaningful++
					}
				}
				if meaningful < requiredCount {
					addCommentFinding(rep, "CMT-BLOCK-01", rel, fn.Name, fn.StartLine,
						fmt.Sprintf("complex/long function %q (%d lines, nesting=%d) requires >= %d meaningful internal section comment(s) (found %d)",
							fn.Name, fn.BodyNonBlank, fn.MaxNesting, requiredCount, meaningful))
				}
			}
		}
	}
}

// auditHeaderOnly kiểm tra nhanh header đầu tệp khi snapshot chi tiết đã bị --gc dọn sau khi verify pass.
func auditHeaderOnly(rel, curSrc string, th Thresholds, rep *CommentReport) {
	curAnalyzed, ok := parseSupportedSource(rel, curSrc)
	if !ok || curAnalyzed == nil {
		return
	}
	checkFileHeader(rel, curAnalyzed, th, rep)
}

// checkFileHeader xác minh tệp nguồn có phần giải thích đầu tệp đạt độ dài tối thiểu và không phải comment giữ chỗ.
func checkFileHeader(rel string, af *analyzedFile, th Thresholds, rep *CommentReport) {
	clean := stripWhitespace(af.HeaderText)
	if utf8.RuneCountInString(clean) < th.FileHeaderMinChars {
		addCommentFinding(rep, "CMT-FILE-01", rel, "", 1,
			fmt.Sprintf("missing or too-short file header comment (need >= %d non-space chars explaining file responsibility)", th.FileHeaderMinChars))
		return
	}
	if reNoiseOnly.MatchString(strings.TrimSpace(af.HeaderText)) {
		addCommentFinding(rep, "CMT-NOISE-01", rel, "", maxInt(af.HeaderLine, 1),
			"file header comment is placeholder-only (TODO/FIXME/WIP)")
	}
}

// validateCommentQuality kiểm tra một đoạn comment có đủ độ dài ký tự UTF-8, không phải placeholder và không chỉ lặp lại tên hàm hay không.
func validateCommentQuality(text, symbolName string, th Thresholds) string {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" || reNoiseOnly.MatchString(trimmed) {
		return "placeholder-only or empty comment"
	}
	if countAlnumRunes(trimmed) < th.MinMeaningfulAlnumChars {
		return fmt.Sprintf("too short (< %d meaningful alphanumeric chars)", th.MinMeaningfulAlnumChars)
	}
	if strings.TrimSpace(symbolName) != "" {
		stripped := stripIdentifierWords(trimmed, symbolName)
		if countAlnumRunes(stripped) < th.MinNonEchoChars {
			return fmt.Sprintf("comment merely echoes identifier %q without explaining purpose/behavior", symbolName)
		}
	}
	return ""
}

// parseSupportedSource chọn đúng bộ phân tích ngôn ngữ (Go AST hoặc TS/JS/Python scanner) theo phần mở rộng tệp.
func parseSupportedSource(rel, src string) (*analyzedFile, bool) {
	ext := strings.ToLower(filepath.Ext(rel))
	switch ext {
	case ".go":
		af, err := analyzeGoSource(rel, src)
		if err != nil {
			return nil, false
		}
		return af, true
	case ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs":
		return analyzeTSJSSource(src), true
	case ".py":
		return analyzePythonSource(src), true
	case ".rs", ".cs", ".java", ".dart":
		return analyzeCLikeSource(src), true
	default:
		return nil, false
	}
}

// shouldSkipCommentFile loại trừ các tệp sinh tự động, thư mục phụ thuộc/build và các định dạng dữ liệu phi mã nguồn.
func shouldSkipCommentFile(rel string) bool {
	lower := strings.ToLower(filepath.ToSlash(rel))
	base := filepath.Base(lower)
	for _, seg := range []string{"node_modules/", ".next/", "dist/", "build/", "vendor/", ".sen/", ".git/"} {
		if strings.HasPrefix(lower, seg) || strings.Contains(lower, "/"+seg) {
			return true
		}
	}
	for _, suf := range []string{".pb.go", ".gen.go", ".d.ts", ".min.js", ".min.css"} {
		if strings.HasSuffix(base, suf) {
			return true
		}
	}
	if base == "next-env.d.ts" {
		return true
	}
	switch filepath.Ext(base) {
	case ".go", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".rs", ".cs", ".java", ".dart":
		return false
	default:
		return true
	}
}

// isCommentTestFile xác định tệp kiểm thử (được miễn mật độ block comment bên trong CMT-BLOCK-01).
func isCommentTestFile(rel string) bool {
	lower := strings.ToLower(filepath.ToSlash(rel))
	base := filepath.Base(lower)
	return strings.HasSuffix(base, "_test.go") ||
		strings.Contains(base, ".test.") ||
		strings.Contains(base, ".spec.") ||
		strings.HasPrefix(base, "test_") ||
		strings.HasSuffix(base, "_test.py")
}

// loadTaskSnapshotBackups đọc bản đồ snapshot trước chỉnh sửa của một task từ SQLite để đối chiếu diff-aware.
func loadTaskSnapshotBackups(st *storage.Store, taskID string) map[string]storage.Snapshot {
	out := make(map[string]storage.Snapshot)
	if st == nil || strings.TrimSpace(taskID) == "" {
		return out
	}
	snaps, err := st.GetSnapshots(taskID)
	if err != nil {
		return out
	}
	for _, sn := range snaps {
		out[strings.ToLower(filepath.ToSlash(filepath.Clean(sn.RelPath)))] = sn
	}
	return out
}

// stripCommentDelimiters loại bỏ ký tự mở/đóng comment phổ biến để lấy phần văn bản nội dung sạch.
func stripCommentDelimiters(s string) string {
	t := strings.TrimSpace(s)
	t = strings.TrimPrefix(t, "/**")
	t = strings.TrimPrefix(t, "/*")
	t = strings.TrimSuffix(t, "*/")
	t = strings.TrimPrefix(t, "//")
	t = strings.TrimPrefix(t, "#")
	t = strings.TrimPrefix(t, "*")
	return strings.TrimSpace(t)
}

// stripIdentifierWords tách tên hàm dạng camelCase/snake_case và loại bỏ chúng khỏi văn bản comment để kiểm tra lặp tên vô nghĩa.
func stripIdentifierWords(text, ident string) string {
	lower := strings.ToLower(text)
	lower = strings.ReplaceAll(lower, strings.ToLower(ident), " ")
	for _, w := range splitIdentifierTokens(ident) {
		if len(w) >= 2 {
			lower = strings.ReplaceAll(lower, w, " ")
		}
	}
	return lower
}

// splitIdentifierTokens tách tên định danh theo dấu gạch dưới và ranh giới chữ hoa/thường (camelCase).
func splitIdentifierTokens(ident string) []string {
	var tokens []string
	var cur strings.Builder
	for _, r := range ident {
		if r == '_' || r == '-' || r == '.' {
			if cur.Len() > 0 {
				tokens = append(tokens, strings.ToLower(cur.String()))
				cur.Reset()
			}
			continue
		}
		if unicode.IsUpper(r) && cur.Len() > 0 {
			tokens = append(tokens, strings.ToLower(cur.String()))
			cur.Reset()
		}
		cur.WriteRune(r)
	}
	if cur.Len() > 0 {
		tokens = append(tokens, strings.ToLower(cur.String()))
	}
	return tokens
}

// countAlnumRunes đếm số ký tự chữ hoặc số Unicode (hỗ trợ đầy đủ tiếng Việt có dấu) trong chuỗi.
func countAlnumRunes(s string) int {
	n := 0
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			n++
		}
	}
	return n
}

// stripWhitespace loại bỏ toàn bộ khoảng trắng để đo độ dài thực chất của header comment.
func stripWhitespace(s string) string {
	var b strings.Builder
	for _, r := range s {
		if !unicode.IsSpace(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// sliceLines trích xuất đoạn văn bản giữa hai mốc dòng (đánh số từ 1, không tính ngoặc biên ngoài cùng).
func sliceLines(lines []string, startLine, endLine int) string {
	if startLine < 1 {
		startLine = 1
	}
	if endLine > len(lines) {
		endLine = len(lines)
	}
	if endLine <= startLine+1 {
		return ""
	}
	return strings.Join(lines[startLine:endLine-1], "\n")
}

// countNonBlankCodeLines đếm số dòng mã thực sự (bỏ qua dòng trống và dòng chỉ chứa comment đơn).
func countNonBlankCodeLines(body, linePrefix string) int {
	n := 0
	for _, l := range strings.Split(body, "\n") {
		tr := strings.TrimSpace(l)
		if tr == "" || strings.HasPrefix(tr, linePrefix) {
			continue
		}
		n++
	}
	return n
}

// containsComplexConstructs kiểm tra thân hàm có chứa biểu thức chính quy, SQL, mật mã hoặc goroutine/mutex phức tạp hay không.
func containsComplexConstructs(body string) bool {
	return reComplexOps.MatchString(body)
}

// addCommentFinding ghi nhận một lỗi vi phạm tiêu chuẩn comment vào báo cáo.
func addCommentFinding(rep *CommentReport, ruleID, file, symbol string, line int, msg string) {
	rep.Findings = append(rep.Findings, CommentFinding{
		RuleID: ruleID, File: file, Symbol: symbol, Line: line, Message: msg,
	})
}

// maxInt trả về giá trị lớn hơn giữa hai số nguyên.
func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// FormatReportMarkdown định dạng báo cáo kiểm định comment chuẩn SEN-STD-CODE-001 cho CLI và delivery-report.md.
func FormatReportMarkdown(rep *CommentReport) string {
	if rep == nil {
		return ""
	}
	status := "PASS"
	if !rep.Passed {
		status = "FAIL"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "### Code Comment Audit (`%s v%s`) — **%s** (checked=%d, findings=%d)\n",
		StandardID, rep.Version, status, rep.CheckedFiles, len(rep.Findings))
	for _, f := range rep.Findings {
		sym := ""
		if f.Symbol != "" {
			sym = " (" + f.Symbol + ")"
		}
		fmt.Fprintf(&b, "- **[%s] FAIL** `%s:%d`%s — %s\n", f.RuleID, f.File, f.Line, sym, f.Message)
	}
	return b.String()
}
