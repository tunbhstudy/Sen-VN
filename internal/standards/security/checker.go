// Tệp checker.go cài đặt bộ quét an ninh xác định SEN-STD-SEC-001 chặn mã đi tắt tiện lợi và ngộ nhận Unit Test.
package security

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/developerfs0110/Sen-VN/internal/storage"
)

// StandardID định danh mã chuẩn kiểm định an ninh và đối kháng của Sen-VN.
const StandardID = "SEN-STD-SEC-001"

// BundledLatestVersion ghi nhận phiên bản mới nhất của gói quy tắc SEN-STD-SEC-001.
const BundledLatestVersion = "1.0.0"

// SecurityFinding mô tả một vi phạm ranh giới an ninh, mã đi tắt tiện lợi hoặc thiếu hụt kiểm thử đối kháng.
type SecurityFinding struct {
	RuleID   string `json:"rule_id"`
	Severity string `json:"severity"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Message  string `json:"message"`
}

// SecurityReport tổng hợp kết quả kiểm định chuẩn SEN-STD-SEC-001 trên phạm vi task hoặc toàn dự án.
type SecurityReport struct {
	Version      string            `json:"version"`
	Passed       bool              `json:"passed"`
	CheckedFiles int               `json:"checked_files"`
	Findings     []SecurityFinding `json:"findings"`
}

var (
	reRegexConstructor = regexp.MustCompile(`(?i)\b(?:regexp\.MustCompile|regexp\.Compile|new\s+RegExp|re\.compile)\s*\(`)
	reHardcodedSecret  = regexp.MustCompile(`(?i)\b(?:default_?password|admin_?password|initial_?password|hardcoded_?password|master_?password|default_?secret|fallback_?secret)\b\s*(?::=|=|:)\s*["'\x60][^"'\x60]{6,}["'\x60]`)
	reEnvFallbackJS    = regexp.MustCompile(`(?i)process\.env\.[A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|PRIVATE_KEY|API_KEY|JWT)[A-Z0-9_]*\s*(?:\|\||\?\?)\s*["'\x60][^"'\x60]{4,}["'\x60]`)
	reEnvFallbackPy    = regexp.MustCompile(`(?i)os\.(?:getenv|environ\.get)\(\s*["'][A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|PRIVATE_KEY|API_KEY|JWT)[A-Z0-9_]*["']\s*,\s*["'][^"']{4,}["']\s*\)`)
	reAutoSeedCall     = regexp.MustCompile(`\b(?:ensureSuperAdmin|seedSuperAdmin|seedAdmin|autoSeed|createDefaultAdmin|bootstrapDefaultAdmin)\s*\(`)
	reSpoofableXFFJS   = regexp.MustCompile(`(?i)(?:forwarded[_a-z0-9]*|headers\.get\(\s*["']x-forwarded-for["']\s*\))[^\n;]*\.split\(\s*["'],["']\s*\)\s*\[\s*0\s*\]`)
	reSpoofableXFFGo   = regexp.MustCompile(`(?i)strings\.Split\([^\n]*(?:forwarded|x-forwarded-for)[^\n]*,\s*","\)[^\n]*\[\s*0\s*\]`)
	reAxiosDynamicURL  = regexp.MustCompile(`\baxios\.(?:get|request|post|head)\s*\(\s*[a-zA-Z_$][a-zA-Z0-9_$.]*`)
	reMaxRedirectsZero = regexp.MustCompile(`\bmaxRedirects\s*:\s*0\b`)
	rePyReqDynamicURL  = regexp.MustCompile(`\brequests\.(?:get|request|post|head)\s*\(\s*[a-zA-Z_][a-zA-Z0-9_.]*`)
	reAllowRedirFalse  = regexp.MustCompile(`\ballow_redirects\s*=\s*False\b`)
	reFetchDynamicURL  = regexp.MustCompile(`\bfetch\s*\(\s*[a-zA-Z_$][a-zA-Z0-9_$.]*`)
	reFetchSafeRedir   = regexp.MustCompile(`(?i)\bredirect\s*:\s*["'](?:manual|error)["']`)
	reXFFHeaderRead    = regexp.MustCompile(`(?i)x-forwarded-for`)
	reRateLimitUsage   = regexp.MustCompile(`(?i)\b(?:checkRateLimit|rateLimit|RateLimiter|resetRateLimit)\b`)
	reMultiHopIPTest   = regexp.MustCompile(`(?i)(?:\d{1,3}(?:\.\d{1,3}){3}\s*,\s*\d{1,3}(?:\.\d{1,3}){3}|x-forwarded-for[^\n]{0,80},)`)
	reURLValidatorFn   = regexp.MustCompile(`\b(?:isSafePublicUrl|validatePublicUrl|isSafeExternalUrl)\b`)
	reHostAllowlist    = regexp.MustCompile(`(?i)(?:ALLOWED_[A-Z0-9_]*HOSTS|allowedHosts|hostAllowlist|\.has\(\s*hostname\s*\))`)
	reAdversarialSSRF  = regexp.MustCompile(`(?i)(?:nip\.io|localtest\.me|maxRedirects|allow_redirects|dns\.lookup|net\.LookupIP|302|redirect)`)
)

// ignoredSecDirs liệt kê các thư mục phụ thuộc, bộ nhớ đệm và sổ cái nội bộ cần bỏ qua khi quét mã nguồn.
var ignoredSecDirs = map[string]bool{
	".git": true, ".sen": true, ".agents": true, ".next": true, ".nuxt": true,
	".svelte-kit": true, "node_modules": true, "dist": true, "build": true, "coverage": true, "vendor": true,
}

// securitySurfaceTokens liệt kê các dấu hiệu đường dẫn thuộc bề mặt tấn công cần kiểm định đối kháng.
var securitySurfaceTokens = []string{
	"auth", "login", "register", "session", "token", "jwt", "middleware",
	"guard", "rbac", "admin", "crawler", "validator", "webhook", "proxy",
	"rate-limit", "ratelimit", "seed", "crypto", "/api/",
}

// DetectSecuritySurfaceFiles trả về danh sách tệp phi kiểm thử nằm trên bề mặt xác thực, mạng ngoại vi hoặc quản trị.
func DetectSecuritySurfaceFiles(files []string) []string {
	var hits []string
	// Quét từng đường dẫn tương đối và đối chiếu với tập từ khóa nhận diện bề mặt tấn công trọng yếu.
	for _, raw := range files {
		slash := filepath.ToSlash(filepath.Clean(raw))
		if isSecurityTestOrSkipFile(slash) {
			continue
		}
		lower := "/" + strings.ToLower(slash)
		for _, tok := range securitySurfaceTokens {
			if strings.Contains(lower, tok) {
				hits = append(hits, slash)
				break
			}
		}
	}
	return hits
}

// AuditScopeFiles kiểm định diff-aware các tệp trong phạm vi task (sen verify) kết hợp đối chiếu bài kiểm thử đối kháng.
func AuditScopeFiles(st *storage.Store, root, taskID string, scopeFiles []string) (*SecurityReport, error) {
	rep := &SecurityReport{Version: BundledLatestVersion, Passed: true}
	if strings.TrimSpace(root) == "" {
		return rep, nil
	}
	snapMap := loadTaskSnapshots(st, taskID)
	testCorpus := loadProjectTestCorpus(root)

	// Duyệt từng tệp nguồn phi kiểm thử trong scopeFiles và đối chiếu dòng mới/sửa với tập quy tắc SEN-STD-SEC-001.
	for _, rawRel := range scopeFiles {
		rel := filepath.ToSlash(filepath.Clean(rawRel))
		if isSecurityTestOrSkipFile(rel) {
			continue
		}
		curBytes, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			continue
		}
		rep.CheckedFiles++
		oldSrc := readSnapshotSource(snapMap, rel)
		changed := computeAddedOrChangedLines(oldSrc, string(curBytes))
		scanSourceFile(rel, string(curBytes), changed, testCorpus, rep)
	}
	rep.Passed = len(rep.Findings) == 0
	return rep, nil
}

// AuditProjectFiles quét toàn diện toàn bộ tệp nguồn sản xuất trong kho mã (dùng tại cổng kiểm thử độc lập P6 và sen done).
func AuditProjectFiles(root string) (*SecurityReport, error) {
	rep := &SecurityReport{Version: BundledLatestVersion, Passed: true}
	if strings.TrimSpace(root) == "" {
		return rep, nil
	}
	files, err := collectProdSourceFiles(root)
	if err != nil {
		return nil, err
	}
	testCorpus := loadProjectTestCorpus(root)

	// Kiểm tra từng tệp sản xuất trên toàn kho mã để bắt cả lỗi tồn đọng từ các pha trước khi qua cổng P6.
	for _, rel := range files {
		raw, rErr := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if rErr != nil {
			continue
		}
		rep.CheckedFiles++
		scanSourceFile(rel, string(raw), nil, testCorpus, rep)
	}
	rep.Passed = len(rep.Findings) == 0
	return rep, nil
}

// AuditVerifiedTasks kiểm định tập tệp thuộc các task đã VERIFIED khi đóng sen done (bảo toàn hiệu năng và độ chính xác).
func AuditVerifiedTasks(st *storage.Store, root string) (*SecurityReport, error) {
	rep := &SecurityReport{Version: BundledLatestVersion, Passed: true}
	if st == nil || strings.TrimSpace(root) == "" {
		return rep, nil
	}
	tasks, err := st.ListTasks()
	if err != nil {
		return nil, err
	}
	testCorpus := loadProjectTestCorpus(root)
	seen := make(map[string]bool)

	// Quét từ task mới nhất về cũ nhất để luôn đánh giá trạng thái mã nguồn hiện hành trên đĩa.
	for i := len(tasks) - 1; i >= 0; i-- {
		t := tasks[i]
		if t.Status != "VERIFIED" {
			continue
		}
		snapMap := loadTaskSnapshots(st, t.ID)
		for _, rawRel := range t.ScopeFiles {
			rel := filepath.ToSlash(filepath.Clean(rawRel))
			key := strings.ToLower(rel)
			if seen[key] || isSecurityTestOrSkipFile(rel) {
				continue
			}
			curBytes, rErr := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
			if rErr != nil {
				continue
			}
			seen[key] = true
			rep.CheckedFiles++
			var changed map[int]bool
			if sn, ok := snapMap[key]; ok && sn.ExistedBefore && sn.BackupPath != "" {
				if b, bErr := os.ReadFile(sn.BackupPath); bErr == nil {
					changed = computeAddedOrChangedLines(string(b), string(curBytes))
				}
			}
			scanSourceFile(rel, string(curBytes), changed, testCorpus, rep)
		}
	}
	rep.Passed = len(rep.Findings) == 0
	return rep, nil
}

// scanSourceFile đánh giá 3 nhóm lỗi: mã đi tắt tiện lợi (SEC-SHORTCUT), ranh giới mạng/IP (SEC-BOUNDARY) và ngộ nhận Unit Test (SEC-ADV).
func scanSourceFile(rel, content string, changedLines map[int]bool, testCorpus string, rep *SecurityReport) {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	isRouteHandler := isRuntimeRouteHandlerPath(rel)
	hasMaxRedirZero := reMaxRedirectsZero.MatchString(content)
	hasAllowRedirFalse := reAllowRedirFalse.MatchString(content)
	hasFetchSafeRedir := reFetchSafeRedir.MatchString(content)
	touchedAny := false

	// Bước 1: Quét từng dòng thay đổi để chặn mật khẩu gắn cứng, fallback bí mật lỏng lẻo, auto-seed trong API và XFF[0].
	for idx, line := range lines {
		lineNo := idx + 1
		if changedLines != nil && !changedLines[lineNo] {
			continue
		}
		trimmed := strings.TrimSpace(line)
		if isCommentOrRegexDefLine(trimmed) {
			continue
		}
		touchedAny = true
		checkLineShortcutsAndBoundaries(rel, lineNo, trimmed, isRouteHandler, hasMaxRedirZero, hasAllowRedirFalse, hasFetchSafeRedir, rep)
	}

	// Bước 2: Đối chiếu bằng chứng kiểm thử đối kháng (chống ngộ nhận Unit Test xanh trên luồng IP proxy và SSRF crawler).
	if changedLines == nil || touchedAny {
		checkAdversarialTestCoverage(rel, content, lines, testCorpus, rep)
	}
}

// checkLineShortcutsAndBoundaries kiểm tra một dòng mã thực thi đối với các quy tắc SEC-SHORTCUT-01..03 và SEC-BOUNDARY-01..02 (gồm axios, requests và fetch SSRF).
func checkLineShortcutsAndBoundaries(rel string, lineNo int, trimmed string, isRoute, hasMaxRedirZero, hasAllowRedirFalse, hasFetchSafeRedir bool, rep *SecurityReport) {
	if reHardcodedSecret.MatchString(trimmed) {
		addFinding(rep, "SEC-SHORTCUT-01", rel, lineNo,
			"hardcoded default password/secret literal detected (developer convenience shortcut) — enforce Fail-Fast via required environment variable")
	}
	codeOnly := stripNonCodeComments(trimmed)
	if (reEnvFallbackJS.MatchString(codeOnly) && !strings.Contains(codeOnly, "NODE_ENV")) || reEnvFallbackPy.MatchString(codeOnly) {
		addFinding(rep, "SEC-SHORTCUT-02", rel, lineNo,
			"insecure secret environment fallback literal detected — fail fast on missing secret instead of supplying a static fallback")
	}
	if isRoute && reAutoSeedCall.MatchString(trimmed) {
		addFinding(rep, "SEC-SHORTCUT-03", rel, lineNo,
			"admin/database auto-seeding invoked inside runtime HTTP handler — isolate seeding strictly inside CLI seed scripts")
	}
	if reSpoofableXFFJS.MatchString(trimmed) || reSpoofableXFFGo.MatchString(trimmed) {
		addFinding(rep, "SEC-BOUNDARY-01", rel, lineNo,
			"client-spoofable X-Forwarded-For[0] IP extraction bypasses rate limiting — use trusted edge header or rightmost proxy hop")
	}
	// Kiểm tra gọi HTTP động qua Axios hoặc Python requests nhưng thiếu cấu hình khóa chuyển hướng 301/302 (SSRF redirect trap).
	if reAxiosDynamicURL.MatchString(trimmed) && !hasMaxRedirZero {
		addFinding(rep, "SEC-BOUNDARY-02", rel, lineNo,
			"dynamic outbound axios request missing `maxRedirects: 0` — vulnerable to HTTP 30x redirect SSRF bypass")
	}
	if rePyReqDynamicURL.MatchString(trimmed) && !hasAllowRedirFalse && strings.Contains(strings.ToLower(rel), "crawl") {
		addFinding(rep, "SEC-BOUNDARY-02", rel, lineNo,
			"dynamic outbound requests call in crawler missing `allow_redirects=False` — vulnerable to HTTP 30x redirect SSRF bypass")
	}
	lowerRel := strings.ToLower(rel)
	if reFetchDynamicURL.MatchString(codeOnly) && !hasFetchSafeRedir && (strings.Contains(lowerRel, "crawl") || strings.Contains(lowerRel, "proxy")) {
		addFinding(rep, "SEC-BOUNDARY-02", rel, lineNo,
			"dynamic outbound fetch() call in crawler/proxy missing `redirect: 'manual'` or `'error'` — vulnerable to HTTP 30x redirect SSRF bypass")
	}
}

// checkAdversarialTestCoverage phát hiện tình trạng chỉ có Unit Test kịch bản đẹp mà thiếu ca kiểm thử đối kháng trên bề mặt nhạy cảm.
func checkAdversarialTestCoverage(rel, content string, lines []string, testCorpus string, rep *SecurityReport) {
	// SEC-ADV-01: Tệp đọc X-Forwarded-For kèm Rate-Limit nhưng kho test không có ca kiểm thử chuỗi đa IP giả mạo.
	if reXFFHeaderRead.MatchString(content) && reRateLimitUsage.MatchString(content) && !reMultiHopIPTest.MatchString(testCorpus) {
		lineNo := findFirstMatchLine(lines, reXFFHeaderRead)
		addFinding(rep, "SEC-ADV-01", rel, lineNo,
			"unit-test illusion on proxy rate-limiting: code reads X-Forwarded-For with rate limiter, but test suite lacks multi-hop spoofed header cases (e.g. '1.2.3.4, 203.0.113.9')")
	}
	// SEC-ADV-02: Bộ kiểm tra URL SSRF chỉ chặn chuỗi localhost tĩnh mà không khóa Allowlist tên miền hoặc thiếu test đối kháng DNS/Redirect.
	if reURLValidatorFn.MatchString(content) && !reHostAllowlist.MatchString(content) && !reAdversarialSSRF.MatchString(testCorpus) {
		lineNo := findFirstMatchLine(lines, reURLValidatorFn)
		addFinding(rep, "SEC-ADV-02", rel, lineNo,
			"unit-test illusion on SSRF validator: string-only localhost checks miss DNS rebinding/redirects — enforce strict hostname allowlist or add adversarial redirect/DNS boundary tests")
	}
}

// isCommentOrRegexDefLine bỏ qua dòng chú thích thuần túy và dòng khai báo biểu thức chính quy để tránh dương tính giả.
func isCommentOrRegexDefLine(trimmed string) bool {
	if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") ||
		strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*") {
		return true
	}
	return reRegexConstructor.MatchString(trimmed)
}

// isRuntimeRouteHandlerPath nhận diện tệp xử lý tuyến HTTP trực tuyến (nơi cấm nhúng hàm auto-seed quản trị).
func isRuntimeRouteHandlerPath(rel string) bool {
	lower := "/" + strings.ToLower(filepath.ToSlash(rel))
	return strings.Contains(lower, "/api/") ||
		strings.Contains(lower, "/routes/") ||
		strings.Contains(lower, "/controllers/") ||
		strings.Contains(lower, "/handlers/")
}

// isSecurityTestOrSkipFile loại trừ tệp kiểm thử, tệp sinh tự động, thư mục phụ thuộc và tài liệu phi mã nguồn.
func isSecurityTestOrSkipFile(rel string) bool {
	lower := strings.ToLower(filepath.ToSlash(rel))
	base := filepath.Base(lower)
	for dir := range ignoredSecDirs {
		if strings.HasPrefix(lower, dir+"/") || strings.Contains(lower, "/"+dir+"/") {
			return true
		}
	}
	if strings.HasSuffix(base, "_test.go") || strings.Contains(base, ".test.") ||
		strings.Contains(base, ".spec.") || strings.HasPrefix(base, "test_") ||
		strings.HasSuffix(base, "_test.py") || strings.HasSuffix(base, ".d.ts") {
		return true
	}
	switch filepath.Ext(base) {
	case ".go", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py":
		return false
	default:
		return true
	}
}

// collectProdSourceFiles thu thập danh sách tệp mã nguồn sản xuất (không bao gồm tệp test) trong toàn dự án.
func collectProdSourceFiles(root string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, wErr error) error {
		if wErr != nil {
			return nil
		}
		if d.IsDir() {
			if p != root && ignoredSecDirs[strings.ToLower(d.Name())] {
				return filepath.SkipDir
			}
			return nil
		}
		rel, rErr := filepath.Rel(root, p)
		if rErr != nil {
			return nil
		}
		slash := filepath.ToSlash(rel)
		if !isSecurityTestOrSkipFile(slash) {
			out = append(out, slash)
		}
		return nil
	})
	sort.Strings(out)
	return out, err
}

// loadProjectTestCorpus gom nội dung toàn bộ tệp kiểm thử trong dự án để đối chiếu sự hiện diện của ca kiểm thử đối kháng.
func loadProjectTestCorpus(root string) string {
	var b strings.Builder
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, wErr error) error {
		if wErr != nil {
			return nil
		}
		if d.IsDir() {
			if p != root && ignoredSecDirs[strings.ToLower(d.Name())] {
				return filepath.SkipDir
			}
			return nil
		}
		name := strings.ToLower(d.Name())
		isTest := strings.HasSuffix(name, "_test.go") || strings.Contains(name, ".test.") ||
			strings.Contains(name, ".spec.") || strings.HasPrefix(name, "test_") || strings.HasSuffix(name, "_test.py")
		if isTest {
			if raw, err := os.ReadFile(p); err == nil {
				b.Write(raw)
				b.WriteByte('\n')
			}
		}
		return nil
	})
	return b.String()
}

// loadTaskSnapshots nạp bảng ánh xạ bản sao lưu trước chỉnh sửa của một task từ sổ cái SQLite.
func loadTaskSnapshots(st *storage.Store, taskID string) map[string]storage.Snapshot {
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

// readSnapshotSource đọc nội dung cũ từ đường dẫn sao lưu của snapshot (nếu tệp tồn tại trước khi mở task).
func readSnapshotSource(snapMap map[string]storage.Snapshot, rel string) string {
	sn, ok := snapMap[strings.ToLower(rel)]
	if !ok || !sn.ExistedBefore || sn.BackupPath == "" {
		return ""
	}
	raw, err := os.ReadFile(sn.BackupPath)
	if err != nil {
		return ""
	}
	return string(raw)
}

// computeAddedOrChangedLines đánh dấu các số dòng mới thêm hoặc có thay đổi so với phiên bản trước khi sửa.
func computeAddedOrChangedLines(oldSrc, newSrc string) map[int]bool {
	newLines := strings.Split(strings.ReplaceAll(newSrc, "\r\n", "\n"), "\n")
	changed := make(map[int]bool, len(newLines))
	if oldSrc == "" {
		for i := range newLines {
			changed[i+1] = true
		}
		return changed
	}
	oldCounts := make(map[string]int)
	for _, l := range strings.Split(strings.ReplaceAll(oldSrc, "\r\n", "\n"), "\n") {
		oldCounts[l]++
	}
	for i, l := range newLines {
		if oldCounts[l] > 0 {
			oldCounts[l]--
			continue
		}
		changed[i+1] = true
	}
	return changed
}

// findFirstMatchLine tìm số dòng đầu tiên (bắt đầu từ 1) khớp với biểu thức chính quy cho báo cáo định vị lỗi.
func findFirstMatchLine(lines []string, re *regexp.Regexp) int {
	for i, l := range lines {
		if re.MatchString(l) {
			return i + 1
		}
	}
	return 1
}

// addFinding ghi thêm một phát hiện vi phạm chuẩn SEN-STD-SEC-001 vào báo cáo tổng hợp.
func addFinding(rep *SecurityReport, ruleID, file string, line int, msg string) {
	rep.Findings = append(rep.Findings, SecurityFinding{
		RuleID: ruleID, Severity: "REQUIRED", File: file, Line: line, Message: msg,
	})
}

// FormatReportMarkdown kết xuất báo cáo Markdown chuẩn SEN-STD-SEC-001 cho dòng lệnh và báo cáo bàn giao.
func FormatReportMarkdown(rep *SecurityReport) string {
	if rep == nil {
		return ""
	}
	status := "PASS"
	if !rep.Passed {
		status = "FAIL"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "### Security & Adversarial Audit (`%s v%s`) — **%s** (checked=%d, findings=%d)\n",
		StandardID, rep.Version, status, rep.CheckedFiles, len(rep.Findings))
	for _, f := range rep.Findings {
		fmt.Fprintf(&b, "- **[%s] FAIL** `%s:%d` — %s\n", f.RuleID, f.File, f.Line, f.Message)
	}
	return b.String()
}
