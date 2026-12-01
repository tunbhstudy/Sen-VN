// Tệp web_guard.go cài đặt chuẩn SEC-WEB-GUARD-01 kiểm tra lớp chống dò source phía trình duyệt (miễn localhost/mobile) và lớp build-time obfuscation + mã hóa payload cho mọi dự án web.
package security

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

var (
	reWebContextMenu  = regexp.MustCompile(`(?i)(?:contextmenu[^\n]*preventDefault|oncontextmenu\s*=|addEventListener\(\s*["']contextmenu["'])`)
	reWebShortcutF12  = regexp.MustCompile(`(?i)(?:["']F12["']|keyCode\s*===?\s*123)`)
	reWebShortcutMod  = regexp.MustCompile(`(?i)(?:ctrlKey|metaKey)`)
	reWebDebuggerTrap = regexp.MustCompile(`\bdebugger\b`)
	reWebDevToolsDet  = regexp.MustCompile(`(?i)(?:outerWidth|innerWidth|outerHeight|innerHeight|performance\.now\s*\(|Date\.now\s*\()`)
	reWebDOMLock      = regexp.MustCompile(`(?i)(?:document\.body|documentElement|innerHTML|textContent|style\.display|classList|location\.replace|location\.href)`)
	reWebLocalBypass  = regexp.MustCompile(`(?i)(?:localhost|127\.0\.0\.1|\[::1\]|NODE_ENV|import\.meta\.env\.DEV)`)
	reWebConsoleTrap  = regexp.MustCompile(`(?i)Object\.defineProperty\s*\(`)
	reWebMobileBypass = regexp.MustCompile(`(?i)(?:Mobi|Android|iPhone|iPad|iPod|maxTouchPoints|ontouchstart|pointer\s*:\s*coarse)`)
	reWebObfuscator   = regexp.MustCompile(`(?i)javascript-obfuscator`)
	reWebObfRC4       = regexp.MustCompile(`(?i)rc4`)
	reWebObfCFG       = regexp.MustCompile(`(?i)controlFlowFlattening\s*:\s*true`)
	reWebObfSelfDef   = regexp.MustCompile(`(?i)selfDefending\s*:\s*true`)
	reWebObfDbgProt   = regexp.MustCompile(`(?i)debugProtection\s*:\s*true`)
	reWebBodyPayload  = regexp.MustCompile(`(?i)(?:atob\s*\(|TextDecoder|fromCharCode|toString\(\s*["']base64["']\s*\)|decrypt|__BODY_PAYLOAD__|__PAYLOAD__)`)
)

// isWebFrontendFile nhận diện các tệp giao diện web sản xuất (HTML/JS/TS/Vue/Svelte) để kiểm định chuẩn SEC-WEB-GUARD-01.
func isWebFrontendFile(rel string) bool {
	lower := strings.ToLower(filepath.ToSlash(rel))
	base := filepath.Base(lower)
	for dir := range ignoredSecDirs {
		if strings.HasPrefix(lower, dir+"/") || strings.Contains(lower, "/"+dir+"/") {
			return false
		}
	}
	if strings.Contains(base, ".test.") || strings.Contains(base, ".spec.") ||
		strings.HasSuffix(base, "_test.go") || strings.HasSuffix(base, ".d.ts") {
		return false
	}
	switch filepath.Ext(base) {
	case ".html", ".htm", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte":
		return true
	default:
		return false
	}
}

// stripNonCodeComments dùng máy trạng thái ký tự loại bỏ toàn bộ chú thích //, /* ... */ và <!-- ... --> (kể cả đa dòng và cuối dòng) mà vẫn bảo toàn chuỗi trích dẫn.
func stripNonCodeComments(content string) string {
	s := strings.ReplaceAll(content, "\r\n", "\n")
	var b strings.Builder
	b.Grow(len(s))
	n := len(s)
	var quote byte
	// Duyệt từng ký tự để bỏ qua phần chú thích nhưng giữ nguyên chuỗi ký tự hợp lệ trong mã thực thi.
	for i := 0; i < n; i++ {
		if quote != 0 {
			b.WriteByte(s[i])
			if s[i] == '\\' && i+1 < n {
				i++
				b.WriteByte(s[i])
				continue
			}
			if s[i] == quote {
				quote = 0
			}
			continue
		}
		if s[i] == '\'' || s[i] == '"' || s[i] == '`' {
			quote = s[i]
			b.WriteByte(s[i])
			continue
		}
		// Bỏ qua chú thích một dòng (//), chú thích khối (/* ... */) và chú thích HTML (<!-- ... -->).
		if s[i] == '/' && i+1 < n && s[i+1] == '/' {
			for i < n && s[i] != '\n' {
				i++
			}
			if i < n {
				b.WriteByte('\n')
			}
			continue
		}
		if s[i] == '/' && i+1 < n && s[i+1] == '*' {
			i += 2
			for i+1 < n && !(s[i] == '*' && s[i+1] == '/') {
				i++
			}
			i++
			continue
		}
		if s[i] == '<' && i+3 < n && s[i:i+4] == "<!--" {
			i += 4
			for i+2 < n && s[i:i+3] != "-->" {
				i++
			}
			i += 2
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// AuditWebSourceGuard kiểm tra dự án web đã cài đủ 4 lớp chống dò source (chuột phải, F12/phím tắt, bẫy debugger + khóa DOM khi mở DevTools, miễn localhost) chưa.
func AuditWebSourceGuard(root string) (*SecurityReport, error) {
	rep := &SecurityReport{Version: BundledLatestVersion, Passed: true}
	if strings.TrimSpace(root) == "" {
		return rep, nil
	}
	// Bước 1: Thu thập toàn bộ tệp mã nguồn frontend trong dự án web (bỏ qua thư mục build/node_modules và tệp test).
	var webFiles []string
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
		if isWebFrontendFile(slash) {
			webFiles = append(webFiles, slash)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(webFiles)
	if len(webFiles) == 0 {
		return rep, nil
	}

	// Bước 2: Quét mã thực thi (đã loại bỏ dòng comment) trên toàn bộ tệp frontend để đối chiếu đủ 6 lớp SEC-WEB-GUARD-01.
	var hasCtx, hasF12, hasMod, hasDbg, hasDet, hasLock, hasLocal bool
	var hasConsoleTrap, hasMobileBypass bool
	var hasObf, hasRC4, hasCFG, hasSelfDef, hasDbgProt, hasBodyPayload bool
	for _, rel := range webFiles {
		raw, rErr := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if rErr != nil {
			continue
		}
		rep.CheckedFiles++
		code := stripNonCodeComments(string(raw))
		if reWebContextMenu.MatchString(code) {
			hasCtx = true
		}
		if reWebShortcutF12.MatchString(code) {
			hasF12 = true
		}
		if reWebShortcutMod.MatchString(code) {
			hasMod = true
		}
		if reWebDebuggerTrap.MatchString(code) {
			hasDbg = true
		}
		if reWebDevToolsDet.MatchString(code) {
			hasDet = true
		}
		if reWebDOMLock.MatchString(code) {
			hasLock = true
		}
		if reWebLocalBypass.MatchString(code) {
			hasLocal = true
		}
		if reWebConsoleTrap.MatchString(code) {
			hasConsoleTrap = true
		}
		if reWebMobileBypass.MatchString(code) {
			hasMobileBypass = true
		}
		if reWebObfuscator.MatchString(code) {
			hasObf = true
		}
		if reWebObfRC4.MatchString(code) {
			hasRC4 = true
		}
		if reWebObfCFG.MatchString(code) {
			hasCFG = true
		}
		if reWebObfSelfDef.MatchString(code) {
			hasSelfDef = true
		}
		if reWebObfDbgProt.MatchString(code) {
			hasDbgProt = true
		}
		if reWebBodyPayload.MatchString(code) {
			hasBodyPayload = true
		}
	}
	// Kiểm tra cấu hình javascript-obfuscator trong package.json ở gốc dự án nếu có.
	if pkgRaw, pErr := os.ReadFile(filepath.Join(root, "package.json")); pErr == nil {
		if reWebObfuscator.Match(pkgRaw) {
			hasObf = true
		}
	}

	// Bước 3: Tổng hợp các lớp còn thiếu và xuất lỗi SEC-WEB-GUARD-01 kèm hướng dẫn bổ sung rõ ràng.
	var missing []string
	if !hasCtx {
		missing = append(missing, "chặn chuột phải (contextmenu preventDefault)")
	}
	if !(hasF12 && hasMod) {
		missing = append(missing, "chặn phím tắt soi mã (F12 + Ctrl/Cmd+Shift+I/J/C/U)")
	}
	if !(hasDbg && hasDet && hasLock) {
		missing = append(missing, "bẫy debugger + phát hiện DevTools và khóa/che nội dung DOM")
	}
	if !(hasConsoleTrap && hasMobileBypass) {
		missing = append(missing, "bẫy Console getter (Object.defineProperty trong <head>) kèm miễn trừ mobile")
	}
	if !hasLocal {
		missing = append(missing, "miễn trừ trên localhost/127.0.0.1 để dev mở F12 debug")
	}
	if !(hasObf && hasRC4 && hasCFG && hasSelfDef && hasDbgProt && hasBodyPayload) {
		missing = append(missing, "build-time obfuscation (javascript-obfuscator: RC4, controlFlowFlattening, selfDefending, debugProtection) và mã hóa payload render <body>")
	}
	if len(missing) > 0 {
		addFinding(rep, "SEC-WEB-GUARD-01", webFiles[0], 1,
			"dự án web thiếu lớp chống dò/làm rối source ("+strings.Join(missing, "; ")+") — bổ sung build-time obfuscation (src/ -> dist/) + Console getter trap trong <head> (miễn localhost và mobile)")
	}
	rep.Passed = len(rep.Findings) == 0
	return rep, nil
}
