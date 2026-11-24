// Tệp checker.go cài đặt bộ quét tĩnh xác định cho 17 điều khoản SEN-STD-SEO-001 (Next.js App/Pages, Vite/React/Vue/Svelte và HTML tĩnh).
package seo

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// SEOFinding biểu diễn một vi phạm hoặc cảnh báo SEO gắn kèm mã quy tắc, mức độ, đường dẫn và số dòng.
type SEOFinding struct {
	RuleID   string `json:"rule_id"`
	Severity string `json:"severity"`
	File     string `json:"file"`
	Line     int    `json:"line,omitempty"`
	Message  string `json:"message"`
}

// SEOReport tổng hợp kết quả kiểm định chuẩn SEN-STD-SEO-001 của dự án Web.
type SEOReport struct {
	Version       string       `json:"version"`
	Passed        bool         `json:"passed"`
	CheckedFiles  int          `json:"checked_files"`
	RequiredFails []SEOFinding `json:"required_fails"`
	Warnings      []SEOFinding `json:"warnings"`
}

var (
	reHTMLTagLang       = regexp.MustCompile(`(?i)<html\b[^>]*\blang\s*=\s*["'{]\s*([a-zA-Z]{2,3}(?:-[a-zA-Z0-9]{2,8})*)\s*["'}]`)
	reHTMLTitle         = regexp.MustCompile(`(?is)<title\b[^>]*>(.*?)</title>`)
	reMetaDesc          = regexp.MustCompile(`(?is)<meta\b[^>]*\bname\s*=\s*["']description["'][^>]*\bcontent\s*=\s*["']([^"']*)["']|<meta\b[^>]*\bcontent\s*=\s*["']([^"']*)["'][^>]*\bname\s*=\s*["']description["']`)
	reTSTitleField      = regexp.MustCompile(`(?m)\btitle\s*:\s*(?:\{[^}]*\bdefault\s*:\s*)?["'\x60]([^"'\x60]+)["'\x60]`)
	reTSDescField       = regexp.MustCompile(`(?m)\bdescription\s*:\s*["'\x60]([^"'\x60]+)["'\x60]`)
	reCanonical         = regexp.MustCompile(`(?i)rel\s*=\s*["']canonical["']|\bcanonical\s*:|\bmetadataBase\s*:`)
	reOpenGraph         = regexp.MustCompile(`(?i)\bopenGraph\s*:|property\s*=\s*["']og:(?:title|description|image)["']`)
	reTwitterCard       = regexp.MustCompile(`(?i)\btwitter\s*:|name\s*=\s*["']twitter:card["']`)
	reViewportMeta      = regexp.MustCompile(`(?i)name\s*=\s*["']viewport["']|\bexport\s+(?:const|function)\s+viewport\b`)
	reH1Open            = regexp.MustCompile(`(?i)<h1\b`)
	reHeadingTag        = regexp.MustCompile(`(?i)<h([1-6])\b`)
	reImgTag            = regexp.MustCompile(`(?is)<(?:img|Image)\b[^>]*>`)
	reAltAttr           = regexp.MustCompile(`(?is)\balt\s*=\s*(?:"([^"]*)"|'([^']*)'|\{([^}]*)\})`)
	reDecorativeImg     = regexp.MustCompile(`(?i)aria-hidden\s*=\s*["'{]\s*true\s*["'}]|role\s*=\s*["']presentation["']`)
	reImgDimsOrNext     = regexp.MustCompile(`(?i)\bwidth\s*=|\bfill\b|\bloading\s*=\s*["']lazy["']`)
	reExternalScript    = regexp.MustCompile(`(?is)<script\b[^>]*\bsrc\s*=\s*["']https?://[^"']+["'][^>]*>`)
	reScriptAsyncDefer  = regexp.MustCompile(`(?i)\b(?:async|defer)\b`)
	reJsonLDScriptTag   = regexp.MustCompile(`(?is)<script\b[^>]*type\s*=\s*["']application/ld\+json["'][^>]*>(.*?)</script>`)
	reJsonLDInline      = regexp.MustCompile(`(?i)application/ld\+json`)
	reSchemaOrgContext  = regexp.MustCompile(`(?i)schema\.org`)
	reSchemaOrgType     = regexp.MustCompile(`(?i)"@type"|'@type'`)
	reDisallowRoot      = regexp.MustCompile(`(?im)^\s*Disallow\s*:\s*/\s*$`)
	reLandmarkTag       = regexp.MustCompile(`(?i)<(?:main|header|footer|nav|article)\b`)
	reFontOptimize      = regexp.MustCompile(`(?i)next/font|font-display\s*:\s*swap|display=swap`)
	reDynamicMetaExport = regexp.MustCompile(`\bgenerateMetadata\b`)
)

// ignoredSEODirs liệt kê các thư mục build/phụ thuộc cần bỏ qua khi quét dự án Web.
var ignoredSEODirs = map[string]bool{
	".git": true, ".sen": true, ".next": true, ".nuxt": true, ".svelte-kit": true,
	"node_modules": true, "dist": true, "build": true, "coverage": true, "vendor": true,
}

// placeholderTitles liệt kê các tiêu đề mẫu mặc định chưa thay đổi cần bị từ chối ở SEO-META-02.
var placeholderTitles = map[string]bool{
	"create next app": true,
	"vite + react":    true,
	"vite + react + ts": true,
	"react app":       true,
	"untitled":        true,
	"document":        true,
	"tbd":             true,
	"todo":            true,
	"coming soon":     true,
}

// AuditProject quét tĩnh dự án Web theo bộ tiêu chuẩn SEN-STD-SEO-001 (quét theo scopeFiles trong sen verify hoặc toàn dự án trong sen done).
func AuditProject(root string, scopeFiles []string, fullProject bool) (*SEOReport, error) {
	rep := &SEOReport{
		Version: BundledLatestVersion,
		Passed:  true,
	}
	if strings.TrimSpace(root) == "" {
		return rep, nil
	}

	allFiles, err := collectWebProjectFiles(root)
	if err != nil {
		return nil, err
	}
	if len(allFiles) == 0 {
		return rep, nil
	}

	// Xác định danh sách tệp nguồn cần kiểm tra chi tiết (toàn dự án khi fullProject=true hoặc chỉ tệp nằm trong scopeFiles).
	targetFiles := allFiles
	if !fullProject && len(scopeFiles) > 0 {
		scopeSet := make(map[string]bool, len(scopeFiles))
		for _, sf := range scopeFiles {
			scopeSet[strings.ToLower(filepath.ToSlash(filepath.Clean(sf)))] = true
		}
		var filtered []string
		for _, f := range allFiles {
			if scopeSet[strings.ToLower(f)] {
				filtered = append(filtered, f)
			}
		}
		targetFiles = filtered
	}
	rep.CheckedFiles = len(targetFiles)

	isNextApp := detectNextAppRouter(root, allFiles)
	// Kiểm tra các yêu cầu cấp dự án khi quét toàn dự án (sen done) hoặc khi tác vụ chạm vào tệp layout/SEO gốc.
	if fullProject || touchesProjectLevelSEO(targetFiles) {
		auditProjectLevelTechnicalAndMetadata(root, allFiles, isNextApp, rep)
	}
	// Kiểm tra chi tiết ngữ nghĩa HTML, ảnh alt, JSON-LD và hiệu năng trên từng tệp trang/component đích.
	for _, rel := range targetFiles {
		if isWebMarkupOrComponent(rel) {
			auditWebSourceFile(root, rel, rep)
		}
	}

	rep.Passed = len(rep.RequiredFails) == 0
	return rep, nil
}

// collectWebProjectFiles thu thập toàn bộ tệp web/cấu hình liên quan trong dự án (bỏ qua node_modules/.next/dist).
func collectWebProjectFiles(root string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		nameLower := strings.ToLower(d.Name())
		if d.IsDir() {
			if p != root && ignoredSEODirs[nameLower] {
				return filepath.SkipDir
			}
			return nil
		}
		rel, rErr := filepath.Rel(root, p)
		if rErr != nil {
			return nil
		}
		slash := filepath.ToSlash(rel)
		ext := strings.ToLower(filepath.Ext(nameLower))
		switch ext {
		case ".html", ".htm", ".tsx", ".jsx", ".ts", ".js", ".mjs", ".vue", ".svelte", ".xml", ".txt", ".json", ".webmanifest", ".css":
			files = append(files, slash)
		}
		return nil
	})
	sort.Strings(files)
	return files, err
}

// detectNextAppRouter nhận diện dự án sử dụng Next.js App Router (có next.config.* và thư mục app/layout.*).
func detectNextAppRouter(root string, allFiles []string) bool {
	hasNextCfg := false
	hasAppLayout := false
	for _, f := range allFiles {
		lower := strings.ToLower(f)
		base := filepath.Base(lower)
		if strings.HasPrefix(base, "next.config.") {
			hasNextCfg = true
		}
		if lower == "app/layout.tsx" || lower == "app/layout.jsx" || lower == "src/app/layout.tsx" || lower == "src/app/layout.jsx" {
			hasAppLayout = true
		}
	}
	return hasNextCfg || hasAppLayout
}

// touchesProjectLevelSEO kiểm tra phạm vi task có đụng tệp layout, index.html, robots, sitemap hoặc manifest hay không.
func touchesProjectLevelSEO(files []string) bool {
	for _, f := range files {
		base := strings.ToLower(filepath.Base(f))
		switch base {
		case "layout.tsx", "layout.jsx", "index.html", "robots.txt", "robots.ts", "robots.js",
			"sitemap.xml", "sitemap.ts", "sitemap.js", "manifest.ts", "manifest.json", "not-found.tsx":
			return true
		}
	}
	return false
}

// isWebMarkupOrComponent xác định tệp có chứa thẻ giao diện HTML/JSX/Vue/Svelte để kiểm tra semantic & alt.
func isWebMarkupOrComponent(rel string) bool {
	lower := strings.ToLower(rel)
	if strings.Contains(lower, ".test.") || strings.Contains(lower, ".spec.") {
		return false
	}
	ext := filepath.Ext(lower)
	return ext == ".html" || ext == ".htm" || ext == ".tsx" || ext == ".jsx" || ext == ".vue" || ext == ".svelte"
}

// auditProjectLevelTechnicalAndMetadata đánh giá nhóm SEO-TECH-01..04, SEO-META-01..05, SEO-SCHEMA-01 và SEO-PERF-03 trên toàn dự án.
func auditProjectLevelTechnicalAndMetadata(root string, allFiles []string, isNextApp bool, rep *SEOReport) {
	var (
		robotsPath, sitemapPath, manifestPath, notFoundPath string
		hasLang, hasCanonical, hasOG, hasTwitter, hasVP     bool
		hasTitle, hasDesc, hasSchema, hasMainH1             bool
		hasLandmarks, hasFontOpt                            bool
		foundBadTitle, foundBadDesc, foundInvalidJSONLD     bool
		titleFile, descFile, jsonLDFile                     string
		titleText, descText                                 string
	)

	// Bước 1: Quét hiện diện tệp kỹ thuật crawlability và đọc nội dung toàn bộ tệp markup/layout.
	for _, rel := range allFiles {
		lower := strings.ToLower(rel)
		base := filepath.Base(lower)
		if base == "robots.txt" || base == "robots.ts" || base == "robots.js" {
			robotsPath = rel
		}
		if base == "sitemap.xml" || base == "sitemap.ts" || base == "sitemap.js" || strings.HasPrefix(base, "next-sitemap.config.") {
			sitemapPath = rel
		}
		if base == "manifest.ts" || base == "manifest.js" || base == "manifest.json" || base == "site.webmanifest" {
			manifestPath = rel
		}
		if base == "not-found.tsx" || base == "not-found.jsx" || base == "404.tsx" || base == "404.jsx" || base == "404.html" {
			notFoundPath = rel
		}

		raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			continue
		}
		content := string(raw)

		if reFontOptimize.MatchString(content) {
			hasFontOpt = true
		}
		if !isWebMarkupOrComponent(rel) && base != "metadata.ts" && base != "seo.ts" {
			continue
		}
		if reHTMLTagLang.MatchString(content) {
			hasLang = true
		}
		if reCanonical.MatchString(content) {
			hasCanonical = true
		}
		if reOpenGraph.MatchString(content) {
			hasOG = true
		}
		if reTwitterCard.MatchString(content) {
			hasTwitter = true
		}
		if reViewportMeta.MatchString(content) {
			hasVP = true
		}
		if reLandmarkTag.MatchString(content) {
			hasLandmarks = true
		}
		if isMainPageCandidate(lower) && reH1Open.MatchString(content) {
			hasMainH1 = true
		}

		// Trích xuất title và description (hỗ trợ cả HTML tĩnh và Next.js export const metadata / generateMetadata).
		if tVal, ok := extractTitleValue(content); ok {
			hasTitle = true
			if titleText == "" || isEntryMetadataFile(lower) {
				titleText = tVal
				titleFile = rel
			}
		} else if reDynamicMetaExport.MatchString(content) {
			hasTitle = true
			hasDesc = true
		}
		if dVal, ok := extractDescriptionValue(content); ok {
			hasDesc = true
			if descText == "" || isEntryMetadataFile(lower) {
				descText = dVal
				descFile = rel
			}
		}

		// Kiểm tra JSON-LD structured data (cả thẻ <script type="application/ld+json"> tĩnh và JSX component).
		if reJsonLDInline.MatchString(content) {
			if matches := reJsonLDScriptTag.FindAllStringSubmatch(content, -1); len(matches) > 0 {
				for _, m := range matches {
					body := strings.TrimSpace(m[1])
					if body != "" && !strings.Contains(body, "dangerouslySetInnerHTML") && !strings.Contains(body, "JSON.stringify") {
						var parsed map[string]any
						if jErr := json.Unmarshal([]byte(body), &parsed); jErr != nil {
							foundInvalidJSONLD = true
							jsonLDFile = rel
						} else if reSchemaOrgContext.MatchString(body) && reSchemaOrgType.MatchString(body) {
							hasSchema = true
						}
					} else if reSchemaOrgContext.MatchString(content) && reSchemaOrgType.MatchString(content) {
						hasSchema = true
					}
				}
			} else if reSchemaOrgContext.MatchString(content) && reSchemaOrgType.MatchString(content) {
				hasSchema = true
			}
		}
	}

	// Bước 2: Đánh giá nhóm SEO-TECH-01..04.
	if robotsPath == "" {
		addRequiredFail(rep, "SEO-TECH-01", ".", 0, "missing robots.txt or robots.ts/robots.js")
	} else if raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(robotsPath))); err == nil {
		txt := string(raw)
		if reDisallowRoot.MatchString(txt) && !strings.Contains(strings.ToLower(txt), "env") {
			addRequiredFail(rep, "SEO-TECH-01", robotsPath, 1, "robots file blocks entire site with unguarded 'Disallow: /'")
		}
	}
	if sitemapPath == "" {
		addRequiredFail(rep, "SEO-TECH-02", ".", 0, "missing sitemap.xml, sitemap.ts/js, or next-sitemap config")
	}
	if !hasCanonical {
		addRequiredFail(rep, "SEO-TECH-03", ".", 0, "missing canonical URL (`rel=\"canonical\"`, `alternates.canonical`, or `metadataBase`)")
	}
	if notFoundPath == "" || manifestPath == "" {
		addRequiredFail(rep, "SEO-TECH-04", ".", 0, fmt.Sprintf("missing custom 404/not-found (%q) or web manifest (%q)", notFoundPath, manifestPath))
	}

	// Bước 3: Đánh giá nhóm SEO-META-01..05.
	if !hasLang {
		addRequiredFail(rep, "SEO-META-01", ".", 0, "missing valid `<html lang=\"...\">` BCP-47 language attribute")
	}
	if !hasTitle {
		addRequiredFail(rep, "SEO-META-02", ".", 0, "missing page/layout title metadata")
	} else if titleText != "" {
		normTitle := strings.ToLower(strings.TrimSpace(titleText))
		tLen := utf8.RuneCountInString(strings.TrimSpace(titleText))
		if placeholderTitles[normTitle] || tLen < 10 {
			foundBadTitle = true
			addRequiredFail(rep, "SEO-META-02", titleFile, 1, fmt.Sprintf("title %q is placeholder or too short (<10 chars)", titleText))
		} else if tLen > 65 {
			addWarning(rep, "SEO-META-02", titleFile, 1, fmt.Sprintf("title length %d exceeds recommended 65 chars", tLen))
		}
	}
	if !hasDesc {
		addRequiredFail(rep, "SEO-META-03", ".", 0, "missing meta description")
	} else if descText != "" {
		normDesc := strings.ToLower(strings.TrimSpace(descText))
		dLen := utf8.RuneCountInString(strings.TrimSpace(descText))
		if placeholderTitles[normDesc] || dLen < 50 {
			foundBadDesc = true
			addRequiredFail(rep, "SEO-META-03", descFile, 1, fmt.Sprintf("meta description %q is placeholder or too short (<50 chars)", descText))
		} else if dLen > 160 {
			addWarning(rep, "SEO-META-03", descFile, 1, fmt.Sprintf("meta description length %d exceeds recommended 160 chars", dLen))
		}
	}
	_ = foundBadTitle
	_ = foundBadDesc
	if !hasOG || !hasTwitter {
		addRequiredFail(rep, "SEO-META-04", ".", 0, "missing OpenGraph (`openGraph`/`og:*`) or Twitter Card metadata")
	}
	if !hasVP && !isNextApp {
		addRequiredFail(rep, "SEO-META-05", ".", 0, "missing responsive `<meta name=\"viewport\">` tag")
	}

	// Bước 4: Đánh giá H1 trang chủ, JSON-LD, Landmarks và Font CWV.
	if !hasMainH1 {
		addRequiredFail(rep, "SEO-SEM-01", ".", 0, "primary landing page (index.html or page.tsx) missing `<h1>` heading")
	}
	if foundInvalidJSONLD {
		addRequiredFail(rep, "SEO-SCHEMA-01", jsonLDFile, 1, "invalid JSON syntax inside `<script type=\"application/ld+json\">`")
	} else if !hasSchema {
		addRequiredFail(rep, "SEO-SCHEMA-01", ".", 0, "missing JSON-LD structured data (`application/ld+json` with schema.org `@context` and `@type`)")
	}
	if !hasLandmarks {
		addWarning(rep, "SEO-SEM-04", ".", 0, "no semantic HTML landmarks (`<main>`, `<header>`, `<footer>`, `<nav>`) detected")
	}
	if !hasFontOpt {
		addWarning(rep, "SEO-PERF-03", ".", 0, "no `next/font` or `font-display: swap` optimization detected")
	}
}

// auditWebSourceFile kiểm tra từng tệp trang/component về số lượng H1, thứ tự heading, thuộc tính alt ảnh và script ngoài.
func auditWebSourceFile(root, rel string, rep *SEOReport) {
	raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		return
	}
	content := string(raw)

	// SEO-SEM-01: Tối đa 1 thẻ <h1> cứng trên cùng một tệp trang/component.
	if h1s := reH1Open.FindAllStringIndex(content, -1); len(h1s) > 1 {
		line := lineNumberAt(content, h1s[1][0])
		addRequiredFail(rep, "SEO-SEM-01", rel, line, fmt.Sprintf("found %d literal `<h1>` tags in same template (max 1 per page)", len(h1s)))
	}

	// SEO-SEM-02 (RECOMMENDED): Cảnh báo nếu thứ tự thẻ heading nhảy cóc (ví dụ h1 -> h3 không qua h2).
	prevLevel := 0
	for _, m := range reHeadingTag.FindAllStringSubmatchIndex(content, -1) {
		lvl := int(content[m[2]] - '0')
		if prevLevel > 0 && lvl > prevLevel+1 {
			addWarning(rep, "SEO-SEM-02", rel, lineNumberAt(content, m[0]), fmt.Sprintf("heading skips level from <h%d> to <h%d>", prevLevel, lvl))
			break
		}
		prevLevel = lvl
	}

	// SEO-SEM-03 & SEO-PERF-01: Mọi thẻ <img>/<Image> phải có alt có nghĩa (trừ ảnh trang trí aria-hidden) và nên khai báo kích thước/lazy.
	for _, idx := range reImgTag.FindAllStringIndex(content, -1) {
		tag := content[idx[0]:idx[1]]
		line := lineNumberAt(content, idx[0])
		isDecor := reDecorativeImg.MatchString(tag)
		altMatch := reAltAttr.FindStringSubmatch(tag)
		hasAlt := false
		if len(altMatch) == 4 {
			val := strings.TrimSpace(altMatch[1] + altMatch[2] + altMatch[3])
			if val != "" {
				hasAlt = true
			}
		}
		if !hasAlt && !isDecor {
			addRequiredFail(rep, "SEO-SEM-03", rel, line, "image element missing meaningful non-empty `alt` attribute (or `aria-hidden=\"true\"` if decorative)")
		}
		if strings.HasPrefix(strings.ToLower(tag), "<img") && !reImgDimsOrNext.MatchString(tag) {
			addWarning(rep, "SEO-PERF-01", rel, line, "raw `<img>` missing explicit `width`/`height` or `loading=\"lazy\"` (CLS/CWV risk)")
		}
	}

	// SEO-PERF-02 (RECOMMENDED): Cảnh báo script ngoài thiếu async/defer.
	for _, idx := range reExternalScript.FindAllStringIndex(content, -1) {
		tag := content[idx[0]:idx[1]]
		if !reScriptAsyncDefer.MatchString(tag) {
			addWarning(rep, "SEO-PERF-02", rel, lineNumberAt(content, idx[0]), "external `<script src=...>` missing `async` or `defer` attribute")
		}
	}
}

// extractTitleValue trích xuất chuỗi tiêu đề từ thẻ HTML <title> hoặc thuộc tính title trong metadata TypeScript.
func extractTitleValue(content string) (string, bool) {
	if m := reHTMLTitle.FindStringSubmatch(content); len(m) == 2 {
		return strings.TrimSpace(m[1]), true
	}
	if m := reTSTitleField.FindStringSubmatch(content); len(m) == 2 {
		return strings.TrimSpace(m[1]), true
	}
	return "", false
}

// extractDescriptionValue trích xuất chuỗi mô tả từ thẻ <meta name="description"> hoặc trường description trong metadata TypeScript.
func extractDescriptionValue(content string) (string, bool) {
	if m := reMetaDesc.FindStringSubmatch(content); len(m) == 3 {
		v := strings.TrimSpace(m[1])
		if v == "" {
			v = strings.TrimSpace(m[2])
		}
		return v, true
	}
	if m := reTSDescField.FindStringSubmatch(content); len(m) == 2 {
		return strings.TrimSpace(m[1]), true
	}
	return "", false
}

// isEntryMetadataFile nhận diện tệp layout gốc hoặc index.html chứa metadata ưu tiên của dự án.
func isEntryMetadataFile(lower string) bool {
	base := filepath.Base(lower)
	return base == "layout.tsx" || base == "layout.jsx" || base == "index.html"
}

// isMainPageCandidate nhận diện tệp trang đích chính của ứng dụng Web để kiểm tra yêu cầu có ít nhất một thẻ H1.
func isMainPageCandidate(lower string) bool {
	base := filepath.Base(lower)
	return base == "index.html" || lower == "src/app/page.tsx" || lower == "app/page.tsx" ||
		lower == "src/app/page.jsx" || lower == "app/page.jsx" ||
		lower == "pages/index.tsx" || lower == "src/pages/index.tsx" || base == "app.tsx" || base == "app.vue"
}

// lineNumberAt tính số dòng (bắt đầu từ 1) tương ứng với vị trí byte offset trong nội dung văn bản.
func lineNumberAt(content string, offset int) int {
	if offset <= 0 || offset > len(content) {
		return 1
	}
	return strings.Count(content[:offset], "\n") + 1
}

// addRequiredFail ghi nhận một lỗi SEO mức REQUIRED vào báo cáo kết quả.
func addRequiredFail(rep *SEOReport, ruleID, file string, line int, msg string) {
	rep.RequiredFails = append(rep.RequiredFails, SEOFinding{
		RuleID: ruleID, Severity: "REQUIRED", File: file, Line: line, Message: msg,
	})
}

// addWarning ghi nhận một cảnh báo SEO mức RECOMMENDED vào báo cáo kết quả.
func addWarning(rep *SEOReport, ruleID, file string, line int, msg string) {
	rep.Warnings = append(rep.Warnings, SEOFinding{
		RuleID: ruleID, Severity: "RECOMMENDED", File: file, Line: line, Message: msg,
	})
}

// FormatReportMarkdown định dạng bảng báo cáo SEO chuẩn SEN-STD-SEO-001 để hiển thị CLI và chèn vào delivery-report.md.
func FormatReportMarkdown(rep *SEOReport) string {
	if rep == nil {
		return ""
	}
	status := "PASS"
	if !rep.Passed {
		status = "FAIL"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "### Web SEO Audit (`%s v%s`) — **%s** (checked=%d, fails=%d, warnings=%d)\n",
		StandardID, rep.Version, status, rep.CheckedFiles, len(rep.RequiredFails), len(rep.Warnings))
	for _, f := range rep.RequiredFails {
		fmt.Fprintf(&b, "- **[%s] FAIL** `%s:%d` — %s\n", f.RuleID, f.File, f.Line, f.Message)
	}
	for _, w := range rep.Warnings {
		fmt.Fprintf(&b, "- **[%s] WARN** `%s:%d` — %s\n", w.RuleID, w.File, w.Line, w.Message)
	}
	return b.String()
}
