// Tệp script_checker.go cài đặt bộ quét cấu trúc nhẹ cho mã nguồn TypeScript, JavaScript, TSX/JSX và Python.
package comment

import (
	"regexp"
	"strings"
)

var (
	reTSFuncDecl  = regexp.MustCompile(`^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(([^)]*)\)`)
	reTSArrowDecl = regexp.MustCompile(`^\s*(?:export\s+)?(?:const|let)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=]+)?=\s*(?:async\s+)?\(([^)]*)\)\s*(?::[^=]+)?=>\s*\{`)
	reTSClassDecl = regexp.MustCompile(`^\s*(?:export\s+)?(?:default\s+)?class\s+([A-Za-z_$][A-Za-z0-9_$]*)`)
	rePyDefDecl   = regexp.MustCompile(`^(\s*)(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)`)
	rePyClassDecl = regexp.MustCompile(`^(\s*)class\s+([A-Za-z_][A-Za-z0-9_]*)`)
	// Các mẫu khai báo hàm/lớp cho Rust (.rs), C# (.cs), Java (.java) và Dart/Flutter (.dart).
	reRustFnDecl    = regexp.MustCompile(`^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\(([^)]*)\)`)
	reCLikeMethDecl = regexp.MustCompile(`^\s*(?:public|private|protected|internal|static|final|virtual|override|async|sealed|abstract|\s)+[A-Za-z0-9_<>\[\]?.,\s]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*(?:async\s*)?\{`)
	reCLikeTypeDecl = regexp.MustCompile(`^\s*(?:pub(?:\([^)]*\))?\s+|public\s+|private\s+|protected\s+|internal\s+|abstract\s+|final\s+|sealed\s+)*(?:class|struct|interface|enum|trait)\s+([A-Za-z_][A-Za-z0-9_]*)`)
)

// analyzeCLikeSource quét header đầu tệp và các khai báo hàm/phương thức/kiểu dùng ngoặc nhọn cho Rust, C#, Java và Dart.
func analyzeCLikeSource(src string) *analyzedFile {
	lines := normalizeLines(src)
	out := &analyzedFile{}

	// Bước 1: Đọc header đầu tệp (chấp nhận //, ///, //! hoặc /* ... */).
	idx := 0
	for idx < len(lines) && strings.TrimSpace(lines[idx]) == "" {
		idx++
	}
	out.HeaderText, out.HeaderLine = readLeadingSlashComment(lines, idx)

	// Bước 2: Quét các khai báo hàm/lớp theo cân bằng ngoặc nhọn và thu thập doc-comment liền trước.
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		tr := strings.TrimSpace(line)
		if strings.HasPrefix(tr, "//") || strings.HasPrefix(tr, "/*") || strings.HasPrefix(tr, "*") {
			continue
		}
		var name, sig string
		if m := reRustFnDecl.FindStringSubmatch(line); len(m) == 3 {
			name, sig = m[1], "("+strings.TrimSpace(m[2])+")"
		} else if m := reCLikeTypeDecl.FindStringSubmatch(line); len(m) == 2 {
			name, sig = m[1], "type"
		} else if m := reCLikeMethDecl.FindStringSubmatch(line); len(m) == 3 {
			if m[1] == "if" || m[1] == "for" || m[1] == "while" || m[1] == "switch" || m[1] == "catch" {
				continue
			}
			name, sig = m[1], "("+strings.TrimSpace(m[2])+")"
		} else {
			continue
		}
		endIdx := findBraceBlockEnd(lines, i)
		docText, docStart, docEnd := readPrecedingSlashComment(lines, i-1)
		bodySlice := ""
		if endIdx > i {
			bodySlice = strings.Join(lines[i+1:endIdx], "\n")
		}
		var innerComments []string
		for k := i + 1; k < endIdx && k < len(lines); k++ {
			kt := strings.TrimSpace(lines[k])
			if strings.HasPrefix(kt, "//") || strings.HasPrefix(kt, "/*") {
				innerComments = append(innerComments, stripCommentDelimiters(kt))
			}
		}
		out.Funcs = append(out.Funcs, analyzedFunc{
			Key:              name,
			Name:             name,
			Signature:        sig,
			StartLine:        i + 1,
			EndLine:          endIdx + 1,
			BodyNonBlank:     countNonBlankCodeLines(bodySlice, "//"),
			MaxNesting:       estimateBraceNesting(bodySlice),
			HasComplexOps:    containsComplexConstructs(bodySlice),
			DocText:          docText,
			DocStartLine:     docStart,
			DocEndLine:       docEnd,
			InternalComments: innerComments,
		})
	}
	return out
}

// analyzeTSJSSource quét header đầu tệp và các khai báo function/arrow component/class trong tệp TS/TSX/JS/JSX.
func analyzeTSJSSource(src string) *analyzedFile {
	lines := normalizeLines(src)
	out := &analyzedFile{}

	// 1. Đọc header đầu tệp sau các chỉ thị 'use client', 'use server', 'use strict' hoặc shebang.
	idx := 0
	for idx < len(lines) {
		tr := strings.TrimSpace(lines[idx])
		if tr == "" || strings.HasPrefix(tr, "#!") ||
			tr == "'use client';" || tr == `"use client";` || tr == "'use client'" || tr == `"use client"` ||
			tr == "'use server';" || tr == `"use server";` || tr == "'use strict';" || tr == `"use strict";` {
			idx++
			continue
		}
		break
	}
	out.HeaderText, out.HeaderLine = readLeadingSlashComment(lines, idx)

	// 2. Quét từng hàm/arrow component theo độ cân bằng dấu ngoặc nhọn `{ ... }`.
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		var name, sig string
		if m := reTSFuncDecl.FindStringSubmatch(line); len(m) == 3 {
			name, sig = m[1], "("+strings.TrimSpace(m[2])+")"
		} else if m := reTSArrowDecl.FindStringSubmatch(line); len(m) == 3 {
			name, sig = m[1], "("+strings.TrimSpace(m[2])+")"
		} else if m := reTSClassDecl.FindStringSubmatch(line); len(m) == 2 {
			name, sig = m[1], "class"
		} else {
			continue
		}

		endIdx := findBraceBlockEnd(lines, i)
		docText, docStart, docEnd := readPrecedingSlashComment(lines, i-1)
		bodySlice := ""
		if endIdx > i {
			bodySlice = strings.Join(lines[i+1:endIdx], "\n")
		}
		var innerComments []string
		for k := i + 1; k < endIdx && k < len(lines); k++ {
			tr := strings.TrimSpace(lines[k])
			if strings.HasPrefix(tr, "//") || strings.HasPrefix(tr, "/*") {
				innerComments = append(innerComments, stripCommentDelimiters(tr))
			}
		}
		out.Funcs = append(out.Funcs, analyzedFunc{
			Key:              name,
			Name:             name,
			Signature:        sig,
			StartLine:        i + 1,
			EndLine:          endIdx + 1,
			BodyNonBlank:     countNonBlankCodeLines(bodySlice, "//"),
			MaxNesting:       estimateBraceNesting(bodySlice),
			HasComplexOps:    containsComplexConstructs(bodySlice),
			DocText:          docText,
			DocStartLine:     docStart,
			DocEndLine:       docEnd,
			InternalComments: innerComments,
		})
	}
	return out
}

// analyzePythonSource quét header đầu tệp, hàm def/class và docstring/comment trong tệp Python.
func analyzePythonSource(src string) *analyzedFile {
	lines := normalizeLines(src)
	out := &analyzedFile{}

	// 1. Đọc header đầu tệp sau shebang #!/... hoặc khai báo encoding.
	idx := 0
	for idx < len(lines) {
		tr := strings.TrimSpace(lines[idx])
		if tr == "" || strings.HasPrefix(tr, "#!") || strings.Contains(tr, "coding:") || strings.Contains(tr, "coding=") {
			idx++
			continue
		}
		break
	}
	out.HeaderText, out.HeaderLine = readLeadingHashOrDocstring(lines, idx)

	// 2. Quét từng hàm def/class dựa trên mức thụt lề (indentation).
	for i := 0; i < len(lines); i++ {
		var indentStr, name, sig string
		if m := rePyDefDecl.FindStringSubmatch(lines[i]); len(m) == 4 {
			indentStr, name, sig = m[1], m[2], "("+strings.TrimSpace(m[3])+")"
		} else if m := rePyClassDecl.FindStringSubmatch(lines[i]); len(m) == 3 {
			indentStr, name, sig = m[1], m[2], "class"
		} else {
			continue
		}

		baseIndent := len(indentStr)
		endIdx := i
		for k := i + 1; k < len(lines); k++ {
			tr := strings.TrimSpace(lines[k])
			if tr == "" {
				continue
			}
			curIndent := len(lines[k]) - len(strings.TrimLeft(lines[k], " \t"))
			if curIndent <= baseIndent {
				break
			}
			endIdx = k
		}

		// Ưu tiên Python docstring """...""" ở đầu thân hàm, dự phòng comment `#` ngay phía trên khai báo.
		docText, docStart, docEnd := readPythonBodyDocstring(lines, i+1, endIdx)
		if docText == "" {
			docText, docStart, docEnd = readPrecedingHashComment(lines, i-1)
		}

		bodySlice := ""
		if endIdx > i {
			bodySlice = strings.Join(lines[i+1:endIdx+1], "\n")
		}
		var innerComments []string
		for k := i + 1; k <= endIdx && k < len(lines); k++ {
			tr := strings.TrimSpace(lines[k])
			if strings.HasPrefix(tr, "#") {
				innerComments = append(innerComments, stripCommentDelimiters(tr))
			}
		}
		out.Funcs = append(out.Funcs, analyzedFunc{
			Key:              name,
			Name:             name,
			Signature:        sig,
			StartLine:        i + 1,
			EndLine:          endIdx + 1,
			BodyNonBlank:     countNonBlankCodeLines(bodySlice, "#"),
			MaxNesting:       estimateIndentNesting(lines, i+1, endIdx, baseIndent),
			HasComplexOps:    containsComplexConstructs(bodySlice),
			DocText:          docText,
			DocStartLine:     docStart,
			DocEndLine:       docEnd,
			InternalComments: innerComments,
		})
	}
	return out
}

// readLeadingSlashComment đọc khối comment // hoặc /* ... */ tại vị trí đầu tệp TS/JS.
func readLeadingSlashComment(lines []string, start int) (string, int) {
	if start >= len(lines) {
		return "", 0
	}
	tr := strings.TrimSpace(lines[start])
	if strings.HasPrefix(tr, "//") {
		var parts []string
		for i := start; i < len(lines); i++ {
			l := strings.TrimSpace(lines[i])
			if !strings.HasPrefix(l, "//") {
				break
			}
			parts = append(parts, stripCommentDelimiters(l))
		}
		return strings.TrimSpace(strings.Join(parts, " ")), start + 1
	}
	if strings.HasPrefix(tr, "/*") {
		var parts []string
		for i := start; i < len(lines); i++ {
			l := strings.TrimSpace(lines[i])
			parts = append(parts, stripCommentDelimiters(l))
			if strings.Contains(l, "*/") {
				break
			}
		}
		return strings.TrimSpace(strings.Join(parts, " ")), start + 1
	}
	return "", 0
}

// readPrecedingSlashComment đọc khối comment // hoặc /** ... */ đứng liền kề phía trên dòng khai báo hàm TS/JS.
func readPrecedingSlashComment(lines []string, idx int) (string, int, int) {
	for idx >= 0 && strings.TrimSpace(lines[idx]) == "" {
		return "", 0, 0
	}
	if idx < 0 {
		return "", 0, 0
	}
	tr := strings.TrimSpace(lines[idx])
	if strings.HasPrefix(tr, "//") {
		endLine := idx + 1
		start := idx
		for start > 0 && strings.HasPrefix(strings.TrimSpace(lines[start-1]), "//") {
			start--
		}
		var parts []string
		for i := start; i <= idx; i++ {
			parts = append(parts, stripCommentDelimiters(lines[i]))
		}
		return strings.TrimSpace(strings.Join(parts, " ")), start + 1, endLine
	}
	if strings.HasSuffix(tr, "*/") {
		endLine := idx + 1
		start := idx
		for start >= 0 && !strings.Contains(lines[start], "/*") {
			start--
		}
		if start < 0 {
			return "", 0, 0
		}
		var parts []string
		for i := start; i <= idx; i++ {
			parts = append(parts, stripCommentDelimiters(lines[i]))
		}
		return strings.TrimSpace(strings.Join(parts, " ")), start + 1, endLine
	}
	return "", 0, 0
}

// readLeadingHashOrDocstring đọc comment # hoặc module docstring """...""" ở đầu tệp Python.
func readLeadingHashOrDocstring(lines []string, start int) (string, int) {
	if start >= len(lines) {
		return "", 0
	}
	tr := strings.TrimSpace(lines[start])
	if strings.HasPrefix(tr, "#") {
		var parts []string
		for i := start; i < len(lines); i++ {
			l := strings.TrimSpace(lines[i])
			if !strings.HasPrefix(l, "#") {
				break
			}
			parts = append(parts, stripCommentDelimiters(l))
		}
		return strings.TrimSpace(strings.Join(parts, " ")), start + 1
	}
	if doc, sLine, _ := readPythonBodyDocstring(lines, start, len(lines)-1); doc != "" {
		return doc, sLine
	}
	return "", 0
}

// readPrecedingHashComment đọc khối comment `#` đứng liền kề phía trên khai báo def/class Python.
func readPrecedingHashComment(lines []string, idx int) (string, int, int) {
	if idx < 0 || !strings.HasPrefix(strings.TrimSpace(lines[idx]), "#") {
		return "", 0, 0
	}
	endLine := idx + 1
	start := idx
	for start > 0 && strings.HasPrefix(strings.TrimSpace(lines[start-1]), "#") {
		start--
	}
	var parts []string
	for i := start; i <= idx; i++ {
		parts = append(parts, stripCommentDelimiters(lines[i]))
	}
	return strings.TrimSpace(strings.Join(parts, " ")), start + 1, endLine
}

// readPythonBodyDocstring đọc chuỗi docstring """...""" hoặc '''...''' ở dòng đầu tiên của khối Python.
func readPythonBodyDocstring(lines []string, start, end int) (string, int, int) {
	i := start
	for i <= end && i < len(lines) && strings.TrimSpace(lines[i]) == "" {
		i++
	}
	if i > end || i >= len(lines) {
		return "", 0, 0
	}
	tr := strings.TrimSpace(lines[i])
	quote := ""
	if strings.HasPrefix(tr, `"""`) {
		quote = `"""`
	} else if strings.HasPrefix(tr, `'''`) {
		quote = `'''`
	} else {
		return "", 0, 0
	}
	rest := strings.TrimPrefix(tr, quote)
	if endIdx := strings.Index(rest, quote); endIdx >= 0 {
		return strings.TrimSpace(rest[:endIdx]), i + 1, i + 1
	}
	var parts []string
	if strings.TrimSpace(rest) != "" {
		parts = append(parts, strings.TrimSpace(rest))
	}
	for k := i + 1; k <= end && k < len(lines); k++ {
		l := strings.TrimSpace(lines[k])
		if pos := strings.Index(l, quote); pos >= 0 {
			if pos > 0 {
				parts = append(parts, strings.TrimSpace(l[:pos]))
			}
			return strings.TrimSpace(strings.Join(parts, " ")), i + 1, k + 1
		}
		if l != "" {
			parts = append(parts, l)
		}
	}
	return "", 0, 0
}

// findBraceBlockEnd tìm chỉ số dòng kết thúc khối `{ ... }` bắt đầu từ dòng khai báo startIdx.
func findBraceBlockEnd(lines []string, startIdx int) int {
	depth := 0
	seenOpen := false
	for i := startIdx; i < len(lines); i++ {
		for _, ch := range lines[i] {
			if ch == '{' {
				depth++
				seenOpen = true
			} else if ch == '}' {
				depth--
				if seenOpen && depth <= 0 {
					return i
				}
			}
		}
	}
	return len(lines) - 1
}

// estimateBraceNesting ước lượng độ sâu lồng ngoặc nhọn tối đa trong phần thân hàm TS/JS.
func estimateBraceNesting(body string) int {
	depth, maxD := 0, 0
	for _, ch := range body {
		if ch == '{' {
			depth++
			if depth > maxD {
				maxD = depth
			}
		} else if ch == '}' && depth > 0 {
			depth--
		}
	}
	return maxD
}

// estimateIndentNesting ước lượng số cấp thụt lề lồng nhau bên trong thân hàm Python (mỗi 4 khoảng trắng tính 1 cấp).
func estimateIndentNesting(lines []string, start, end, baseIndent int) int {
	maxLevel := 0
	for k := start; k <= end && k < len(lines); k++ {
		tr := strings.TrimSpace(lines[k])
		if tr == "" || strings.HasPrefix(tr, "#") {
			continue
		}
		ind := len(lines[k]) - len(strings.TrimLeft(lines[k], " \t"))
		delta := ind - baseIndent
		if delta > 0 {
			lvl := delta / 4
			if lvl > maxLevel {
				maxLevel = lvl
			}
		}
	}
	return maxLevel
}
