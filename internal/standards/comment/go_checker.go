// Tệp go_checker.go sử dụng go/parser và go/ast phân tích chính xác header tệp, chữ ký hàm, doc-comment và độ phức tạp mã nguồn Go.
package comment

import (
	"bytes"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"strings"
)

// analyzedFunc lưu siêu dữ liệu cấu trúc của một hàm/phương thức/component trích xuất từ tệp mã nguồn.
type analyzedFunc struct {
	Key              string
	Name             string
	Signature        string
	StartLine        int
	EndLine          int
	BodyNonBlank     int
	MaxNesting       int
	HasComplexOps    bool
	DocText          string
	DocStartLine     int
	DocEndLine       int
	InternalComments []string
}

// analyzedFile lưu kết quả phân tích header đầu tệp và danh sách các hàm/component bên trong một tệp mã nguồn.
type analyzedFile struct {
	HeaderText string
	HeaderLine int
	Funcs      []analyzedFunc
}

// analyzeGoSource phân tích tệp mã Go bằng go/parser để lấy chính xác file header, từng FuncDecl, chữ ký và comment nội bộ.
func analyzeGoSource(filename, src string) (*analyzedFile, error) {
	fset := token.NewFileSet()
	norm := strings.ReplaceAll(strings.ReplaceAll(src, "\r\n", "\n"), "\r", "\n")
	f, err := parser.ParseFile(fset, filename, norm, parser.ParseComments)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(norm, "\n")
	out := &analyzedFile{}

	// 1. Trích xuất header comment nằm trước khai báo `package` (bỏ qua chỉ thị //go:build và // +build).
	pkgLine := fset.Position(f.Package).Line
	var headerParts []string
	headerLine := 0
	for _, cg := range f.Comments {
		cgEnd := fset.Position(cg.End()).Line
		if cgEnd >= pkgLine {
			break
		}
		var kept []string
		for _, c := range cg.List {
			txt := strings.TrimSpace(c.Text)
			if strings.HasPrefix(txt, "//go:build") || strings.HasPrefix(txt, "// +build") {
				continue
			}
			kept = append(kept, stripCommentDelimiters(txt))
		}
		if len(kept) > 0 {
			if headerLine == 0 {
				headerLine = fset.Position(cg.Pos()).Line
			}
			headerParts = append(headerParts, strings.Join(kept, " "))
		}
	}
	out.HeaderText = strings.TrimSpace(strings.Join(headerParts, " "))
	out.HeaderLine = headerLine

	// 2. Duyệt từng hàm/phương thức (FuncDecl) trong cây AST để lấy chữ ký, doc-comment và comment thân hàm.
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		startLine := fset.Position(fn.Pos()).Line
		endLine := fset.Position(fn.End()).Line
		bodyStart := fset.Position(fn.Body.Lbrace).Line
		bodyEnd := fset.Position(fn.Body.Rbrace).Line

		key := fn.Name.Name
		if fn.Recv != nil && len(fn.Recv.List) > 0 {
			key = formatNodeCompact(fset, fn.Recv.List[0].Type) + "." + fn.Name.Name
		}
		sig := formatNodeCompact(fset, fn.Type)

		docText := ""
		docStart, docEnd := 0, 0
		if fn.Doc != nil {
			docText = strings.TrimSpace(fn.Doc.Text())
			docStart = fset.Position(fn.Doc.Pos()).Line
			docEnd = fset.Position(fn.Doc.End()).Line
		}

		// Gom toàn bộ comment nằm bên trong thân hàm để kiểm tra CMT-BLOCK-01.
		var innerComments []string
		for _, cg := range f.Comments {
			cStart := fset.Position(cg.Pos()).Line
			cEnd := fset.Position(cg.End()).Line
			if cStart > bodyStart && cEnd < bodyEnd {
				innerComments = append(innerComments, strings.TrimSpace(cg.Text()))
			}
		}

		bodyCode := sliceLines(lines, bodyStart, bodyEnd)
		out.Funcs = append(out.Funcs, analyzedFunc{
			Key:              key,
			Name:             fn.Name.Name,
			Signature:        sig,
			StartLine:        startLine,
			EndLine:          endLine,
			BodyNonBlank:     countNonBlankCodeLines(bodyCode, "//"),
			MaxNesting:       computeGoBodyNesting(fn.Body),
			HasComplexOps:    containsComplexConstructs(bodyCode),
			DocText:          docText,
			DocStartLine:     docStart,
			DocEndLine:       docEnd,
			InternalComments: innerComments,
		})
	}
	return out, nil
}

// formatNodeCompact kết xuất biểu diễn chuẩn của một nút AST (kiểu tham số/trả về) để so sánh thay đổi chữ ký hàm.
func formatNodeCompact(fset *token.FileSet, node any) string {
	var buf bytes.Buffer
	if err := format.Node(&buf, fset, node); err != nil {
		return ""
	}
	return strings.Join(strings.Fields(buf.String()), " ")
}

// computeGoBodyNesting đo độ sâu lồng khối điều khiển tối đa (if/for/range/switch/select) bên trong thân hàm Go (không cộng dồn chuỗi else-if ngang cấp).
func computeGoBodyNesting(body *ast.BlockStmt) int {
	maxDepth := 0
	var walk func(n ast.Node, depth int)
	walk = func(n ast.Node, depth int) {
		if n == nil {
			return
		}
		// Tăng độ sâu khi bước vào khối điều khiển mới, nhưng giữ nguyên depth cho nhánh else-if ngang hàng.
		nextDepth := depth
		var elseIfChild *ast.IfStmt
		switch stmt := n.(type) {
		case *ast.IfStmt:
			nextDepth++
			if nextDepth > maxDepth {
				maxDepth = nextDepth
			}
			if nestedIf, ok := stmt.Else.(*ast.IfStmt); ok {
				elseIfChild = nestedIf
			}
		case *ast.ForStmt, *ast.RangeStmt, *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.SelectStmt:
			nextDepth++
			if nextDepth > maxDepth {
				maxDepth = nextDepth
			}
		}
		ast.Inspect(n, func(child ast.Node) bool {
			if child == nil || child == n {
				return true
			}
			if elseIfChild != nil && child == elseIfChild {
				walk(child, depth)
				return false
			}
			switch child.(type) {
			case *ast.IfStmt, *ast.ForStmt, *ast.RangeStmt, *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.SelectStmt:
				walk(child, nextDepth)
				return false
			}
			return true
		})
	}
	walk(body, 0)
	return maxDepth
}
