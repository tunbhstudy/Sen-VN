// Tệp checker_test.go kiểm thử bộ phân tích comment diff-aware SEN-STD-CODE-001 cho Go AST, TS/TSX/JS và Python.
package comment_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/developerfs0110/Sen-VN/internal/standards/comment"
	"github.com/developerfs0110/Sen-VN/internal/storage"
	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// writeSrcFile tạo tệp mã nguồn kiểm thử bên trong thư mục tạm.
func writeSrcFile(t *testing.T, root, rel, body string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestCommentAudit_GoAST_EnforcesHeaderDocSyncBlockAndAntiNoise kiểm chứng đầy đủ 5 điều khoản CMT-FILE/FUNC/SYNC/BLOCK/NOISE trên mã Go.
func TestCommentAudit_GoAST_EnforcesHeaderDocSyncBlockAndAntiNoise(t *testing.T) {
	root := t.TempDir()
	st, err := storage.Open(filepath.Join(root, ".sen", "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// 1. Tạo tệp ban đầu có hàm Calc(a int) với doc-comment hợp lệ rồi chụp snapshot T1.
	origGo := `// Tệp math.go cung cấp các phép tính nghiệp vụ lõi cho hệ thống.
package math

// Calc thực hiện tính tổng ban đầu cho tham số đầu vào a.
func Calc(a int) int {
	x := a + 1
	y := x * 2
	return y
}
`
	writeSrcFile(t, root, "math.go", origGo)
	if err := workspace.BeginTaskSnapshot(st, root, "T1", []string{"math.go", "bad.go"}); err != nil {
		t.Fatal(err)
	}

	// 2. Sửa chữ ký Calc(a, b int) nhưng KHÔNG cập nhật doc-comment -> vi phạm CMT-SYNC-01.
	modGo := `// Tệp math.go cung cấp các phép tính nghiệp vụ lõi cho hệ thống.
package math

// Calc thực hiện tính tổng ban đầu cho tham số đầu vào a.
func Calc(a, b int) int {
	x := a + b
	y := x * 2
	return y
}
`
	writeSrcFile(t, root, "math.go", modGo)

	// 3. Tạo tệp bad.go mới: thiếu header (CMT-FILE-01), hàm thiếu doc (CMT-FUNC-01), hàm echo tên (CMT-NOISE-01), hàm dài thiếu block comment (CMT-BLOCK-01).
	var longLines strings.Builder
	longLines.WriteString("package math\n\n")
	longLines.WriteString("func MissingDoc(x int) int {\n\ta := x + 1\n\tb := a + 2\n\treturn b\n}\n\n")
	longLines.WriteString("// handleLogin\nfunc handleLogin(u string) bool {\n\tif u == \"\" {\n\t\treturn false\n\t}\n\treturn true\n}\n\n")
	longLines.WriteString("// LongRoutine xử lý chuỗi bước phức tạp mà không có comment phân đoạn bên trong.\nfunc LongRoutine(n int) int {\n")
	for i := 0; i < 27; i++ {
		longLines.WriteString("\tn = n + 1\n")
	}
	longLines.WriteString("\treturn n\n}\n")
	writeSrcFile(t, root, "bad.go", longLines.String())

	rep, err := comment.AuditScopeFiles(st, root, "T1", []string{"math.go", "bad.go"})
	if err != nil {
		t.Fatalf("AuditScopeFiles error: %v", err)
	}
	if rep.Passed {
		t.Fatalf("expected violations in math.go and bad.go, got Passed=true")
	}
	rules := make(map[string]bool)
	for _, f := range rep.Findings {
		rules[f.RuleID] = true
	}
	for _, want := range []string{"CMT-SYNC-01", "CMT-FILE-01", "CMT-FUNC-01", "CMT-NOISE-01", "CMT-BLOCK-01"} {
		if !rules[want] {
			t.Errorf("expected rule %s triggered, got findings=%+v", want, rep.Findings)
		}
	}
}

// TestCommentAudit_DiffAware_IgnoresUntouchedLegacyFunctions xác minh hàm cũ không bị sửa trong cùng tệp không bao giờ bị phạt oan.
func TestCommentAudit_DiffAware_IgnoresUntouchedLegacyFunctions(t *testing.T) {
	root := t.TempDir()
	st, err := storage.Open(filepath.Join(root, ".sen", "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	legacy := `// Tệp legacy.go lưu trữ các hàm xử lý cũ cần duy trì tương thích ngược.
package legacy

func OldUndocumented(a int) int {
	b := a + 1
	c := b * 2
	return c
}
`
	writeSrcFile(t, root, "legacy.go", legacy)
	if err := workspace.BeginTaskSnapshot(st, root, "T2", []string{"legacy.go"}); err != nil {
		t.Fatal(err)
	}

	updated := legacy + `
// NewCleanHelper thực hiện chuẩn hóa giá trị nguyên dương cho tính năng mới.
func NewCleanHelper(v int) int {
	if v < 0 {
		return 0
	}
	return v
}
`
	writeSrcFile(t, root, "legacy.go", updated)

	rep, err := comment.AuditScopeFiles(st, root, "T2", []string{"legacy.go"})
	if err != nil {
		t.Fatalf("AuditScopeFiles error: %v", err)
	}
	if !rep.Passed {
		t.Fatalf("expected untouched OldUndocumented ignored and NewCleanHelper passing, got findings=%+v", rep.Findings)
	}
}

// TestCommentAudit_VietnameseUTF8AndDirectivesAndTSXPython kiểm chứng tiếng Việt UTF-8, CRLF, directive 'use client' / //go:build, Python docstring và miễn CMT-BLOCK-01 cho file test.
func TestCommentAudit_VietnameseUTF8AndDirectivesAndTSXPython(t *testing.T) {
	root := t.TempDir()
	st, err := storage.Open(filepath.Join(root, ".sen", "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	scope := []string{"page.tsx", "worker.py", "build_flag.go", "sample_test.go"}
	if err := workspace.BeginTaskSnapshot(st, root, "T3", scope); err != nil {
		t.Fatal(err)
	}

	writeSrcFile(t, root, "page.tsx", "'use client';\r\n// Tệp page.tsx hiển thị màn hình tra cứu sản phẩm chính hãng.\r\n\r\n// SearchCard hiển thị biểu mẫu tìm kiếm và kết quả tra cứu tức thời.\r\nexport function SearchCard(query: string) {\r\n  const clean = query.trim();\r\n  if (!clean) return null;\r\n  return clean;\r\n}\r\n")
	writeSrcFile(t, root, "worker.py", "#!/usr/bin/env python3\n# Tệp worker.py xử lý đồng bộ dữ liệu nền định kỳ.\n\ndef sync_items(items):\n    \"\"\"Đồng bộ danh sách sản phẩm hợp lệ vào bộ đệm cục bộ.\"\"\"\n    out = []\n    for x in items:\n        out.append(x)\n    return out\n")
	writeSrcFile(t, root, "build_flag.go", "//go:build !sentest\n\n// Tệp build_flag.go cấu hình hành vi production mặc định.\npackage app\n\n// InitRuntime khởi tạo cấu hình vận hành mặc định cho môi trường production.\nfunc InitRuntime() string {\n\tmode := \"prod\"\n\treturn mode\n}\n")

	// File *_test.go dài > 25 dòng nhưng được miễn CMT-BLOCK-01, chỉ cần file header + function doc-comment.
	var testGo strings.Builder
	testGo.WriteString("// Tệp sample_test.go kiểm thử bảng đầu vào cho hàm chuẩn hóa.\npackage app\n\nimport \"testing\"\n\n// TestLongTable kiểm tra nhiều trường hợp biên trong cùng một hàm kiểm thử.\nfunc TestLongTable(t *testing.T) {\n\tsum := 0\n")
	for i := 0; i < 28; i++ {
		testGo.WriteString("\tsum += 1\n")
	}
	testGo.WriteString("\tif sum == 0 { t.Fatal(\"bad\") }\n}\n")
	writeSrcFile(t, root, "sample_test.go", testGo.String())

	rep, err := comment.AuditScopeFiles(st, root, "T3", scope)
	if err != nil {
		t.Fatalf("AuditScopeFiles error: %v", err)
	}
	if !rep.Passed {
		t.Fatalf("expected UTF-8 TSX/Python/build-tag/test-file fixtures to PASS, got findings=%+v", rep.Findings)
	}
}

// TestCommentAudit_SkipsGeneratedFilesAndFallsBackAfterGC xác minh bỏ qua tệp sinh tự động và AuditVerifiedTasks vượt qua sau khi chạy --gc nếu có evidence comment_audit=PASS.
func TestCommentAudit_SkipsGeneratedFilesAndFallsBackAfterGC(t *testing.T) {
	root := t.TempDir()
	st, err := storage.Open(filepath.Join(root, ".sen", "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	writeSrcFile(t, root, "types.pb.go", "package gen\nfunc UnCommentedGen() int {\n\ta := 1\n\tb := 2\n\treturn a + b\n}\n")
	writeSrcFile(t, root, "next-env.d.ts", "/// <reference types=\"next\" />\n")
	writeSrcFile(t, root, "app.go", "// Tệp app.go khởi chạy dịch vụ chính của ứng dụng.\npackage app\n\n// Run thực thi vòng lặp xử lý chính của ứng dụng.\nfunc Run() int {\n\tstatus := 0\n\treturn status\n}\n")

	if err := st.CreateTask(storage.Task{
		ID: "T-GC", ReqIDs: []string{"R1"}, Title: "gc test", Kind: "FEATURE", RiskAuto: "SMALL",
		ScopeFiles: []string{"types.pb.go", "next-env.d.ts", "app.go"}, Status: "VERIFIED", ExecState: "VERIFIED", Verdict: "PASS",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AppendEvidence("T-GC", "go test ./...", "TEST", 1, 0, "PASS\n[comment_audit=PASS]"); err != nil {
		t.Fatal(err)
	}

	// Không có snapshot (giả lập đã chạy sen status --gc) -> AuditVerifiedTasks vẫn kiểm header & vượt qua nhờ evidence comment_audit=PASS.
	rep, err := comment.AuditVerifiedTasks(st, root)
	if err != nil {
		t.Fatalf("AuditVerifiedTasks error: %v", err)
	}
	if !rep.Passed {
		t.Fatalf("expected generated files skipped and GC fallback passing, got findings=%+v", rep.Findings)
	}
}
