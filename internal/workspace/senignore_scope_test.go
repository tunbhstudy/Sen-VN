// Tệp senignore_scope_test.go kiểm thử đối kháng: .senignore viết thêm sau mốc nền không được che tệp đã có trong baseline (sửa hay xóa ngoài phạm vi vẫn bị bắt).
package workspace_test

import (
	"strings"
	"testing"

	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// TestSenIgnoreCannotHideOutOfScopeChange: agent sửa src/a.go rồi tạo .senignore che chính nó và src/a.go thì CheckIntegrity vẫn phải báo lỗi.
func TestSenIgnoreCannotHideOutOfScopeChange(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "src/a.go", []byte("package src\n"))
	st := openEOLTestStore(t, root)

	writeTestFile(t, root, "src/a.go", []byte("package src\n\nvar Backdoor = 1\n"))
	writeTestFile(t, root, ".senignore", []byte(".senignore\nsrc/a.go\n"))
	err := workspace.CheckIntegrity(st, root, "", nil)
	if err == nil || !strings.Contains(err.Error(), "src/a.go") {
		t.Fatalf("a .senignore written after the baseline must not hide an out-of-scope change, got: %v", err)
	}

	// Mẫu dạng thư mục cũng không che được tệp đã có trong mốc nền.
	writeTestFile(t, root, ".senignore", []byte(".senignore\nsrc/\n"))
	if err := workspace.CheckIntegrity(st, root, "", nil); err == nil {
		t.Fatalf("a directory pattern in .senignore must not hide a baseline file either")
	}
}

// TestBuiltinExcludedPathIgnoresSenIgnore xác minh bộ phân loại cố định chỉ dựa vào danh sách của Sen, không đọc .senignore.
func TestBuiltinExcludedPathIgnoresSenIgnore(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, ".senignore", []byte("src/a.go\n"))
	if !workspace.IsScanExcludedPath(root, "src/a.go") {
		t.Fatalf("scanner should still honour .senignore for new files")
	}
	if workspace.IsBuiltinExcludedPath("src/a.go") {
		t.Fatalf("builtin exclusion must not depend on .senignore")
	}
	for _, p := range []string{".wrangler/cache/x.json", "node_modules/a/index.js", "tool.exe", ".claude/settings.local.json"} {
		if !workspace.IsBuiltinExcludedPath(p) {
			t.Fatalf("expected builtin exclusion for %s", p)
		}
	}
}
