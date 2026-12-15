// Tệp eol_drift_test.go kiểm thử 3 bản sửa ma sát v1.8.0: bỏ qua khác biệt CRLF/LF, nhận tệp đã đổi trong phạm vi --files và không báo nhầm "deleted" cho tệp thuộc thư mục bị loại trừ.
package workspace_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/developerfs0110/Sen-VN/internal/storage"
	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// openEOLTestStore tạo sổ cái tạm và chụp __BASELINE__ cho thư mục dự án thử nghiệm.
func openEOLTestStore(t *testing.T, root string) *storage.Store {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(root, ".sen"), 0o755); err != nil {
		t.Fatal(err)
	}
	st, err := storage.Open(filepath.Join(root, ".sen", "state.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := workspace.CaptureBaseline(st, root); err != nil {
		t.Fatalf("capture baseline: %v", err)
	}
	return st
}

// TestIntegrityIgnoresLineEndingOnlyChanges: git core.autocrlf đổi LF->CRLF không bị coi là sửa trái phép, nhưng đổi nội dung thật vẫn bị chặn.
func TestIntegrityIgnoresLineEndingOnlyChanges(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "app/main.go", []byte("package main\n\nfunc main() {}\n"))
	st := openEOLTestStore(t, root)

	writeTestFile(t, root, "app/main.go", []byte("package main\r\n\r\nfunc main() {}\r\n"))
	if err := workspace.CheckIntegrity(st, root, "", nil); err != nil {
		t.Fatalf("CRLF-only change must not be an integrity violation, got: %v", err)
	}

	writeTestFile(t, root, "app/main.go", []byte("package main\r\n\r\nfunc main() { panic(1) }\r\n"))
	if err := workspace.CheckIntegrity(st, root, "", nil); err == nil || !strings.Contains(err.Error(), "out-of-scope file modified") {
		t.Fatalf("real content change must still be flagged, got: %v", err)
	}
}

// TestBeginRejectsDriftWithActionableFixAndAcceptsCRLFRestore: sửa trước sen begin vẫn bị chặn (giữ bảo đảm undo) kèm hướng dẫn khắc phục; khôi phục qua git (CRLF) thì begin thành công.
func TestBeginRejectsDriftWithActionableFixAndAcceptsCRLFRestore(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "src/a.go", []byte("package src\n"))
	st := openEOLTestStore(t, root)

	writeTestFile(t, root, "src/a.go", []byte("package src\n\nvar X = 1\n"))
	err := workspace.BeginTaskSnapshotWithFlags(st, root, "T-DRIFT", []string{"src/a.go"}, false, false)
	if err == nil || !strings.Contains(err.Error(), "git checkout --") {
		t.Fatalf("pre-begin drift must be rejected with an actionable fix hint, got: %v", err)
	}

	// Mô phỏng `git checkout -- src/a.go` trên Windows (core.autocrlf=true trả về CRLF).
	writeTestFile(t, root, "src/a.go", []byte("package src\r\n"))
	if err := workspace.BeginTaskSnapshotWithFlags(st, root, "T-RESTORED", []string{"src/a.go"}, false, false); err != nil {
		t.Fatalf("CRLF-restored file must allow begin, got: %v", err)
	}
}

// TestAdvanceBaselineSkipsExcludedDirsAndNoFalseDelete: tệp trong thư mục bị loại trừ (bin/, .wrangler/) không vào mốc nền và không bị báo "deleted".
func TestAdvanceBaselineSkipsExcludedDirsAndNoFalseDelete(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "main.go", []byte("package main\n"))
	st := openEOLTestStore(t, root)

	writeTestFile(t, root, "bin/sen", []byte("#!/bin/sh\n"))
	writeTestFile(t, root, ".wrangler/cache/account.json", []byte("{}\n"))
	if err := workspace.AdvanceBaseline(st, root, []string{"bin/sen"}); err != nil {
		t.Fatalf("advance baseline: %v", err)
	}
	if err := workspace.CheckIntegrity(st, root, "", nil); err != nil {
		t.Fatalf("excluded dirs must never produce integrity violations, got: %v", err)
	}
	if !workspace.IsScanExcludedPath(root, ".wrangler/cache/account.json") || workspace.IsScanExcludedPath(root, "src/app.go") {
		t.Fatalf("IsScanExcludedPath classification mismatch")
	}
}
