// Tệp v14_allow_edit_tests_test.go kiểm thử cơ chế mở khóa sửa tệp test cũ có xác nhận người dùng (--allow-edit-tests) và giữ bất biến tư liệu gốc.
package senmvp_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestV14_AllowEditTestsLifecycleAndRawMediaImmutability xác minh toàn bộ vòng đời --allow-edit-tests: force_ask, phạm vi hẹp, undo nguyên vẹn, verify tái khóa và chặn raw media.
func TestV14_AllowEditTestsLifecycleAndRawMediaImmutability(t *testing.T) {
	dir := t.TempDir()
	writeRepoFile(t, dir, "go.mod", "module testunlock\n\ngo 1.24\n")
	writeRepoFile(t, dir, "calc.go", "// Tệp calc.go cung cấp hàm cộng cơ bản.\npackage testunlock\n\n// Add trả về tổng hai số nguyên.\nfunc Add(a, b int) int { return a + b }\n")
	origTest := "// Tệp calc_test.go kiểm thử hàm Add.\npackage testunlock\n\nimport \"testing\"\n\n// TestAdd xác minh kết quả cộng ban đầu.\nfunc TestAdd(t *testing.T) {\n\tif Add(1, 2) != 3 {\n\t\tt.Fatal(\"bad\")\n\t}\n}\n"
	writeRepoFile(t, dir, "calc_test.go", origTest)
	writeRepoFile(t, dir, "other_test.go", "// Tệp other_test.go kiểm thử độc lập.\npackage testunlock\n\nimport \"testing\"\n\n// TestOther giữ nguyên trạng thái khóa.\nfunc TestOther(t *testing.T) {}\n")
	writeRepoFile(t, dir, "raw/clip.mp4", "raw-video-bytes-001")

	mustSenOK(t, dir, "init", "--mode", "personal")
	mustSenOK(t, dir, "intake", "--quote", "Cap nhat bo test cu", "--req", "Migrate legacy test assertions")

	// 1. Không có --allow-edit-tests -> sen begin phải chặn sửa tệp test cũ.
	if out, code := runSen(t, dir, "", nil, "begin", "T-LOCKED", "--reqs", "R1", "--files", "calc_test.go"); code == 0 || !strings.Contains(out, "--allow-edit-tests") {
		t.Fatalf("expected locked pre-existing test blocked without --allow-edit-tests, got code=%d:\n%s", code, out)
	}

	// 2. PreToolUse trên lệnh sen begin --allow-edit-tests phải trả về force_ask để người dùng bấm xác nhận.
	_, cmdResp := invokeHookJSON(t, dir, "PreToolUse", map[string]any{
		"hookEventName": "PreToolUse", "cwd": dir,
		"toolCall": map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": "sen begin T-MIG --reqs R1 --files calc_test.go --allow-edit-tests"}},
	})
	if cmdResp["decision"] != "force_ask" {
		t.Fatalf("expected --allow-edit-tests gated by force_ask, got: %+v", cmdResp)
	}

	// 3. Tư liệu gốc raw/clip.mp4 vẫn bị khóa bất biến kể cả khi truyền --allow-edit-tests.
	if out, code := runSen(t, dir, "", nil, "begin", "T-RAW", "--reqs", "R1", "--files", "raw/clip.mp4", "--allow-edit-tests"); code == 0 || !strings.Contains(out, "immutable") {
		t.Fatalf("expected raw media remain immutable even with --allow-edit-tests, got code=%d:\n%s", code, out)
	}

	// 4. Mở task hợp lệ với --allow-edit-tests -> PreToolUse cho phép sửa calc_test.go trong phạm vi nhưng vẫn chặn other_test.go ngoài phạm vi.
	mustSenOK(t, dir, "begin", "T-MIG-UNDO", "--reqs", "R1", "--files", "calc_test.go", "--allow-edit-tests")
	_, allowResp := invokeHookJSON(t, dir, "PreToolUse", map[string]any{
		"hookEventName": "PreToolUse", "cwd": dir,
		"toolCall": map[string]any{"name": "edit_file", "args": map[string]any{"Path": filepath.Join(dir, "calc_test.go")}},
	})
	if allowResp["decision"] != "allow" {
		t.Fatalf("expected scoped pre-existing test allowed under --allow-edit-tests, got: %+v", allowResp)
	}
	_, denyOtherResp := invokeHookJSON(t, dir, "PreToolUse", map[string]any{
		"hookEventName": "PreToolUse", "cwd": dir,
		"toolCall": map[string]any{"name": "edit_file", "args": map[string]any{"Path": filepath.Join(dir, "other_test.go")}},
	})
	if denyOtherResp["decision"] != "deny" {
		t.Fatalf("expected unscoped pre-existing test still denied, got: %+v", denyOtherResp)
	}

	// 5. Sửa calc_test.go rồi chạy sen undo -> phải khôi phục nguyên vẹn từng byte bản gốc.
	updatedTest := "// Tệp calc_test.go kiểm thử hàm Add bản cập nhật v1.4.\npackage testunlock\n\nimport \"testing\"\n\n// TestAdd xác minh hai trường hợp cộng.\nfunc TestAdd(t *testing.T) {\n\tif Add(1, 2) != 3 || Add(2, 3) != 5 {\n\t\tt.Fatal(\"bad\")\n\t}\n}\n"
	writeRepoFile(t, dir, "calc_test.go", updatedTest)
	mustSenOK(t, dir, "undo", "T-MIG-UNDO")
	restoredBytes, err := os.ReadFile(filepath.Join(dir, "calc_test.go"))
	if err != nil {
		t.Fatalf("read restored calc_test.go: %v", err)
	}
	if string(restoredBytes) != origTest {
		t.Fatalf("expected undo to restore exact original test file, got:\n%s", string(restoredBytes))
	}

	// 6. Mở lại với --allow-edit-tests, cập nhật test, verify & done PASS -> baseline nâng mốc và tự tái khóa calc_test.go.
	mustSenOK(t, dir, "begin", "T-MIG-OK", "--reqs", "R1", "--files", "calc_test.go", "--allow-edit-tests")
	writeRepoFile(t, dir, "calc_test.go", updatedTest)
	mustSenOK(t, dir, "verify", "T-MIG-OK", "--", "go", "test", "-count=1", "-v", "./...")
	doneOut := mustSenOK(t, dir, "done")
	if !strings.Contains(doneOut, "SEN DONE") {
		t.Fatalf("expected SEN DONE after verified --allow-edit-tests migration, got:\n%s", doneOut)
	}

	// 7. Sau khi đóng task, calc_test.go phải tự động khóa lại cho các task sau không có --allow-edit-tests.
	mustSenOK(t, dir, "intake", "--quote", "Task sau", "--req", "Follow up task")
	if out, code := runSen(t, dir, "", nil, "begin", "T-RELOCKED", "--reqs", "R2", "--files", "calc_test.go"); code == 0 || !strings.Contains(out, "--allow-edit-tests") {
		t.Fatalf("expected calc_test.go re-locked after verification, got code=%d:\n%s", code, out)
	}
}
