// Tệp finalpath_test.go kiểm thử đối kháng vòng 7 (NEW-5): mở dự án qua ổ subst (không cần quyền quản trị) phải ra cùng đường dẫn chuẩn và cùng khóa HMAC với đường dẫn thật.
package workspace

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

// mapSubstDrive gán tạm một chữ ổ trống cho thư mục bằng `subst` và luôn gỡ khi test kết thúc (bỏ qua nếu không khả dụng).
func mapSubstDrive(t *testing.T, dir string) string {
	t.Helper()
	if runtime.GOOS != "windows" {
		t.Skip("subst is Windows-only")
	}
	for _, l := range "STUVWQRPON" {
		drive := string(l) + ":"
		if _, err := os.Stat(drive + `\`); err == nil {
			continue
		}
		if err := exec.Command("subst", drive, dir).Run(); err != nil {
			continue
		}
		t.Cleanup(func() { _ = exec.Command("subst", drive, "/D").Run() })
		return drive
	}
	t.Skip("no free drive letter or subst unavailable")
	return ""
}

// TestSubstAliasResolvesToSameKey kiểm tra gốc dự án và thư mục con mở qua ổ subst sinh cùng đường dẫn chuẩn/khóa HMAC với đường dẫn thật.
func TestSubstAliasResolvesToSameKey(t *testing.T) {
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, ".sen", "sub"), 0o755)
	drive := mapSubstDrive(t, root)
	for _, pair := range [][2]string{
		{root, drive + `\`},
		{filepath.Join(root, ".sen", "sub"), drive + `\.sen\sub`},
	} {
		if a, b := PathKey(canonicalProjectPath(pair[0])), PathKey(canonicalProjectPath(pair[1])); a != b {
			t.Fatalf("subst alias not canonicalized: %q vs %q", a, b)
		}
	}
	real, err := ProjectHMACKeyPath(root)
	if err != nil {
		t.Fatal(err)
	}
	alias, err := ProjectHMACKeyPath(drive + `\`)
	if err != nil || alias != real {
		t.Fatalf("subst alias derived a different key path: %q vs %q (err=%v)", alias, real, err)
	}
}

// TestFinalPathKeepsPlainPathStable kiểm tra đường dẫn thường (không bí danh) vẫn cho đúng đường dẫn chuẩn như trước để khóa hiện có không bị đổi.
func TestFinalPathKeepsPlainPathStable(t *testing.T) {
	root := t.TempDir()
	eval, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := PathKey(canonicalProjectPath(root)), PathKey(stripWindowsDevicePrefix(eval)); got != want {
		t.Fatalf("plain path changed after final-path step: %q vs %q", got, want)
	}
}
