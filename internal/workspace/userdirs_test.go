// Tệp userdirs_test.go kiểm thử đối kháng vòng 6: thư mục khóa/home phân giải qua API hồ sơ OS, agent đổi APPDATA/USERPROFILE/HOME không kéo được khóa HMAC vào workspace.
package workspace

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestKeyPathIgnoresAgentControlledEnv kiểm tra APPDATA rỗng hoặc trỏ vào workspace không làm khóa HMAC rơi vào thư mục agent ghi được.
func TestKeyPathIgnoresAgentControlledEnv(t *testing.T) {
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, ".sen"), 0o755)
	want, err := ProjectHMACKeyPath(root)
	if err != nil {
		t.Fatalf("trusted key path must resolve: %v", err)
	}
	for _, v := range []string{"", root, filepath.Join(root, ".sen")} {
		t.Setenv("APPDATA", v)
		t.Setenv("XDG_CONFIG_HOME", v)
		got, err := ProjectHMACKeyPath(root)
		if err != nil {
			t.Fatalf("APPDATA=%q: %v", v, err)
		}
		if got != want || strings.HasPrefix(strings.ToLower(got), strings.ToLower(root)) {
			t.Fatalf("APPDATA=%q moved the key to %q (want %q)", v, got, want)
		}
	}
}

// TestPlantedLegacyKeyNotTrustedWhenOSKeyExists kiểm tra agent đặt .sen/.secret_key của riêng mình không thay được khóa thật để ký cấu hình giả.
func TestPlantedLegacyKeyNotTrustedWhenOSKeyExists(t *testing.T) {
	root := t.TempDir()
	real, err := EnsureProjectHMACKey(root)
	if err != nil {
		t.Fatal(err)
	}
	planted := []byte(strings.Repeat("A", 32))
	_ = os.WriteFile(filepath.Join(root, ".sen", ".secret_key"), planted, 0o600)
	t.Setenv("APPDATA", "")
	got, err := readExistingProjectHMACKey(root)
	if err != nil || string(got) != string(real) {
		t.Fatalf("must keep using the real out-of-workspace key, err=%v", err)
	}
}

// TestTrustedHomeIgnoresEnv kiểm tra thư mục home không đi theo USERPROFILE/HOME do tiến trình con tự đặt.
func TestTrustedHomeIgnoresEnv(t *testing.T) {
	fake := t.TempDir()
	t.Setenv("USERPROFILE", fake)
	t.Setenv("HOME", fake)
	got, err := TrustedUserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	if strings.EqualFold(filepath.Clean(got), filepath.Clean(fake)) {
		t.Fatalf("home followed the agent-controlled env: %s", got)
	}
}
