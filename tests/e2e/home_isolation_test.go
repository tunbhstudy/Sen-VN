// Tệp home_isolation_test.go cô lập thư mục home cho bộ test E2E: cả test trong tiến trình lẫn binary sen build -tags=sentest
// (đọc SEN_TEST_HOME_DIR) không còn đọc ~/.claude/settings.json thật của máy (hook Orca từng làm 20 test E2E thất bại).
package e2e_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// init chạy trước TestMain (nơi build binary sen): trỏ home tin cậy và HOME/USERPROFILE/APPDATA vào thư mục tạm riêng.
func init() {
	isolateUserHomeForTests("e2e")
}

// isolateUserHomeForTests tạo home giả sạch, đặt override trong tiến trình và biến môi trường cho tiến trình con, đồng thời
// ghim vị trí module/cache của Go và danh tính git mặc định để lệnh `go`/`git` con vẫn chạy như cũ.
func isolateUserHomeForTests(tag string) {
	home := filepath.Join(os.TempDir(), "sen-vn-test-home-"+tag)
	_ = os.RemoveAll(home)
	roaming := filepath.Join(home, "AppData", "Roaming")
	if err := os.MkdirAll(roaming, 0o700); err != nil {
		return
	}
	workspace.SetTrustedHomeDirForTesting(home)
	keys := []string{"GOPATH", "GOMODCACHE", "GOCACHE", "GOENV"}
	if out, err := exec.Command("go", append([]string{"env"}, keys...)...).Output(); err == nil {
		for i, v := range strings.Split(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n") {
			if i < len(keys) && strings.TrimSpace(v) != "" && os.Getenv(keys[i]) == "" {
				_ = os.Setenv(keys[i], strings.TrimSpace(v))
			}
		}
	}
	for k, v := range map[string]string{"GIT_AUTHOR_NAME": "Sen Test", "GIT_AUTHOR_EMAIL": "sen-test@example.local", "GIT_COMMITTER_NAME": "Sen Test", "GIT_COMMITTER_EMAIL": "sen-test@example.local"} {
		if os.Getenv(k) == "" {
			_ = os.Setenv(k, v)
		}
	}
	_ = os.Setenv("SEN_TEST_HOME_DIR", home)
	_ = os.Setenv("HOME", home)
	_ = os.Setenv("USERPROFILE", home)
	_ = os.Setenv("APPDATA", roaming)
}
