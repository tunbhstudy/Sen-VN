// Kiểm tĩnh .gitlab-ci.yml của kho chính GitLab: job Linux bắt buộc phải chạy toàn bộ bộ test với -tags=sentest
// (nơi duy nhất chạy test sh của trình cài đặt), không bỏ qua test, không được phép đỏ, và dùng đúng phiên bản Go trong go.mod.
package bridge

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestGitLabCIRunsFullSuiteOnLinux đọc .gitlab-ci.yml và go.mod rồi kiểm cấu hình job test:linux.
func TestGitLabCIRunsFullSuiteOnLinux(t *testing.T) {
	root := filepath.Join("..", "..")
	raw, err := os.ReadFile(filepath.Join(root, ".gitlab-ci.yml"))
	if err != nil {
		t.Fatalf(".gitlab-ci.yml is missing: %v", err)
	}
	ci := strings.ReplaceAll(string(raw), "\r\n", "\n")

	// Bước 1: tách phần của job test:linux (tới job cấp cao nhất kế tiếp).
	start := strings.Index(ci, "\ntest:linux:\n")
	if start < 0 {
		t.Fatal(".gitlab-ci.yml must define a test:linux job")
	}
	linux := ci[start+1:]
	if next := regexp.MustCompile(`\n[A-Za-z]\S*:\n`).FindStringIndex(linux[len("test:linux:\n"):]); next != nil {
		linux = linux[:len("test:linux:\n")+next[0]]
	}

	// Bước 2: job Linux chạy vet, toàn bộ test với sentest và build; không bỏ qua test, không được phép đỏ.
	for _, want := range []string{"go vet -tags=sentest ./...", "go test -tags=sentest -count=1", "./...", "go build"} {
		if !strings.Contains(linux, want) {
			t.Errorf("test:linux must run %q", want)
		}
	}
	for _, banned := range []string{"-skip", "-short", "allow_failure", "when: manual"} {
		if strings.Contains(linux, banned) {
			t.Errorf("test:linux must not use %q: it is the required gate and the only place the sh installer tests run", banned)
		}
	}

	// Bước 3: image Go của job Linux phải khớp phiên bản major.minor trong go.mod.
	mod, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^go (\d+\.\d+)`).FindStringSubmatch(string(mod))
	if m == nil {
		t.Fatal("go.mod has no go directive")
	}
	if !strings.Contains(linux, "image: golang:"+m[1]) {
		t.Errorf("test:linux image must be golang:%s to match go.mod", m[1])
	}
}
