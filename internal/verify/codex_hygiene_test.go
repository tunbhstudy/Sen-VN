// Tệp codex_hygiene_test.go kiểm thử thư mục hook Codex của dự án (do sen init sinh) được thêm vào .gitignore và bị chặn khi đẩy lên Git như các thư mục harness AI khác.
package verify

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCodexDirIsHygieneBlocked kiểm tra tệp trong thư mục .codex bị xếp vào nhóm AI_HARNESS.
func TestCodexDirIsHygieneBlocked(t *testing.T) {
	for _, p := range []string{".codex/hooks.json", "./.codex/config.toml", ".CODEX/hooks.json"} {
		if cat, _, blocked := IsHygieneBlockedPath(p, ""); !blocked || cat != "AI_HARNESS" {
			t.Errorf("%s must be blocked as AI_HARNESS, got blocked=%v cat=%q", p, blocked, cat)
		}
	}
	if _, _, blocked := IsHygieneBlockedPath("src/codex/hooks.go", ""); blocked {
		t.Error("a source folder named codex must not be blocked")
	}
}

// TestEnsureGitignoreAddsCodexDir kiểm tra sen init bổ sung .codex/ vào .gitignore và không chèn trùng khi đã có.
func TestEnsureGitignoreAddsCodexDir(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureGitignoreHygiene(root, ""); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(root, ".gitignore"))
	if strings.Count(string(b), ".codex/") != 1 {
		t.Fatalf(".gitignore must contain .codex/ once, got:\n%s", b)
	}
	added, err := EnsureGitignoreHygiene(root, "")
	if err != nil || len(added) != 0 {
		t.Fatalf("second run must add nothing, got %v err=%v", added, err)
	}
}
