// Tệp v14_narration_hygiene_test.go kiểm thử cơ chế chống lãng quên ngôn ngữ/giải thích trong hook và Cổng Vệ Sinh Kho Mã CI-CLEAN-01.
package senmvp_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/developerfs0110/Sen-VN/internal/bridge"
)

// TestV14_LanguageLockAndAntiAmnesiaNarrationHooks xác minh tự nhận diện ngôn ngữ, ghim --lang vi và bơm nhắc lại định kỳ mỗi 6 lượt tool-call.
func TestV14_LanguageLockAndAntiAmnesiaNarrationHooks(t *testing.T) {
	// 1. Kiểm tra nhận diện ngôn ngữ có dấu, không dấu và tiếng Anh.
	if got := bridge.DetectPromptLanguage("Hãy kiểm tra lại dự án này"); got != "vi" {
		t.Fatalf("expected accented Vietnamese detected as vi, got %q", got)
	}
	if got := bridge.DetectPromptLanguage("lam di, kiem tra du an"); got != "vi" {
		t.Fatalf("expected unaccented Vietnamese detected as vi, got %q", got)
	}
	if got := bridge.DetectPromptLanguage("Implement healthcheck endpoint"); got != "en" {
		t.Fatalf("expected English detected as en, got %q", got)
	}

	// 2. Dự án khởi tạo bình thường -> câu nhắc tiếng Việt tự lưu ngôn ngữ và bơm nhắc ở lượt 1 + lượt 6 (chống lãng quên).
	dir := t.TempDir()
	mustSenOK(t, dir, "init", "--mode", "personal")

	rawTurn1, _ := invokeHookJSON(t, dir, "PreInvocation", map[string]any{
		"hookEventName": "PreInvocation",
		"invocationNum": 1,
		"cwd":           dir,
		"lastUserInput": "Hãy sửa lỗi xác thực giúp tôi",
	})
	if !strings.Contains(rawTurn1, "[SEN NGÔN NGỮ=vi | GIẢI THÍCH=BẬT]") {
		t.Fatalf("expected Vietnamese narration directive at invocation 1, got:\n%s", rawTurn1)
	}

	// Lượt 2 lặp cùng câu nhắc -> không bơm thừa; lượt 6 -> bắt buộc bơm lại để chống trượt ngữ cảnh.
	rawTurn2, _ := invokeHookJSON(t, dir, "PreInvocation", map[string]any{
		"hookEventName": "PreInvocation",
		"invocationNum": 2,
		"cwd":           dir,
		"lastUserInput": "Hãy sửa lỗi xác thực giúp tôi",
	})
	if strings.Contains(rawTurn2, "GIẢI THÍCH=BẬT") {
		t.Fatalf("expected silent skip at invocation 2 for same prompt, got:\n%s", rawTurn2)
	}
	rawTurn6, _ := invokeHookJSON(t, dir, "PreInvocation", map[string]any{
		"hookEventName": "PreInvocation",
		"invocationNum": 6,
		"cwd":           dir,
		"lastUserInput": "Hãy sửa lỗi xác thực giúp tôi",
	})
	if !strings.Contains(rawTurn6, "[SEN NGÔN NGỮ=vi | GIẢI THÍCH=BẬT]") {
		t.Fatalf("expected periodic anti-amnesia refresh at invocation 6, got:\n%s", rawTurn6)
	}

	// SessionStart cũng khôi phục đúng ngôn ngữ đã lưu trong .sen/last_lang.txt.
	rawSess, _ := invokeHookJSON(t, dir, "SessionStart", map[string]any{
		"hookEventName": "SessionStart",
		"cwd":           dir,
	})
	if !strings.Contains(rawSess, "[SEN NGÔN NGỮ=vi | GIẢI THÍCH=BẬT]") {
		t.Fatalf("expected SessionStart to inject Vietnamese narration directive, got:\n%s", rawSess)
	}

	// 3. Cờ `sen init --lang vi` khóa cứng tiếng Việt kể cả khi câu nhắc là tiếng Anh.
	dirPinned := t.TempDir()
	mustSenOK(t, dirPinned, "init", "--lang", "vi")
	rawPinned, _ := invokeHookJSON(t, dirPinned, "PreInvocation", map[string]any{
		"hookEventName": "PreInvocation",
		"invocationNum": 1,
		"cwd":           dirPinned,
		"lastUserInput": "Add unit tests for parser",
	})
	if !strings.Contains(rawPinned, "[SEN NGÔN NGỮ=vi | GIẢI THÍCH=BẬT]") {
		t.Fatalf("expected --lang vi lock to override English prompt, got:\n%s", rawPinned)
	}
}

// TestV14_RepoHygieneGateAutoGitignoreAndCleanRepo xác minh auto-.gitignore, chặn rác CI-CLEAN-01 khi push, force_ask và dọn sạch bằng --clean-repo.
func TestV14_RepoHygieneGateAutoGitignoreAndCleanRepo(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git unavailable")
	}
	bareDir := filepath.Join(t.TempDir(), "origin.git")
	if err := os.MkdirAll(bareDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit := func(dir string, args ...string) string {
		t.Helper()
		c := exec.Command("git", args...)
		c.Dir = dir
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	runGit(bareDir, "init", "--bare")

	repoDir := t.TempDir()
	runGit(repoDir, "init", "-b", "main")
	runGit(repoDir, "config", "user.name", "Sen Test")
	runGit(repoDir, "config", "user.email", "sen@example.local")
	writeRepoFile(t, repoDir, ".gitignore", "custom_local_dir/\n")
	writeRepoFile(t, repoDir, "go.mod", "module hygdemo\n\ngo 1.24\n")
	writeRepoFile(t, repoDir, "app.go", "// Tệp app.go cung cấp hàm chào kiểm thử vệ sinh kho mã.\npackage hygdemo\n\n// Hello trả về chuỗi chào.\nfunc Hello() string { return \"hi\" }\n")
	writeRepoFile(t, repoDir, "app_test.go", "// Tệp app_test.go kiểm thử hàm Hello.\npackage hygdemo\n\nimport \"testing\"\n\n// TestHello xác minh kết quả hàm Hello.\nfunc TestHello(t *testing.T) { if Hello() != \"hi\" { t.Fatal() } }\n")
	runGit(repoDir, "add", ".gitignore", "go.mod", "app.go", "app_test.go")
	runGit(repoDir, "commit", "-m", "init")
	runGit(repoDir, "remote", "add", "origin", bareDir)
	runGit(repoDir, "push", "-u", "origin", "main")

	// 1. `sen init --mode personal` tự động nối luật bỏ qua rác vào .gitignore mà vẫn giữ nguyên `custom_local_dir/`.
	mustSenOK(t, repoDir, "init", "--mode", "personal")
	giBytes, err := os.ReadFile(filepath.Join(repoDir, ".gitignore"))
	if err != nil {
		t.Fatal(err)
	}
	giText := string(giBytes)
	for _, want := range []string{"custom_local_dir/", ".sen/", ".agents/", "__pycache__/", "*.pyc", ".pytest_cache/", "PROJECT_STATUS.md"} {
		if !strings.Contains(giText, want) {
			t.Fatalf("expected .gitignore to contain %q, got:\n%s", want, giText)
		}
	}

	// 2. Kiểm tra PreToolUse bắt buộc force_ask cho --clean-repo và --skip-hygiene.
	for _, cmdLine := range []string{"sen status --clean-repo", "sen status --clean-repo=true", "sen done --push --skip-hygiene"} {
		_, resp := invokeHookJSON(t, repoDir, "PreToolUse", map[string]any{
			"hookEventName": "PreToolUse", "cwd": repoDir,
			"toolCall": map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": cmdLine}},
		})
		if resp["decision"] != "force_ask" {
			t.Fatalf("expected %q gated by force_ask, got: %+v", cmdLine, resp)
		}
	}

	// 3. Cố tình track rác (.sen/config.json và tests/__pycache__/x.pyc) vào git -> sen done --push phải chặn cứng theo CI-CLEAN-01.
	mustSenOK(t, repoDir, "sdlc", "classify", "--prompt", "Cập nhật hàm Hello cá nhân")
	mustSenOK(t, repoDir, "intake", "--quote", "Cap nhat Hello", "--req", "Update Hello message")
	mustSenOK(t, repoDir, "begin", "T-HYG", "--reqs", "R1", "--files", "app.go")
	writeRepoFile(t, repoDir, "app.go", "// Tệp app.go cung cấp hàm chào kiểm thử vệ sinh kho mã.\npackage hygdemo\n\n// Hello trả về chuỗi chào đã kiểm định.\nfunc Hello() string { return \"hi\" }\n")
	mustSenOK(t, repoDir, "verify", "T-HYG", "--", "go", "test", "-count=1", "-v", "./...")
	mustSenOK(t, repoDir, "sdlc", "review", "--phase", "P6",
		"--author", "Software Engineer", "--reviewer", "Security Engineer",
		"--mode", "INDEPENDENT_AI_REVIEW", "--ref", "security-audit",
		"--verdict", "PASS", "--notes", "security-audit clean")

	writeRepoFile(t, repoDir, "tests/__pycache__/x.pyc", "bytecode")
	runGit(repoDir, "add", "-f", ".sen/config.json", "tests/__pycache__/x.pyc")
	if out, code := runSen(t, repoDir, "", nil, "done", "--push", "--allow-main", "--commit-msg", "feat: test hygiene"); code == 0 || !strings.Contains(out, "CI-CLEAN-01") {
		t.Fatalf("expected sen done --push blocked by CI-CLEAN-01 on tracked junk, got code=%d:\n%s", code, out)
	}

	// 4. Chạy `sen status --clean-repo` -> gỡ sạch rác khỏi git index, xóa tests/__pycache__/ -> sen done --push PASS sạch!
	cleanOut := mustSenOK(t, repoDir, "status", "--clean-repo")
	if !strings.Contains(cleanOut, "CI-CLEAN-01") || !strings.Contains(cleanOut, "untracked=2") {
		t.Fatalf("expected --clean-repo to untrack 2 junk files, got:\n%s", cleanOut)
	}
	if _, statErr := os.Stat(filepath.Join(repoDir, "tests", "__pycache__")); !os.IsNotExist(statErr) {
		t.Fatalf("expected tests/__pycache__ directory removed by --clean-repo")
	}
	mustSenOK(t, repoDir, "done", "--push", "--allow-main", "--commit-msg", "feat: clean delivery")

	// Kiểm tra cây tệp trên bare origin hoàn toàn sạch bóng .sen/, .pyc và PROJECT_STATUS.md.
	tree := runGit(bareDir, "ls-tree", "-r", "--name-only", "refs/heads/main")
	for _, forbidden := range []string{".sen/", ".pyc", "PROJECT_STATUS.md"} {
		if strings.Contains(tree, forbidden) {
			t.Fatalf("expected remote tree free of %q, got:\n%s", forbidden, tree)
		}
	}
}
