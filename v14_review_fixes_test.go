// Tệp v14_review_fixes_test.go kiểm thử hồi quy cho toàn bộ 4 lỗi Critical và 7 lỗi Important phát hiện trong vòng code review v1.4.0.
package senmvp_test

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/developerfs0110/Sen-VN/internal/standards/seo"
	"github.com/developerfs0110/Sen-VN/internal/storage"
	"github.com/developerfs0110/Sen-VN/internal/verify"
	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// TestV14Review_ForceAskBlocksBoolEqualsTrueAndInitDisableFlags xác minh chặn mọi biến thể cờ =true/=1 và sen init --comments/--seo off, --mode personal.
func TestV14Review_ForceAskBlocksBoolEqualsTrueAndInitDisableFlags(t *testing.T) {
	dir := t.TempDir()
	mustSenOK(t, dir, "init")

	cmds := []string{
		`sen done --push --allow-main=true`,
		`sen status --approve-auto-push-main=1`,
		`sen status --rekey-hmac=true`,
		`sen status --sync-baseline=true`,
		`sen sdlc version --rollback=true`,
		`sen init --comments off`,
		`sen init --comments=off`,
		`sen init --seo off`,
		`sen init --seo=off`,
		`sen init --mode personal`,
		`sen init --mode=personal`,
	}
	for _, cmdLine := range cmds {
		_, resp := invokeHookJSON(t, dir, "PreToolUse", map[string]any{
			"hookEventName": "PreToolUse",
			"cwd":           dir,
			"toolCall": map[string]any{
				"name": "run_command",
				"args": map[string]any{"CommandLine": cmdLine},
			},
		})
		if resp["decision"] != "force_ask" {
			t.Errorf("command %q: expected force_ask, got %+v", cmdLine, resp)
		}
	}
}

// TestV14Review_GitBlockedInVerifyAndMaxCIRoundsCapped xác minh git/gh bị loại khỏi sen verify, --watch-ci cần --push và --max-ci-rounds không vượt trần 3.
func TestV14Review_GitBlockedInVerifyAndMaxCIRoundsCapped(t *testing.T) {
	dir := t.TempDir()
	writeRepoFile(t, dir, "go.mod", "module revsec\n\ngo 1.24\n")
	writeRepoFile(t, dir, "lib.go", "// Tệp lib.go cung cấp hàm kiểm thử danh sách trắng.\npackage revsec\n\n// Ok trả về true.\nfunc Ok() bool { return true }\n")

	mustSenOK(t, dir, "init", "--mode", "personal")
	mustSenOK(t, dir, "intake", "--quote", "Kiem thu bao mat", "--req", "Verify binary allowlist")
	mustSenOK(t, dir, "begin", "T-GIT", "--reqs", "R1", "--files", "lib.go")

	// 1. `git` và `gh` không nằm trong DefaultAllowedBinaries nên `sen verify -- git status` phải bị từ chối.
	if out, code := runSen(t, dir, "", nil, "verify", "T-GIT", "--", "git", "status"); code == 0 || !strings.Contains(strings.ToLower(out), "allow") {
		t.Fatalf("expected git rejected in sen verify, got code=%d:\n%s", code, out)
	}
	mustSenOK(t, dir, "verify", "T-GIT", "--", "go", "vet", "./...")

	// 2. `--watch-ci` thiếu `--push` phải báo lỗi rõ ràng thay vì im lặng bỏ qua.
	if out, code := runSen(t, dir, "", nil, "done", "--watch-ci"); code == 0 || !strings.Contains(out, "--watch-ci") {
		t.Fatalf("expected --watch-ci without --push to fail cleanly, got code=%d:\n%s", code, out)
	}

	// 3. `--max-ci-rounds 99` vượt trần 3 phải bị chặn ngay lập tức.
	if out, code := runSen(t, dir, "", nil, "done", "--push", "--watch-ci", "--max-ci-rounds", "99"); code == 0 || !strings.Contains(out, "quarantine cap") {
		t.Fatalf("expected --max-ci-rounds 99 rejected, got code=%d:\n%s", code, out)
	}
}

// TestV14Review_WorkflowEscalationFromWFFastAndConfigVersion14 xác minh nâng cấp WF_FAST -> WF_STANDARD bằng sdlc classify --workflow và giữ config version 1.4.
func TestV14Review_WorkflowEscalationFromWFFastAndConfigVersion14(t *testing.T) {
	dir := t.TempDir()
	writeRepoFile(t, dir, "go.mod", "module escapp\n\ngo 1.24\n")
	mustSenOK(t, dir, "sdlc", "classify", "--prompt", "Tạo công cụ CLI nhỏ cá nhân")
	if status := mustSenOK(t, dir, "sdlc", "status"); !strings.Contains(status, "WF_FAST") {
		t.Fatalf("expected initial WF_FAST, got:\n%s", status)
	}

	// Thực thi đúng câu lệnh gợi ý trong banner WF_FAST -> dự án phải chuyển sang WF_STANDARD tại pha P0.
	mustSenOK(t, dir, "sdlc", "classify", "--workflow", "WF_STANDARD")
	statusAfter := mustSenOK(t, dir, "sdlc", "status")
	if !strings.Contains(statusAfter, "WF_STANDARD") || !strings.Contains(statusAfter, "Current Phase: P0") {
		t.Fatalf("expected escalated WF_STANDARD at P0, got:\n%s", statusAfter)
	}
	rawCfg, err := os.ReadFile(filepath.Join(dir, ".sen", "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(rawCfg, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed["version"] != "1.4" {
		t.Fatalf("expected config.json version=1.4 after sdlc classify, got %v", parsed["version"])
	}
}

// TestV14Review_PostGCCommentAuditNoFalseFailAndJSONLDArraySEO xác minh fallback sau --gc trên repo brownfield và JSON-LD dạng mảng hợp lệ.
func TestV14Review_PostGCCommentAuditNoFalseFailAndJSONLDArraySEO(t *testing.T) {
	// 1. Brownfield file có hàm cũ không comment + sửa 1 hàm mới có comment -> verify PASS -> sen status --gc -> sen done VẪN PASS!
	dir := t.TempDir()
	writeRepoFile(t, dir, "go.mod", "module gcbrown\n\ngo 1.24\n")
	writeRepoFile(t, dir, "legacy.go", "// Tệp legacy.go chứa hàm cũ và hàm mới.\npackage gcbrown\n\nfunc UntouchedLegacy() int { return 1 }\n\nfunc Active() int { return 2 }\n")
	writeRepoFile(t, dir, "legacy_test.go", "// Tệp legacy_test.go kiểm thử hàm Active.\npackage gcbrown\n\nimport \"testing\"\n\n// TestActive xác minh Active trả về giá trị đúng.\nfunc TestActive(t *testing.T) {\n\tif Active() < 2 {\n\t\tt.Fatal(\"bad\")\n\t}\n}\n")

	mustSenOK(t, dir, "init", "--mode", "personal")
	mustSenOK(t, dir, "intake", "--quote", "Cap nhat ham Active", "--req", "Update Active return value")
	mustSenOK(t, dir, "begin", "T-GC", "--reqs", "R1", "--files", "legacy.go")
	writeRepoFile(t, dir, "legacy.go", "// Tệp legacy.go chứa hàm cũ và hàm mới.\npackage gcbrown\n\nfunc UntouchedLegacy() int { return 1 }\n\n// Active trả về giá trị mới 10 cho luồng xử lý hiện hành.\nfunc Active() int { return 10 }\n")
	mustSenOK(t, dir, "verify", "T-GC", "--", "go", "test", "-count=1", "-v", "./...")
	mustSenOK(t, dir, "status", "--gc")
	if doneOut := mustSenOK(t, dir, "done"); !strings.Contains(doneOut, "SEN DONE") {
		t.Fatalf("expected sen done PASS cleanly after --gc on brownfield file, got:\n%s", doneOut)
	}

	// 2. JSON-LD dạng mảng [{...}, {...}] phải hợp lệ theo SEO-SCHEMA-01.
	webDir := t.TempDir()
	writeRepoFile(t, webDir, "public/robots.txt", "User-agent: *\nAllow: /\n")
	writeRepoFile(t, webDir, "public/sitemap.xml", "<urlset></urlset>\n")
	writeRepoFile(t, webDir, "public/manifest.json", `{"name":"Demo"}`)
	writeRepoFile(t, webDir, "public/404.html", "<h1>404</h1>\n")
	writeRepoFile(t, webDir, "index.html", `<!doctype html>
<html lang="vi">
<head>
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Trang chu Dich vu Cong nghe Sen-VN Chuan SEO</title>
  <meta name="description" content="Nen tang kiem chung chat luong phan mem va chuan SEO ky thuat cho du an web hien dai tai Viet Nam voi hieu nang cao.">
  <link rel="canonical" href="https://example.com/">
  <meta property="og:title" content="Sen-VN">
  <meta name="twitter:card" content="summary_large_image">
  <script type="application/ld+json">[{"@context":"https://schema.org","@type":"Organization","name":"Sen-VN"},{"@context":"https://schema.org","@type":"WebSite","name":"Sen-VN"}]</script>
</head>
<body><main><h1>Sen-VN Web</h1><img src="/logo.png" alt="Logo Sen-VN" width="120" height="40"></main></body>
</html>`)
	rep, err := seo.AuditProject(webDir, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Passed {
		t.Fatalf("expected JSON-LD array to pass SEN-STD-SEO-001, got report: %+v", rep)
	}
}

// TestV14Review_MultiWorkflowCIFailAndPreStagedSecretBlocked xác minh theo dõi toàn bộ workflow run của commit và chặn tệp bí mật đã stage sẵn + stage xóa tệp.
func TestV14Review_MultiWorkflowCIFailAndPreStagedSecretBlocked(t *testing.T) {
	// 1. Multi-workflow CI: run 101 PASS nhưng run 102 FAIL -> WatchAndVerifyCIWithRunner phải báo FAIL (và tự ghim MaxRounds <= 3).
	ciDir := t.TempDir()
	writeRepoFile(t, ciDir, ".github/workflows/ci.yml", "name: CI\n")
	stCI, err := storage.Open(filepath.Join(ciDir, ".sen", "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer stCI.Close()

	mockMulti := func(_ context.Context, _ string, _ time.Duration, args ...string) (string, int, error) {
		if len(args) >= 2 && args[0] == "run" && args[1] == "list" {
			return `[{"databaseId":101,"status":"completed","conclusion":"success","name":"Lint","url":"https://github.com/o/r/actions/runs/101"},{"databaseId":102,"status":"completed","conclusion":"failure","name":"Test","url":"https://github.com/o/r/actions/runs/102"}]`, 0, nil
		}
		if len(args) >= 3 && args[0] == "run" && args[1] == "watch" && args[2] == "101" {
			return "Run 101 success", 0, nil
		}
		if len(args) >= 3 && args[0] == "run" && args[1] == "watch" && args[2] == "102" {
			return "Run 102 failed", 1, nil
		}
		if len(args) >= 3 && args[0] == "run" && args[1] == "view" {
			return "FAIL TestUnit", 0, nil
		}
		return "", 0, nil
	}
	res, ciErr := verify.WatchAndVerifyCIWithRunner(context.Background(), stCI, ciDir, workspace.RuntimeConfig{MaxCIRepairRounds: 99}, "sha-multi", mockMulti)
	if ciErr == nil || res == nil || res.Status != "FAIL" || res.RunID != "102" || res.MaxRounds != workspace.MaxRepairRounds {
		t.Fatalf("expected multi-workflow run 102 FAIL with clamped maxRounds=3, got res=%+v err=%v", res, ciErr)
	}

	// 2. Pre-staged .env trong git index bị chặn trước khi commit; xóa tệp trong scope VERIFIED được stage & push sạch.
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git unavailable")
	}
	bareDir := filepath.Join(t.TempDir(), "origin.git")
	_ = os.MkdirAll(bareDir, 0o755)
	runGit := func(dir string, args ...string) {
		t.Helper()
		c := exec.Command("git", args...)
		c.Dir = dir
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit(bareDir, "init", "--bare")
	repoDir := t.TempDir()
	runGit(repoDir, "init", "-b", "feat/review-test")
	runGit(repoDir, "config", "user.name", "Sen Test")
	runGit(repoDir, "config", "user.email", "sen@example.local")
	writeRepoFile(t, repoDir, "old.txt", "obsolete\n")
	runGit(repoDir, "add", "old.txt")
	runGit(repoDir, "commit", "-m", "init")
	runGit(repoDir, "remote", "add", "origin", bareDir)
	runGit(repoDir, "push", "-u", "origin", "feat/review-test")

	stGit, err := storage.Open(filepath.Join(repoDir, ".sen", "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer stGit.Close()
	_, _ = stGit.AddRequirement("", "remove old file", "Delete old.txt", false)
	_ = stGit.SaveTask(storage.Task{
		ID: "T-DEL", ReqIDs: []string{"R1"}, Title: "del", Kind: "FEATURE", RiskAuto: "LARGE",
		ScopeFiles: []string{"old.txt"}, Status: "VERIFIED", ExecState: "VERIFIED", Verdict: "PASS",
	})

	// Stage sẵn .env vào git index -> StageCommitAndPush phải chặn cứng.
	writeRepoFile(t, repoDir, ".env", "SECRET=123\n")
	runGit(repoDir, "add", "-f", ".env")
	cfg := workspace.RuntimeConfig{Version: "1.4", AllowedBinaries: verify.DefaultAllowedBinaries()}
	if _, _, pErr := verify.StageCommitAndPush(context.Background(), stGit, repoDir, cfg, verify.GitPushOptions{}); pErr == nil || !strings.Contains(pErr.Error(), "pre-staged forbidden") {
		t.Fatalf("expected pre-staged .env blocked before commit, got: %v", pErr)
	}

	// Gỡ .env khỏi index, xóa old.txt và đẩy -> commit mới trên origin phải thực sự xóa old.txt!
	runGit(repoDir, "reset", "HEAD", ".env")
	_ = os.Remove(filepath.Join(repoDir, ".env"))
	_ = os.Remove(filepath.Join(repoDir, "old.txt"))
	sha, _, pErr := verify.StageCommitAndPush(context.Background(), stGit, repoDir, cfg, verify.GitPushOptions{CommitMsg: "chore: delete old.txt"})
	if pErr != nil || sha == "" {
		t.Fatalf("expected verified file deletion staged and pushed, got sha=%q err=%v", sha, pErr)
	}
	lsCmd := exec.Command("git", "-C", bareDir, "ls-tree", "--name-only", "refs/heads/feat/review-test")
	lsOut, _ := lsCmd.CombinedOutput()
	if strings.Contains(string(lsOut), "old.txt") {
		t.Fatalf("expected old.txt deleted in pushed remote tree, got:\n%s", string(lsOut))
	}
}
