// Tệp git_push_test.go kiểm thử Trust-Once Git Push, cô lập phạm vi stage chống lộ bí mật và cổng SEO/Comment trong verify/done.
package verify_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/developerfs0110/Sen-VN/internal/storage"
	"github.com/developerfs0110/Sen-VN/internal/verify"
	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// runGitHelper thực thi lệnh git trực tiếp trong thư mục kiểm thử và báo lỗi nếu thất bại.
func runGitHelper(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

// setupBareAndLocalGitRepo khởi tạo kho git bare làm origin và kho local nhánh main đã có commit gốc.
func setupBareAndLocalGitRepo(t *testing.T) (localDir, bareDir string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary unavailable")
	}
	bareDir = filepath.Join(t.TempDir(), "origin.git")
	if err := os.MkdirAll(bareDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGitHelper(t, bareDir, "init", "--bare")

	localDir = t.TempDir()
	runGitHelper(t, localDir, "init", "-b", "main")
	runGitHelper(t, localDir, "config", "user.name", "Sen Test")
	runGitHelper(t, localDir, "config", "user.email", "sen-test@example.local")
	if err := os.WriteFile(filepath.Join(localDir, "README.md"), []byte("# Demo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitHelper(t, localDir, "add", "README.md")
	runGitHelper(t, localDir, "commit", "-m", "initial commit")
	runGitHelper(t, localDir, "remote", "add", "origin", bareDir)
	runGitHelper(t, localDir, "push", "-u", "origin", "main")
	return localDir, bareDir
}

// seedVerifiedScopeTask tạo sổ cái SQLite với 1 yêu cầu và 1 task VERIFIED gắn tệp chỉ định.
func seedVerifiedScopeTask(t *testing.T, root, relPath, content string) *storage.Store {
	t.Helper()
	if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(relPath)), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := storage.Open(filepath.Join(root, ".sen", "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddRequirement("", "add feature", "Implement feature file", false); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveTask(storage.Task{
		ID: "T1", ReqIDs: []string{"R1"}, Title: "feat", Kind: "FEATURE", RiskAuto: "SMALL",
		ScopeFiles: []string{relPath}, Status: "VERIFIED", ExecState: "VERIFIED", Verdict: "PASS",
	}); err != nil {
		t.Fatal(err)
	}
	return st
}

// TestTrustOncePush_MainRequiresFirstApprovalThenAutoAllows xác minh lần đầu push main bị chặn nếu chưa duyệt, duyệt 1 lần bằng HMAC rồi các lần sau tự đẩy thẳng.
func TestTrustOncePush_MainRequiresFirstApprovalThenAutoAllows(t *testing.T) {
	localDir, bareDir := setupBareAndLocalGitRepo(t)
	st := seedVerifiedScopeTask(t, localDir, "app.go", "// Tệp app.go khởi chạy dịch vụ demo.\npackage main\n")
	defer st.Close()

	cfg := workspace.RuntimeConfig{Version: "1.4", DomainProfile: "code", AllowedBinaries: verify.DefaultAllowedBinaries()}
	if err := workspace.SaveSignedConfig(localDir, cfg); err != nil {
		t.Fatal(err)
	}

	// 1. Chưa duyệt Trust-Once -> push main không có AllowMain phải bị từ chối kèm hướng dẫn --allow-main.
	if _, _, err := verify.StageCommitAndPush(context.Background(), st, localDir, cfg, verify.GitPushOptions{}); err == nil || !strings.Contains(err.Error(), "--allow-main") {
		t.Fatalf("expected unapproved main push rejected with --allow-main hint, got: %v", err)
	}

	// 2. Duyệt Trust-Once 1 lần duy nhất -> lưu chữ ký HMAC ghim URL origin + nhánh main.
	remoteURL, branch, err := verify.ApproveAutoPushMain(context.Background(), localDir)
	if err != nil || branch != "main" || remoteURL == "" {
		t.Fatalf("ApproveAutoPushMain failed: url=%q branch=%q err=%v", remoteURL, branch, err)
	}
	signedCfg, _, err := workspace.VerifySignedConfig(localDir)
	if err != nil || !signedCfg.GitAutoPushMain {
		t.Fatalf("expected GitAutoPushMain persisted and HMAC-signed: cfg=%+v err=%v", signedCfg, err)
	}

	// 3. Lần sau gọi StageCommitAndPush KHÔNG cần AllowMain -> tự push thành công lên origin/main.
	sha, pushedBranch, err := verify.StageCommitAndPush(context.Background(), st, localDir, *signedCfg, verify.GitPushOptions{CommitMsg: "feat: first auto push"})
	if err != nil || pushedBranch != "main" || sha == "" {
		t.Fatalf("expected Trust-Once auto-push to succeed on main, got sha=%q branch=%q err=%v", sha, pushedBranch, err)
	}
	bareHead := runGitHelper(t, bareDir, "rev-parse", "refs/heads/main")
	if bareHead != sha {
		t.Fatalf("expected bare origin/main=%s, got %s", sha, bareHead)
	}

	// 4. Thu hồi quyền bằng RevokeAutoPushMain -> đẩy tiếp không có AllowMain phải bị chặn lại.
	if err := verify.RevokeAutoPushMain(localDir); err != nil {
		t.Fatalf("RevokeAutoPushMain failed: %v", err)
	}
	revokedCfg, _, _ := workspace.VerifySignedConfig(localDir)
	if _, _, err := verify.StageCommitAndPush(context.Background(), st, localDir, *revokedCfg, verify.GitPushOptions{}); err == nil {
		t.Fatalf("expected main push blocked after RevokeAutoPushMain")
	}
}

// TestTrustOncePush_RejectsRemoteDriftForcePushSecretsAndWFCritical xác minh 4 phanh an toàn fail-closed: đổi remote URL, force push, tệp .env và WF_CRITICAL.
func TestTrustOncePush_RejectsRemoteDriftForcePushSecretsAndWFCritical(t *testing.T) {
	localDir, _ := setupBareAndLocalGitRepo(t)
	st := seedVerifiedScopeTask(t, localDir, "app.go", "// Tệp app.go dịch vụ.\npackage main\n")
	defer st.Close()

	cfg := workspace.RuntimeConfig{Version: "1.4", DomainProfile: "code", AllowedBinaries: verify.DefaultAllowedBinaries()}
	if err := workspace.SaveSignedConfig(localDir, cfg); err != nil {
		t.Fatal(err)
	}
	if _, _, err := verify.ApproveAutoPushMain(context.Background(), localDir); err != nil {
		t.Fatal(err)
	}
	signedCfg, _, _ := workspace.VerifySignedConfig(localDir)

	// 1. Force push luôn bị chặn tuyệt đối.
	if _, _, err := verify.StageCommitAndPush(context.Background(), st, localDir, *signedCfg, verify.GitPushOptions{Force: true}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "force") {
		t.Fatalf("expected force push blocked, got: %v", err)
	}

	// 2. WF_CRITICAL luôn chặn auto-push main nếu không có xác nhận tường minh.
	if _, _, err := verify.StageCommitAndPush(context.Background(), st, localDir, *signedCfg, verify.GitPushOptions{WorkflowTier: "WF_CRITICAL"}); err == nil || !strings.Contains(err.Error(), "WF_CRITICAL") {
		t.Fatalf("expected WF_CRITICAL brake on main auto-push, got: %v", err)
	}

	// 3. Tệp bí mật (.env) trong scope bị chặn tuyệt đối trước khi stage.
	if err := os.WriteFile(filepath.Join(localDir, ".env"), []byte("API_KEY=secret\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveTask(storage.Task{
		ID: "T-ENV", ReqIDs: []string{"R1"}, Title: "env leak", Kind: "FEATURE", RiskAuto: "LARGE",
		ScopeFiles: []string{".env"}, Status: "VERIFIED", ExecState: "VERIFIED", Verdict: "PASS",
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := verify.StageCommitAndPush(context.Background(), st, localDir, *signedCfg, verify.GitPushOptions{}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "secret") {
		t.Fatalf("expected .env staging blocked, got: %v", err)
	}

	// 4. Đổi URL remote origin sang kho khác -> remote drift fail-closed (dùng kho sạch không có .env).
	otherBare := filepath.Join(t.TempDir(), "other.git")
	_ = os.MkdirAll(otherBare, 0o755)
	runGitHelper(t, otherBare, "init", "--bare")
	runGitHelper(t, localDir, "remote", "set-url", "origin", otherBare)
	if _, _, err := verify.StageCommitAndPush(context.Background(), st, localDir, *signedCfg, verify.GitPushOptions{}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "remote") {
		t.Fatalf("expected remote URL drift rejected, got: %v", err)
	}
}

// TestTrustOncePush_FeatureBranchAutoPushesAndStagesOnlyVerifiedScope xác minh nhánh feature tự push thẳng và tuyệt đối không stage tệp rác ngoài scope.
func TestTrustOncePush_FeatureBranchAutoPushesAndStagesOnlyVerifiedScope(t *testing.T) {
	localDir, bareDir := setupBareAndLocalGitRepo(t)
	runGitHelper(t, localDir, "checkout", "-b", "feat/demo")
	st := seedVerifiedScopeTask(t, localDir, "feat.go", "// Tệp feat.go triển khai tính năng mới.\npackage main\n")
	defer st.Close()
	if err := os.WriteFile(filepath.Join(localDir, "untracked_scratch.tmp"), []byte("do-not-commit\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := workspace.RuntimeConfig{Version: "1.4", DomainProfile: "code", AllowedBinaries: verify.DefaultAllowedBinaries()}
	sha, br, err := verify.StageCommitAndPush(context.Background(), st, localDir, cfg, verify.GitPushOptions{CommitMsg: "feat: scoped commit"})
	if err != nil || br != "feat/demo" || sha == "" {
		t.Fatalf("expected feature branch auto-push to succeed, got sha=%q br=%q err=%v", sha, br, err)
	}
	treeFiles := runGitHelper(t, bareDir, "ls-tree", "-r", "--name-only", "refs/heads/feat/demo")
	if strings.Contains(treeFiles, "untracked_scratch.tmp") {
		t.Fatalf("untracked out-of-scope file leaked into git commit:\n%s", treeFiles)
	}
	if !strings.Contains(treeFiles, "feat.go") {
		t.Fatalf("expected verified scope file feat.go committed, got:\n%s", treeFiles)
	}
}

// TestVerifyAndDone_EnforceSEOAndCommentWithQuarantineAccounting xác minh thiếu comment làm fail sen verify và cộng dồn Quarantine, bổ sung comment đủ thì PASS kèm [comment_audit=PASS].
func TestVerifyAndDone_EnforceSEOAndCommentWithQuarantineAccounting(t *testing.T) {
	root := t.TempDir()
	_ = os.WriteFile(filepath.Join(root, "go.mod"), []byte("module sample\n\ngo 1.24\n"), 0o644)
	st, err := storage.Open(filepath.Join(root, ".sen", "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	_, _ = st.AddRequirement("", "add helper", "Add helper func", false)
	_ = workspace.CaptureBaseline(st, root)
	_ = st.SaveTask(storage.Task{
		ID: "T-CMT", ReqIDs: []string{"R1"}, Title: "helper", Kind: "FEATURE", RiskAuto: "SMALL",
		ScopeFiles: []string{"helper.go", "helper_test.go"}, Status: "OPEN",
	})
	_ = workspace.BeginTaskSnapshot(st, root, "T-CMT", []string{"helper.go", "helper_test.go"})

	// Viết code chạy pass go test nhưng THIẾU file header & doc-comment -> verify phải fail và cộng Quarantine = 1.
	_ = os.WriteFile(filepath.Join(root, "helper.go"), []byte("package sample\n\nfunc Double(x int) int {\n\ta := x * 2\n\tb := a + 0\n\treturn b\n}\n"), 0o644)
	_ = os.WriteFile(filepath.Join(root, "helper_test.go"), []byte("// Tệp helper_test.go kiểm thử hàm tính gấp đôi.\npackage sample\n\nimport \"testing\"\n\n// TestDouble kiểm tra kết quả nhân đôi số nguyên.\nfunc TestDouble(t *testing.T) {\n\tif Double(3) != 6 {\n\t\tt.Fatal(\"bad\")\n\t}\n}\n"), 0o644)

	opts := verify.VerifyOptions{DomainProfile: "code", CommentStandard: "on", SEOStandard: "off"}
	_, err = verify.RunTaskVerificationWithOpts(context.Background(), st, root, "T-CMT", verify.DefaultAllowedBinaries(), []string{"go", "test", "-count=1", "-v", "./..."}, 60*time.Second, opts)
	if err == nil || !strings.Contains(err.Error(), "CMT-") {
		t.Fatalf("expected comment violation failure in verify, got err=%v", err)
	}
	fails, _ := workspace.ActiveFailedVerifyCount(st, root, "T-CMT")
	if fails != 1 {
		t.Fatalf("expected failed comment check counted toward Quarantine (1), got %d", fails)
	}

	// Bổ sung comment đầy đủ -> verify PASS và ghi dấu [comment_audit=PASS].
	_ = os.WriteFile(filepath.Join(root, "helper.go"), []byte("// Tệp helper.go cung cấp các hàm toán học phụ trợ cho ứng dụng.\npackage sample\n\n// Double nhân đôi giá trị nguyên đầu vào để phục vụ phép tính nhanh.\nfunc Double(x int) int {\n\ta := x * 2\n\tb := a + 0\n\treturn b\n}\n"), 0o644)
	ev, err := verify.RunTaskVerificationWithOpts(context.Background(), st, root, "T-CMT", verify.DefaultAllowedBinaries(), []string{"go", "test", "-count=1", "-v", "./..."}, 60*time.Second, opts)
	if err != nil {
		t.Fatalf("expected clean commented code to pass verify, got err=%v", err)
	}
	if !strings.Contains(ev.RedactedOutput, "[comment_audit=PASS]") {
		t.Fatalf("expected [comment_audit=PASS] marker in evidence output, got:\n%s", ev.RedactedOutput)
	}
}
