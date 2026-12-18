// Tệp git_ci_gitlab_test.go kiểm thử theo dõi GitLab CI qua glab (PASS/FAIL/ẩn bí mật) và phân tách profile web-public vs web-internal.
package verify

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/developerfs0110/Sen-VN/internal/storage"
	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// TestGitLabCIWatchPassAndFailRedactsSecrets xác minh watchGitLabCIWithRunner ghi nhận PASS và ẩn bí mật khi pipeline FAIL.
func TestGitLabCIWatchPassAndFailRedactsSecrets(t *testing.T) {
	root := t.TempDir()
	_ = os.WriteFile(filepath.Join(root, ".gitlab-ci.yml"), []byte("stages:\n  - test\n"), 0o644)
	st, err := storage.Open(filepath.Join(root, ".sen", "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	cfg := workspace.RuntimeConfig{MaxCIRepairRounds: 3}

	// 1. Pipeline PASS.
	passRunner := func(_ context.Context, _ string, _ time.Duration, args ...string) (string, int, error) {
		if len(args) >= 2 && args[0] == "ci" && args[1] == "list" {
			return `[{"id":42,"sha":"abcdef123456","status":"success","web_url":"https://gitlab.com/org/repo/-/pipelines/42"}]`, 0, nil
		}
		return "ok", 0, nil
	}
	res, err := watchGitLabCIWithRunner(context.Background(), st, root, cfg, "abcdef1", passRunner)
	if err != nil || res.Status != "PASS" || res.RunID != "42" {
		t.Fatalf("expected GitLab CI PASS id=42, got res=%+v err=%v", res, err)
	}

	// 2. Pipeline FAIL chứa token -> log phải được ẩn bí mật qua redact.ScrubText.
	failRunner := func(_ context.Context, _ string, _ time.Duration, args ...string) (string, int, error) {
		if len(args) >= 2 && args[0] == "ci" && args[1] == "list" {
			return `[{"id":43,"sha":"deadbeef9999","status":"failed","web_url":"https://gitlab.com/org/repo/-/pipelines/43"}]`, 0, nil
		}
		if len(args) >= 2 && args[0] == "ci" && args[1] == "trace" {
			return "FAIL: token sk-proj-1234567890abcdefghij leaked", 0, nil
		}
		return "", 1, nil
	}
	failRes, failErr := watchGitLabCIWithRunner(context.Background(), st, root, cfg, "deadbeef", failRunner)
	if failErr == nil || failRes == nil || failRes.Status != "FAIL" {
		t.Fatalf("expected GitLab CI FAIL, got res=%+v err=%v", failRes, failErr)
	}
	if strings.Contains(failRes.FailedLog, "sk-proj-1234567890abcdefghij") {
		t.Fatalf("expected secret redacted from GitLab CI failed log, got: %s", failRes.FailedLog)
	}
}

// TestWebInternalExemptsSEOAndWebGuardWhileKeepingSecurity xác minh web-internal tắt mặc định SEO và SEC-WEB-GUARD-01 nhưng vẫn bật SEN-STD-SEC-001 và SEN-STD-CODE-001.
func TestWebInternalExemptsSEOAndWebGuardWhileKeepingSecurity(t *testing.T) {
	if shouldRunSEOStandard("web-internal", "auto", false) {
		t.Fatalf("web-internal should exempt SEO under auto")
	}
	if shouldRunWebGuardStandard("web-internal", "auto", false) {
		t.Fatalf("web-internal should exempt SEC-WEB-GUARD-01 under auto")
	}
	if !shouldRunSecurityStandard("web-internal", "auto", false) {
		t.Fatalf("web-internal must still run core SEN-STD-SEC-001")
	}
	if !shouldRunCommentStandard("web-internal", "auto", false) {
		t.Fatalf("web-internal must still run SEN-STD-CODE-001")
	}
	if !shouldRunSEOStandard("web-public", "auto", false) || !shouldRunWebGuardStandard("web-public", "auto", false) {
		t.Fatalf("web-public must enable both SEO and SEC-WEB-GUARD-01")
	}
	if shouldRunWebGuardStandard("web-public", "off", false) {
		t.Fatalf("explicit --web-guard off must disable SEC-WEB-GUARD-01")
	}
}
