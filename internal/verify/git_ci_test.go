// Tệp git_ci_test.go kiểm thử vòng theo dõi GitHub Actions (gh), lọc biến môi trường GH_TOKEN, ẩn bí mật log lỗi và Quarantine 3/3 CI.
package verify_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/developerfs0110/Sen-VN/internal/redact"
	"github.com/developerfs0110/Sen-VN/internal/ssds"
	"github.com/developerfs0110/Sen-VN/internal/storage"
	"github.com/developerfs0110/Sen-VN/internal/verify"
	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// TestFilterEnvWithExtraAllow_PassesGHTokenAndStripsOtherSecrets xác minh chỉ cho phép GH_TOKEN/GITHUB_TOKEN/GH_HOST đi qua, vẫn chặn toàn bộ bí mật khác.
func TestFilterEnvWithExtraAllow_PassesGHTokenAndStripsOtherSecrets(t *testing.T) {
	env := []string{
		"PATH=/usr/bin",
		"GH_TOKEN=ghp_1234567890abcdef123456",
		"GITHUB_TOKEN=github_pat_abcdef1234567890",
		"OPENAI_API_KEY=sk-1234567890abcdef",
		"DB_PASSWORD=supersecret",
	}
	filtered := redact.FilterEnvWithExtraAllow(env, []string{"GH_TOKEN", "GITHUB_TOKEN", "GH_HOST"})
	joined := strings.Join(filtered, "\n")
	if !strings.Contains(joined, "GH_TOKEN=") || !strings.Contains(joined, "GITHUB_TOKEN=") {
		t.Fatalf("expected GH_TOKEN and GITHUB_TOKEN preserved for gh, got:\n%s", joined)
	}
	if strings.Contains(joined, "OPENAI_API_KEY") || strings.Contains(joined, "DB_PASSWORD") {
		t.Fatalf("expected non-allowlisted secrets stripped, got:\n%s", joined)
	}
}

// TestCIWatch_PassesRecordsEvidenceAndCompletesWFFastP6 xác minh khi CI pass, sổ cái ghi CI_PASS và WF_FAST chốt P6 COMPLETED.
func TestCIWatch_PassesRecordsEvidenceAndCompletesWFFastP6(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".github", "workflows"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".github", "workflows", "ci.yml"), []byte("name: CI\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := storage.Open(filepath.Join(root, ".sen", "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	det := ssds.DetectSoftwareIntentWithMode(root, "Tạo công cụ CLI nhỏ", "personal")
	if _, _, err := ssds.BootstrapProject(st, root, "DemoCI", "1.1.0", det); err != nil {
		t.Fatal(err)
	}
	_ = st.CreateTask(storage.Task{
		ID: "T1", ReqIDs: []string{"R1"}, Title: "impl", Kind: "FEATURE", RiskAuto: "SMALL",
		ScopeFiles: []string{"main.go"}, Status: "VERIFIED", PhaseID: "P5", ExecState: "VERIFIED", Verdict: "PASS",
	})
	_, _ = st.AppendEvidence("T1", "go test ./...", "TEST", 1, 0, "PASS")

	mockGH := func(_ context.Context, _ string, _ time.Duration, args ...string) (string, int, error) {
		if len(args) >= 2 && args[0] == "run" && args[1] == "list" {
			return `[{"databaseId":101,"status":"completed","conclusion":"success","name":"CI","url":"https://github.com/o/r/actions/runs/101"}]`, 0, nil
		}
		if len(args) >= 2 && args[0] == "run" && args[1] == "watch" {
			return "Run 101 completed with 'success'", 0, nil
		}
		return "", 0, nil
	}

	res, err := verify.WatchAndVerifyCIWithRunner(context.Background(), st, root, workspace.RuntimeConfig{MaxCIRepairRounds: 3}, "abc1234", mockGH)
	if err != nil {
		t.Fatalf("expected CI PASS, got err=%v", err)
	}
	if res.Status != "PASS" || res.RunID != "101" {
		t.Fatalf("unexpected CIResult: %+v", res)
	}
	if err := ssds.CompleteFastDonePhases(st, root, true); err != nil {
		t.Fatalf("CompleteFastDonePhases after CI pass: %v", err)
	}
	p6, _ := st.GetSSDSPhase("P6")
	if p6 == nil || p6.Status != "COMPLETED" {
		t.Fatalf("expected P6 COMPLETED after CI pass, got %+v", p6)
	}
}

// TestCIWatch_FailKeepsP5OpenAndQuarantinesAtRound3 xác minh CI fail giữ P5 mở (không deadlock P6), ẩn secret log và khóa Quarantine 3/3.
func TestCIWatch_FailKeepsP5OpenAndQuarantinesAtRound3(t *testing.T) {
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, ".github", "workflows"), 0o755)
	_ = os.WriteFile(filepath.Join(root, ".github", "workflows", "ci.yml"), []byte("name: CI\n"), 0o644)
	st, err := storage.Open(filepath.Join(root, ".sen", "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	det := ssds.DetectSoftwareIntentWithMode(root, "Tạo app cá nhân", "personal")
	_, _, _ = ssds.BootstrapProject(st, root, "DemoFailCI", "1.1.0", det)
	_ = st.CreateTask(storage.Task{
		ID: "T1", ReqIDs: []string{"R1"}, Title: "impl", Kind: "FEATURE", RiskAuto: "SMALL",
		ScopeFiles: []string{"main.go"}, Status: "VERIFIED", PhaseID: "P5", ExecState: "VERIFIED", Verdict: "PASS",
	})
	_, _ = st.AppendEvidence("T1", "go test ./...", "TEST", 1, 0, "PASS")
	_ = ssds.CompleteFastDonePhases(st, root, false)

	mockFailGH := func(_ context.Context, _ string, _ time.Duration, args ...string) (string, int, error) {
		if len(args) >= 2 && args[0] == "run" && args[1] == "list" {
			return `[{"databaseId":202,"status":"completed","conclusion":"failure","name":"CI","url":"https://github.com/o/r/actions/runs/202"}]`, 0, nil
		}
		if len(args) >= 2 && args[0] == "run" && args[1] == "watch" {
			return "Run 202 failed", 1, nil
		}
		if len(args) >= 2 && args[0] == "run" && args[1] == "view" {
			return "FAIL TestCalc token=ghp_supersecret1234567890", 0, nil
		}
		return "", 0, nil
	}

	cfg := workspace.RuntimeConfig{MaxCIRepairRounds: 3}
	// Vòng 1 & 2 -> [CI AUTO-FIX ROUND 1/3] và 2/3, secret bị redact, CurrentPhase giữ ở P5.
	res1, err1 := verify.WatchAndVerifyCIWithRunner(context.Background(), st, root, cfg, "sha1", mockFailGH)
	if err1 == nil || !strings.Contains(err1.Error(), "[CI AUTO-FIX ROUND 1/3]") {
		t.Fatalf("expected round 1 auto-fix directive, got res=%+v err=%v", res1, err1)
	}
	if strings.Contains(res1.FailedLog, "ghp_supersecret") || !strings.Contains(res1.FailedLog, "[REDACTED]") {
		t.Fatalf("expected secret scrubbed in CI failed log, got: %q", res1.FailedLog)
	}
	proj1, _ := st.GetSSDSProject()
	if proj1.CurrentPhase != "P5" {
		t.Fatalf("expected CurrentPhase to stay P5 on CI fail, got %s", proj1.CurrentPhase)
	}

	_, err2 := verify.WatchAndVerifyCIWithRunner(context.Background(), st, root, cfg, "sha2", mockFailGH)
	if err2 == nil || !strings.Contains(err2.Error(), "[CI AUTO-FIX ROUND 2/3]") {
		t.Fatalf("expected round 2 auto-fix directive, got err=%v", err2)
	}

	// Vòng 3 -> kích hoạt [CI QUARANTINE 3/3].
	_, err3 := verify.WatchAndVerifyCIWithRunner(context.Background(), st, root, cfg, "sha3", mockFailGH)
	if err3 == nil || !strings.Contains(err3.Error(), "[CI QUARANTINE 3/3]") {
		t.Fatalf("expected [CI QUARANTINE 3/3] on round 3, got err=%v", err3)
	}

	// Vòng 4 bị chặn ngay lập tức trước khi gọi gh cho tới khi người dùng mở khóa bằng WriteQuarantineReset("__CI__").
	_, err4 := verify.WatchAndVerifyCIWithRunner(context.Background(), st, root, cfg, "sha4", mockFailGH)
	if err4 == nil || !strings.Contains(err4.Error(), "CI QUARANTINE") {
		t.Fatalf("expected round 4 blocked by CI Quarantine, got err=%v", err4)
	}

	if err := workspace.WriteQuarantineReset(st, root, verify.CIGateTaskID); err != nil {
		t.Fatalf("WriteQuarantineReset(__CI__): %v", err)
	}
	_, err5 := verify.WatchAndVerifyCIWithRunner(context.Background(), st, root, cfg, "sha5", mockFailGH)
	if err5 == nil || !strings.Contains(err5.Error(), "[CI AUTO-FIX ROUND 1/3]") {
		t.Fatalf("expected counter reset to 1/3 after human unlock, got err=%v", err5)
	}
}

// TestCIWatch_SkipsCleanlyWhenNoWorkflows xác minh kho không có thư mục .github/workflows trả về SKIPPED mà không báo lỗi.
func TestCIWatch_SkipsCleanlyWhenNoWorkflows(t *testing.T) {
	root := t.TempDir()
	st, err := storage.Open(filepath.Join(root, ".sen", "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	res, err := verify.WatchAndVerifyCIWithRunner(context.Background(), st, root, workspace.RuntimeConfig{}, "sha0", nil)
	if err != nil || res.Status != "SKIPPED" {
		t.Fatalf("expected SKIPPED when no .github/workflows exists, got res=%+v err=%v", res, err)
	}
}
