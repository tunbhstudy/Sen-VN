// Tệp git_ci.go thực thi vòng theo dõi GitHub Actions qua nhị phân gh trực tiếp và chốt chặn Quarantine 3/3 cho Auto-Fix CI.
package verify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/developerfs0110/Sen-VN/internal/redact"
	"github.com/developerfs0110/Sen-VN/internal/storage"
	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

const (
	// CIGateTaskID định danh bản ghi bằng chứng và bộ đếm Quarantine cho vòng tự động sửa lỗi CI (khớp mẫu ValidateTaskID).
	CIGateTaskID = "SEN-CI"
	// maxCIDisplayLogBytes giới hạn đoạn log lỗi CI in ra terminal (16KB) để không làm tràn ngữ cảnh Agent.
	maxCIDisplayLogBytes = 16 * 1024
)

// GHCommandRunner trừu tượng hóa lệnh thực thi nhị phân gh để phục vụ kiểm thử offline xác định.
type GHCommandRunner func(ctx context.Context, root string, timeout time.Duration, args ...string) (output string, exitCode int, err error)

// CIResult chứa trạng thái cuối cùng của lần theo dõi GitHub Actions sau khi push.
type CIResult struct {
	Status    string `json:"status"` // PASS | FAIL | SKIPPED
	RunID     string `json:"run_id,omitempty"`
	RunURL    string `json:"run_url,omitempty"`
	Summary   string `json:"summary"`
	FailedLog string `json:"failed_log,omitempty"`
	Round     int    `json:"round,omitempty"`
	MaxRounds int    `json:"max_rounds"`
}

// ghRunItem ánh xạ JSON trả về từ lệnh `gh run list --json databaseId,status,conclusion,name,url`.
type ghRunItem struct {
	DatabaseID int64  `json:"databaseId"`
	Status     string `json:"status"`
	Conclusion string `json:"conclusion"`
	Name       string `json:"name"`
	URL        string `json:"url"`
}

// WatchAndVerifyCI theo dõi GitHub Actions cho commit headSHA bằng nhị phân gh thật trên máy.
func WatchAndVerifyCI(
	ctx context.Context,
	st *storage.Store,
	root string,
	cfg workspace.RuntimeConfig,
	headSHA string,
) (*CIResult, error) {
	return WatchAndVerifyCIWithRunner(ctx, st, root, cfg, headSHA, runDirectGH)
}

// WatchAndVerifyCIWithRunner thực thi trọn vòng theo dõi CI, ẩn bí mật log lỗi, ghi chuỗi evidence và chặn Quarantine 3/3.
func WatchAndVerifyCIWithRunner(
	ctx context.Context,
	st *storage.Store,
	root string,
	cfg workspace.RuntimeConfig,
	headSHA string,
	runner GHCommandRunner,
) (*CIResult, error) {
	maxRounds := cfg.MaxCIRepairRounds
	if maxRounds <= 0 {
		maxRounds = workspace.MaxRepairRounds
	}
	// Bỏ qua sạch nếu kho mã không có bất kỳ tệp workflow GitHub Actions nào.
	if !hasGitHubWorkflows(root) {
		return &CIResult{Status: "SKIPPED", Summary: "no .github/workflows/*.yml found", MaxRounds: maxRounds}, nil
	}
	if runner == nil {
		runner = runDirectGH
	}

	// 1. Kiểm tra trần CI Quarantine trước khi gọi gh để ngăn vòng lặp sửa CI vô tận.
	failedBefore, err := workspace.ConsumeQuarantineResetForAttempt(st, root, CIGateTaskID)
	if err != nil {
		return nil, err
	}
	if failedBefore >= maxRounds {
		return &CIResult{
				Status: "FAIL", Round: failedBefore, MaxRounds: maxRounds,
				Summary: fmt.Sprintf("[CI QUARANTINE %d/%d] blocked until human approval", failedBefore, maxRounds),
			}, fmt.Errorf(
				"[CI QUARANTINE %d/%d] bounded CI repair loop exceeded; inspect GitHub Actions failure and run `sen status --approve` to unlock",
				failedBefore, maxRounds,
			)
	}

	// 2. Dò tìm workflow run tương ứng với commit headSHA (chờ tối đa 60 giây với runner thật).
	runs, err := pollWorkflowRunsForCommit(ctx, root, headSHA, runner)
	if err != nil {
		return nil, err
	}
	if len(runs) == 0 {
		return &CIResult{Status: "SKIPPED", Summary: "no GitHub Actions workflow triggered for commit " + headSHA, MaxRounds: maxRounds}, nil
	}
	target := runs[0]
	runID := strconv.FormatInt(target.DatabaseID, 10)

	// 3. Theo dõi trực tiếp tiến trình chạy CI qua `gh run watch <id> --exit-status` (timeout 10 phút).
	watchOut, watchCode, watchErr := runner(ctx, root, 10*time.Minute, "run", "watch", runID, "--exit-status")
	if watchCode == 0 && watchErr == nil && !strings.EqualFold(target.Conclusion, "failure") {
		scrubbed := redact.ScrubText(fmt.Sprintf("CI_PASS run=%s url=%s\n%s", runID, target.URL, watchOut))
		appendCIEvidence(st, root, fmt.Sprintf("gh run watch %s --exit-status", runID), 0, scrubbed)
		workspace.ClearQuarantineReset(root, CIGateTaskID)
		return &CIResult{
			Status: "PASS", RunID: runID, RunURL: target.URL, MaxRounds: maxRounds,
			Summary: fmt.Sprintf("CI PASS (run %s: %s)", runID, target.URL),
		}, nil
	}

	// 4. CI thất bại: kéo log lỗi, ẩn toàn bộ bí mật bằng redact.ScrubText, lưu sổ cái và tăng bộ đếm vòng sửa CI.
	rawFailLog, _, _ := runner(ctx, root, 60*time.Second, "run", "view", runID, "--log-failed")
	cleanLog := redact.ScrubText(strings.TrimSpace(rawFailLog))
	if cleanLog == "" {
		cleanLog = redact.ScrubText(strings.TrimSpace(watchOut))
	}
	storedLog := cleanLog
	if len(storedLog) > maxStoredOutputBytes {
		storedLog = storedLog[len(storedLog)-maxStoredOutputBytes:]
	}
	displayLog := cleanLog
	if len(displayLog) > maxCIDisplayLogBytes {
		displayLog = "...[truncated]...\n" + displayLog[len(displayLog)-maxCIDisplayLogBytes:]
	}

	round := failedBefore + 1
	appendCIEvidence(st, root, fmt.Sprintf("gh run watch %s --exit-status", runID), 1,
		fmt.Sprintf("CI_FAIL round=%d/%d run=%s url=%s\n%s", round, maxRounds, runID, target.URL, storedLog))

	res := &CIResult{
		Status: "FAIL", RunID: runID, RunURL: target.URL, FailedLog: displayLog,
		Round: round, MaxRounds: maxRounds,
	}
	if round >= maxRounds {
		res.Summary = fmt.Sprintf("[CI QUARANTINE %d/%d] CI run %s failed", round, maxRounds, runID)
		return res, fmt.Errorf("[CI QUARANTINE %d/%d] GitHub Actions run %s (%s) failed; unlock via `sen status --approve` after reviewing:\n%s",
			round, maxRounds, runID, target.URL, displayLog)
	}
	res.Summary = fmt.Sprintf("[CI AUTO-FIX ROUND %d/%d] CI run %s failed", round, maxRounds, runID)
	return res, fmt.Errorf("[CI AUTO-FIX ROUND %d/%d] GitHub Actions run %s (%s) failed — fix locally, run `sen verify`, then retry `sen done --push --watch-ci`:\n%s",
		round, maxRounds, runID, target.URL, displayLog)
}

// pollWorkflowRunsForCommit truy vấn `gh run list --commit <sha>` để lấy danh sách workflow run của commit vừa đẩy.
func pollWorkflowRunsForCommit(ctx context.Context, root, headSHA string, runner GHCommandRunner) ([]ghRunItem, error) {
	maxAttempts := 1
	// Khi dùng runner gh thật, chờ ngắn nếu GitHub chưa kịp đăng ký workflow run ngay sau push.
	if fmt.Sprintf("%p", runner) == fmt.Sprintf("%p", runDirectGH) {
		maxAttempts = 12
	}
	for attempt := 0; attempt < maxAttempts; attempt++ {
		out, code, err := runner(ctx, root, 30*time.Second,
			"run", "list", "--commit", headSHA, "--limit", "5", "--json", "databaseId,status,conclusion,name,url")
		if err != nil || code != 0 {
			return nil, fmt.Errorf("gh run list failed (ensure `gh` is installed and authenticated via `gh auth login`): %s (%v)", redact.ScrubText(out), err)
		}
		var items []ghRunItem
		if strings.TrimSpace(out) != "" {
			if jErr := json.Unmarshal([]byte(out), &items); jErr != nil {
				return nil, fmt.Errorf("parse gh run list JSON: %w", jErr)
			}
		}
		if len(items) > 0 || attempt == maxAttempts-1 {
			return items, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(5 * time.Second):
		}
	}
	return nil, nil
}

// runDirectGH thực thi trực tiếp nhị phân `gh` (chỉ cho phép truyền qua GH_TOKEN/GITHUB_TOKEN/GH_HOST và không dùng shell).
func runDirectGH(ctx context.Context, root string, timeout time.Duration, args ...string) (string, int, error) {
	ghBin, err := ResolveSafeBinary("gh", DefaultAllowedBinaries(), root)
	if err != nil {
		return "", -1, err
	}
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(tctx, ghBin, args...)
	cmd.Dir = root
	cmd.Env = redact.FilterEnvWithExtraAllow(os.Environ(), []string{"GH_TOKEN", "GITHUB_TOKEN", "GH_HOST"})
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	runErr := cmd.Run()
	exitCode := 0
	if runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
		}
	}
	return buf.String(), exitCode, runErr
}

// hasGitHubWorkflows kiểm tra kho mã có ít nhất một tệp cấu hình workflow (.yml/.yaml) trong .github/workflows/ hay không.
func hasGitHubWorkflows(root string) bool {
	wfDir := filepath.Join(root, ".github", "workflows")
	entries, err := os.ReadDir(wfDir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		lower := strings.ToLower(e.Name())
		if strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml") {
			return true
		}
	}
	return false
}

// appendCIEvidence ghi bản ghi CI_PASS/CI_FAIL vào chuỗi băm evidence và cập nhật chữ ký neo HMAC ledger.hmac.
func appendCIEvidence(st *storage.Store, root, cmdLine string, exitCode int, redactedOut string) {
	if st == nil {
		return
	}
	ev, err := st.AppendEvidence(CIGateTaskID, cmdLine, "CI", 0, exitCode, redactedOut)
	if err == nil {
		if lastGov, gErr := st.LastGovernanceHash(); gErr == nil {
			_ = workspace.WriteLedgerAnchor(root, ev.EntryHash, lastGov)
		}
	}
}
