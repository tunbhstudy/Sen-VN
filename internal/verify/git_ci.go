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
	if maxRounds <= 0 || maxRounds > workspace.MaxRepairRounds {
		maxRounds = workspace.MaxRepairRounds
	}
	// Ưu tiên GitHub Actions nếu có .github/workflows/*.yml; ngược lại nếu có .gitlab-ci.yml thì tự động chuyển sang theo dõi GitLab CI (glab).
	if !hasGitHubWorkflows(root) {
		if hasGitLabCI(root) {
			return watchGitLabCIWithRunner(ctx, st, root, cfg, headSHA, runDirectGlab)
		}
		return &CIResult{Status: "SKIPPED", Summary: "no .github/workflows/*.yml or .gitlab-ci.yml found", MaxRounds: maxRounds}, nil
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
	// 3. Theo dõi toàn bộ các workflow run gắn với commit headSHA (chỉ PASS khi tất cả đều thành công).
	var passedIDs []string
	var firstURL string
	var failedRun *ghRunItem
	var failedWatchOut string
	for i := range runs {
		target := runs[i]
		if firstURL == "" {
			firstURL = target.URL
		}
		runID := strconv.FormatInt(target.DatabaseID, 10)
		watchOut, watchCode, watchErr := runner(ctx, root, 10*time.Minute, "run", "watch", runID, "--exit-status")
		if watchCode != 0 || watchErr != nil || isFailedCIConclusion(target.Conclusion) {
			failedRun = &target
			failedWatchOut = watchOut
			break
		}
		passedIDs = append(passedIDs, runID)
	}
	if failedRun == nil {
		joinedIDs := strings.Join(passedIDs, ",")
		scrubbed := redact.ScrubText(fmt.Sprintf("CI_PASS runs=%s url=%s", joinedIDs, firstURL))
		appendCIEvidence(st, root, fmt.Sprintf("gh run watch %s --exit-status", joinedIDs), 0, scrubbed)
		workspace.ClearQuarantineReset(root, CIGateTaskID)
		return &CIResult{
			Status: "PASS", RunID: passedIDs[0], RunURL: firstURL, MaxRounds: maxRounds,
			Summary: fmt.Sprintf("CI PASS (%d workflow(s) [%s]: %s)", len(passedIDs), joinedIDs, firstURL),
		}, nil
	}

	// 4. Có workflow CI thất bại: kéo log lỗi, ẩn toàn bộ bí mật bằng redact.ScrubText, lưu sổ cái và tăng bộ đếm vòng sửa CI.
	runID := strconv.FormatInt(failedRun.DatabaseID, 10)
	rawFailLog, _, _ := runner(ctx, root, 60*time.Second, "run", "view", runID, "--log-failed")
	cleanLog := redact.ScrubText(strings.TrimSpace(rawFailLog))
	if cleanLog == "" {
		cleanLog = redact.ScrubText(strings.TrimSpace(failedWatchOut))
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
		fmt.Sprintf("CI_FAIL round=%d/%d run=%s url=%s\n%s", round, maxRounds, runID, failedRun.URL, storedLog))

	res := &CIResult{
		Status: "FAIL", RunID: runID, RunURL: failedRun.URL, FailedLog: displayLog,
		Round: round, MaxRounds: maxRounds,
	}
	if round >= maxRounds {
		res.Summary = fmt.Sprintf("[CI QUARANTINE %d/%d] CI run %s failed", round, maxRounds, runID)
		return res, fmt.Errorf("[CI QUARANTINE %d/%d] GitHub Actions run %s (%s) failed; unlock via `sen status --approve` after reviewing:\n%s",
			round, maxRounds, runID, failedRun.URL, displayLog)
	}
	res.Summary = fmt.Sprintf("[CI AUTO-FIX ROUND %d/%d] CI run %s failed", round, maxRounds, runID)
	return res, fmt.Errorf("[CI AUTO-FIX ROUND %d/%d] GitHub Actions run %s (%s) failed — fix locally, run `sen verify`, then retry `sen done --push --watch-ci`:\n%s",
		round, maxRounds, runID, failedRun.URL, displayLog)
}

// isFailedCIConclusion trả về true khi trạng thái kết luận của một GitHub Actions run không đạt yêu cầu.
func isFailedCIConclusion(conclusion string) bool {
	switch strings.ToLower(strings.TrimSpace(conclusion)) {
	case "failure", "cancelled", "timed_out", "action_required", "startup_failure":
		return true
	default:
		return false
	}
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
	ghBin, err := ResolveSafeBinary("gh", []string{"gh"}, root)
	if err != nil {
		return "", -1, err
	}
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Chạy tiến trình con gh với ngữ cảnh timeout, chỉ truyền biến xác thực GitHub tối thiểu và gom mã thoát tường minh.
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
