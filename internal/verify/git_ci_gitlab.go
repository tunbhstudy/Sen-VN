// Tệp git_ci_gitlab.go bổ sung hỗ trợ theo dõi GitLab CI Pipeline (`glab`) cho `sen done --watch-ci` với ẩn bí mật và chốt chặn Quarantine 3/3.
package verify

import (
	"bytes"
	"context"
	"encoding/json"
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

// gitlabPipelineItem ánh xạ JSON trả về từ `glab ci list -F json` hoặc API pipeline GitLab.
type gitlabPipelineItem struct {
	ID     int64  `json:"id"`
	SHA    string `json:"sha"`
	Status string `json:"status"`
	WebURL string `json:"web_url"`
}

// hasGitLabCI kiểm tra kho mã có tệp cấu hình `.gitlab-ci.yml` ở gốc dự án hay không.
func hasGitLabCI(root string) bool {
	info, err := os.Stat(filepath.Join(root, ".gitlab-ci.yml"))
	return err == nil && !info.IsDir()
}

// runDirectGlab gọi trực tiếp nhị phân `glab` (không qua shell) với bộ lọc môi trường sạch.
func runDirectGlab(ctx context.Context, root string, timeout time.Duration, args ...string) (string, int, error) {
	glabBin, err := exec.LookPath("glab")
	if err != nil {
		return "", -1, fmt.Errorf("glab CLI not found on PATH: %w", err)
	}
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(tctx, glabBin, args...)
	cmd.Dir = root
	cmd.Env = redact.FilterEnv(os.Environ())
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	runErr := cmd.Run()
	code := 0
	if runErr != nil {
		if ee, ok := runErr.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			code = -1
		}
	}
	return buf.String(), code, runErr
}

// watchGitLabCIWithRunner theo dõi trạng thái GitLab CI pipeline cho commit headSHA, ẩn bí mật log lỗi và chốt Quarantine 3/3.
func watchGitLabCIWithRunner(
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
	if runner == nil {
		runner = runDirectGlab
	}

	// Bước 1: Kiểm tra trần CI Quarantine trước khi gọi glab để ngăn vòng lặp sửa CI vô tận.
	failedBefore, err := workspace.ConsumeQuarantineResetForAttempt(st, root, CIGateTaskID)
	if err != nil {
		return nil, err
	}
	if failedBefore >= maxRounds {
		return &CIResult{
			Status: "FAIL", Round: failedBefore, MaxRounds: maxRounds,
			Summary: fmt.Sprintf("[CI QUARANTINE %d/%d] blocked until human approval", failedBefore, maxRounds),
		}, fmt.Errorf("[CI QUARANTINE %d/%d] bounded CI repair loop exceeded; inspect GitLab CI failure and run `sen status --approve` to unlock", failedBefore, maxRounds)
	}

	// Bước 2: Tra cứu pipeline gắn với commit headSHA (hoặc mới nhất) qua `glab ci list -F json`.
	out, code, runErr := runner(ctx, root, 45*time.Second, "ci", "list", "-F", "json")
	if runErr != nil || code != 0 {
		return nil, fmt.Errorf("glab ci list failed (exit=%d): %s", code, redact.ScrubText(strings.TrimSpace(out)))
	}
	var pipes []gitlabPipelineItem
	if jErr := json.Unmarshal([]byte(strings.TrimSpace(out)), &pipes); jErr != nil || len(pipes) == 0 {
		return &CIResult{Status: "SKIPPED", Summary: "no GitLab CI pipeline found for commit " + headSHA, MaxRounds: maxRounds}, nil
	}
	target := pickGitLabPipeline(pipes, headSHA)
	if target == nil {
		return &CIResult{Status: "SKIPPED", Summary: "no GitLab CI pipeline matched commit " + headSHA, MaxRounds: maxRounds}, nil
	}
	pipeID := strconv.FormatInt(target.ID, 10)

	// Bước 3: Theo dõi trạng thái hoàn tất của pipeline nếu đang chạy, rồi ghi bằng chứng PASS hoặc FAIL vào sổ cái.
	status := strings.ToLower(strings.TrimSpace(target.Status))
	watchOut := ""
	if status != "success" && status != "failed" && status != "canceled" {
		wOut, wCode, wErr := runner(ctx, root, 10*time.Minute, "ci", "status", "--live")
		watchOut = wOut
		if wErr == nil && wCode == 0 {
			status = "success"
		} else {
			status = "failed"
		}
	}
	if status == "success" {
		scrubbed := redact.ScrubText(fmt.Sprintf("GITLAB_CI_PASS pipeline=%s url=%s", pipeID, target.WebURL))
		appendCIEvidence(st, root, "glab ci status --live", 0, scrubbed)
		workspace.ClearQuarantineReset(root, CIGateTaskID)
		return &CIResult{
			Status: "PASS", RunID: pipeID, RunURL: target.WebURL, MaxRounds: maxRounds,
			Summary: fmt.Sprintf("GitLab CI PASS (pipeline=%s: %s)", pipeID, target.WebURL),
		}, nil
	}

	rawTrace, _, _ := runner(ctx, root, 60*time.Second, "ci", "trace", pipeID)
	cleanLog := redact.ScrubText(strings.TrimSpace(rawTrace))
	if cleanLog == "" {
		cleanLog = redact.ScrubText(strings.TrimSpace(watchOut))
	}
	round := failedBefore + 1
	appendCIEvidence(st, root, "glab ci status --live", 1, fmt.Sprintf("GITLAB_CI_FAIL round=%d/%d pipeline=%s url=%s\n%s", round, maxRounds, pipeID, target.WebURL, cleanLog))
	res := &CIResult{
		Status: "FAIL", RunID: pipeID, RunURL: target.WebURL, FailedLog: cleanLog,
		Round: round, MaxRounds: maxRounds,
		Summary: fmt.Sprintf("GitLab CI FAIL round %d/%d (pipeline=%s)", round, maxRounds, pipeID),
	}
	if round >= maxRounds {
		return res, fmt.Errorf("[CI QUARANTINE %d/%d] GitLab CI failed %d consecutive rounds (pipeline=%s)", round, maxRounds, round, pipeID)
	}
	return res, fmt.Errorf("GitLab CI failed (round %d/%d, pipeline=%s)", round, maxRounds, pipeID)
}

// pickGitLabPipeline chọn pipeline khớp headSHA (ưu tiên khớp đầy đủ hoặc tiền tố SHA).
func pickGitLabPipeline(pipes []gitlabPipelineItem, headSHA string) *gitlabPipelineItem {
	want := strings.ToLower(strings.TrimSpace(headSHA))
	for i := range pipes {
		got := strings.ToLower(strings.TrimSpace(pipes[i].SHA))
		if want == "" || got == want || (len(want) >= 7 && strings.HasPrefix(got, want)) {
			return &pipes[i]
		}
	}
	return nil
}
