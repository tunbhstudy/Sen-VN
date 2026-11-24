// Tệp git_push.go cài đặt cơ chế Trust-Once Per-Project Auto-Push cho nhánh main/master và stage/commit/push an toàn theo SEN-STD-CI-001.
package verify

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/developerfs0110/Sen-VN/internal/redact"
	"github.com/developerfs0110/Sen-VN/internal/storage"
	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// GitPushOptions gom nhóm cấu hình cho thao tác commit và push an toàn trong lệnh sen done --push.
type GitPushOptions struct {
	AllowMain    bool
	Force        bool
	CommitMsg    string
	WorkflowTier string
	SkipHygiene  bool
}

// isProtectedGitBranch kiểm tra nhánh đích có thuộc danh sách nhánh bảo vệ (main/master) hay không.
func isProtectedGitBranch(branch string) bool {
	b := strings.ToLower(strings.TrimSpace(branch))
	return b == "main" || b == "master"
}

// isForbiddenSecretStagePath chặn tuyệt đối việc stage/commit tệp .env, khóa riêng hoặc chứng chỉ bí mật.
func isForbiddenSecretStagePath(rel string) bool {
	norm := strings.ToLower(filepath.ToSlash(strings.TrimSpace(rel)))
	base := filepath.Base(norm)
	if base == ".env" || strings.HasPrefix(base, ".env.") || base == "id_rsa" || base == "id_ed25519" {
		return true
	}
	for _, ext := range []string{".pem", ".key", ".p12", ".pfx", ".jks"} {
		if strings.HasSuffix(base, ext) {
			return true
		}
	}
	return false
}

// runDirectGit thực thi nhị phân git trực tiếp qua exec.CommandContext (không dùng shell) và trả về đầu ra đã cắt trắng.
func runDirectGit(ctx context.Context, root string, timeout time.Duration, args ...string) (string, error) {
	gitBin, err := ResolveSafeBinary("git", []string{"git"}, root)
	if err != nil {
		return "", err
	}
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(tctx, gitBin, args...)
	cmd.Dir = root
	cmd.Env = redact.FilterEnv(os.Environ())
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	if err := cmd.Run(); err != nil {
		return redact.ScrubText(strings.TrimSpace(buf.String())), fmt.Errorf("git %s: %w (%s)", strings.Join(args, " "), err, redact.ScrubText(strings.TrimSpace(buf.String())))
	}
	return strings.TrimSpace(buf.String()), nil
}

// ApproveAutoPushMain ghim quyền tự động push lên nhánh main/master cho đúng URL remote origin hiện tại và ký HMAC cấp OS.
func ApproveAutoPushMain(ctx context.Context, root string) (string, string, error) {
	branch, err := runDirectGit(ctx, root, 15*time.Second, "rev-parse", "--abbrev-ref", "HEAD")
	if err != nil {
		return "", "", err
	}
	if !isProtectedGitBranch(branch) {
		branch = "main"
	}
	remoteURL, err := runDirectGit(ctx, root, 15*time.Second, "remote", "get-url", "origin")
	if err != nil || strings.TrimSpace(remoteURL) == "" {
		return "", "", fmt.Errorf("cannot approve Trust-Once main push: git remote 'origin' missing (%v)", err)
	}

	cfg, exists, err := workspace.VerifySignedConfig(root)
	if err != nil {
		return "", "", err
	}
	var updated workspace.RuntimeConfig
	if exists && cfg != nil {
		updated = *cfg
	} else {
		updated = workspace.RuntimeConfig{
			Version:         "1.4",
			AllowedBinaries: DefaultAllowedBinaries(),
			TimeoutSeconds:  120,
			DomainProfile:   "auto",
		}
	}
	updated.GitAutoPushMain = true
	updated.GitMainApprovedRemoteURL = strings.TrimSpace(remoteURL)
	updated.GitMainApprovedBranch = strings.TrimSpace(branch)
	if err := workspace.SaveSignedConfig(root, updated); err != nil {
		return "", "", err
	}
	return updated.GitMainApprovedRemoteURL, updated.GitMainApprovedBranch, nil
}

// RevokeAutoPushMain thu hồi ngay quyền tự động push lên main/master và ký lại .sen/config.hmac.
func RevokeAutoPushMain(root string) error {
	cfg, exists, err := workspace.VerifySignedConfig(root)
	if err != nil {
		return err
	}
	if !exists || cfg == nil {
		return nil
	}
	cfg.GitAutoPushMain = false
	cfg.GitMainApprovedRemoteURL = ""
	cfg.GitMainApprovedBranch = ""
	return workspace.SaveSignedConfig(root, *cfg)
}

// StageCommitAndPush kiểm tra điều kiện Trust-Once, chỉ stage các tệp thuộc scope đã VERIFIED + state docs, commit và đẩy lên origin.
func StageCommitAndPush(
	ctx context.Context,
	st *storage.Store,
	root string,
	cfg workspace.RuntimeConfig,
	opts GitPushOptions,
) (headSHA string, branch string, err error) {
	// 1. Phanh an toàn tuyệt đối: không bao giờ cho phép force push trong luồng tự động.
	if opts.Force {
		return "", "", errors.New("SEN-STD-CI-001 CI-GIT-03: force push (--force) is forbidden in automated sen done --push")
	}
	branch, err = runDirectGit(ctx, root, 15*time.Second, "rev-parse", "--abbrev-ref", "HEAD")
	if err != nil {
		return "", "", err
	}
	if branch == "" || branch == "HEAD" {
		return "", "", errors.New("cannot push from detached HEAD; checkout a branch first")
	}
	remoteURL, err := runDirectGit(ctx, root, 15*time.Second, "remote", "get-url", "origin")
	if err != nil || strings.TrimSpace(remoteURL) == "" {
		return "", "", fmt.Errorf("git remote 'origin' not configured: %w", err)
	}

	// 2. Áp dụng cổng Trust-Once khi đẩy lên nhánh bảo vệ main/master.
	if isProtectedGitBranch(branch) {
		if strings.EqualFold(opts.WorkflowTier, "WF_CRITICAL") && !opts.AllowMain {
			return "", "", fmt.Errorf("SSDS §21 WF_CRITICAL brake: pushing to %q requires explicit human confirmation (`--allow-main`)", branch)
		}
		if opts.AllowMain {
			// Người dùng vừa xác nhận qua PreToolUse force_ask -> tự động ghi nhận Trust-Once cho các lần sau (trừ WF_CRITICAL).
			if !strings.EqualFold(opts.WorkflowTier, "WF_CRITICAL") {
				if _, _, aErr := ApproveAutoPushMain(ctx, root); aErr != nil {
					return "", "", aErr
				}
			}
		} else {
			if !cfg.GitAutoPushMain {
				return "", "", fmt.Errorf("SEN-STD-CI-001 Trust-Once Gate: pushing to %q is not yet approved for this project; run `sen done --push --allow-main` or `sen status --approve-auto-push-main` once to grant permanent project approval", branch)
			}
			// Kiểm tra HMAC toàn vẹn và chống đổi URL remote sang kho khác.
			verifiedCfg, exists, vErr := workspace.VerifySignedConfig(root)
			if vErr != nil || !exists || verifiedCfg == nil || !verifiedCfg.GitAutoPushMain {
				return "", "", fmt.Errorf("SEN-STD-CI-001 Trust-Once Gate: signed config verification failed (%v)", vErr)
			}
			if strings.TrimSpace(verifiedCfg.GitMainApprovedRemoteURL) != strings.TrimSpace(remoteURL) {
				return "", "", fmt.Errorf("SEN-STD-CI-001 remote drift detected: approved remote %q does not match live origin %q; re-approve via `--allow-main`",
					verifiedCfg.GitMainApprovedRemoteURL, remoteURL)
			}
			if !strings.EqualFold(strings.TrimSpace(verifiedCfg.GitMainApprovedBranch), strings.TrimSpace(branch)) {
				return "", "", fmt.Errorf("SEN-STD-CI-001 branch mismatch: approved %q vs current %q; re-approve via `--allow-main`",
					verifiedCfg.GitMainApprovedBranch, branch)
			}
		}
	}

	// 3. Gom chính xác danh sách tệp thuộc scope_files đã VERIFIED + state docs quản trị (cấm git add -A và chặn tuyệt đối tệp bí mật/rác).
	stagePaths, err := collectVerifiedStagePaths(ctx, st, root, opts.WorkflowTier)
	if err != nil {
		return "", "", err
	}
	if len(stagePaths) > 0 {
		addArgs := append([]string{"add", "--"}, stagePaths...)
		if _, err := runDirectGit(ctx, root, 30*time.Second, addArgs...); err != nil {
			return "", "", err
		}
	}

	// Kiểm tra cổng vệ sinh kho mã CI-CLEAN-01 (chặn rác .sen/, .agents/, .claude/, __pycache__/, *.pyc và tệp trạng thái cá nhân ở WF_FAST).
	if !opts.SkipHygiene {
		hRep, hErr := ScanRepoHygiene(ctx, root, opts.WorkflowTier)
		if hErr != nil {
			return "", "", hErr
		}
		if err := formatHygieneBlockError(hRep); err != nil {
			return "", "", err
		}
	}

	// Chỉ commit khi chỉ mục git thực sự có thay đổi đã stage và không chứa bất kỳ tệp bí mật hoặc .sen/ nào đã stage sẵn.
	stagedDiff, _ := runDirectGit(ctx, root, 15*time.Second, "diff", "--cached", "--name-only")
	if strings.TrimSpace(stagedDiff) != "" {
		for _, line := range strings.Split(stagedDiff, "\n") {
			p := filepath.ToSlash(strings.TrimSpace(line))
			if p == "" {
				continue
			}
			lowerP := strings.ToLower(p)
			if lowerP == ".sen" || strings.HasPrefix(lowerP, ".sen/") || isForbiddenSecretStagePath(p) {
				return "", "", fmt.Errorf("SEN-STD-CI-001 CI-GIT-01: pre-staged forbidden file %q in git index blocks commit/push", p)
			}
		}
		msg := strings.TrimSpace(opts.CommitMsg)
		if msg == "" {
			msg = buildAutoCommitMessage(st)
		}
		if _, err := runDirectGit(ctx, root, 30*time.Second, "commit", "-m", msg); err != nil {
			return "", "", err
		}
	}

	// 4. Đẩy lên remote origin và ghi dấu bằng chứng GIT_PUSH vào chuỗi băm evidence.
	pushOut, err := runDirectGit(ctx, root, 90*time.Second, "push", "-u", "origin", branch)
	if err != nil {
		return "", "", err
	}
	headSHA, err = runDirectGit(ctx, root, 15*time.Second, "rev-parse", "HEAD")
	if err != nil {
		return "", "", err
	}
	if st != nil {
		ev, eErr := st.AppendEvidence(FinalGateTaskID, fmt.Sprintf("git push -u origin %s", branch), "RUN", 0, 0,
			redact.ScrubText(fmt.Sprintf("pushed %s -> origin/%s\n%s", headSHA, branch, pushOut)))
		if eErr == nil {
			if lastGov, gErr := st.LastGovernanceHash(); gErr == nil {
				_ = workspace.WriteLedgerAnchor(root, ev.EntryHash, lastGov)
			}
		}
	}
	return headSHA, branch, nil
}

// collectVerifiedStagePaths thu thập các tệp thuộc scope_files của các task VERIFIED (gồm cả tệp đã xóa hợp lệ) và state docs phù hợp theo quy trình, từ chối mọi tệp bí mật.
func collectVerifiedStagePaths(ctx context.Context, st *storage.Store, root, workflowTier string) ([]string, error) {
	seen := make(map[string]bool)
	var out []string
	addPath := func(rel string, includeDeleted bool) error {
		norm := filepath.ToSlash(filepath.Clean(rel))
		if norm == "." || norm == "" || strings.HasPrefix(strings.ToLower(norm), ".sen/") {
			return nil
		}
		if isForbiddenSecretStagePath(norm) {
			return fmt.Errorf("SEN-STD-CI-001 CI-GIT-01: forbidden secret file %q cannot be staged or committed", norm)
		}
		if seen[strings.ToLower(norm)] {
			return nil
		}
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(norm))); err == nil {
			seen[strings.ToLower(norm)] = true
			out = append(out, norm)
		} else if includeDeleted && os.IsNotExist(err) {
			if _, lsErr := runDirectGit(ctx, root, 10*time.Second, "ls-files", "--error-unmatch", "--", norm); lsErr == nil {
				seen[strings.ToLower(norm)] = true
				out = append(out, norm)
			}
		}
		return nil
	}

	// Gom đường dẫn thuộc scope_files của các task đã VERIFIED (gồm cả tệp đã xóa hợp lệ trên Git) và loại trừ tệp bí mật.
	if st != nil {
		tasks, err := st.ListTasks()
		if err != nil {
			return nil, err
		}
		for _, t := range tasks {
			if t.Status != "VERIFIED" {
				continue
			}
			for _, sf := range t.ScopeFiles {
				if err := addPath(sf, true); err != nil {
					return nil, err
				}
			}
		}
	}
	// Ở chế độ WF_FAST cá nhân chỉ tự stage CHANGELOG.md (không đẩy PROJECT_STATUS/ROADMAP/TASKS nội bộ); các quy trình nhóm giữ đủ hồ sơ SSDS.
	stateDocs := []string{"PROJECT_STATUS.md", "ROADMAP.md", "TASKS.md", "CHANGELOG.md", "docs/traceability-matrix.md"}
	if strings.EqualFold(strings.TrimSpace(workflowTier), "WF_FAST") {
		stateDocs = []string{"CHANGELOG.md"}
	}
	for _, stateDoc := range stateDocs {
		_ = addPath(stateDoc, false)
	}
	return out, nil
}

// buildAutoCommitMessage sinh thông điệp commit ngắn gọn từ mã các task VERIFIED gần nhất.
func buildAutoCommitMessage(st *storage.Store) string {
	if st == nil {
		return "chore(sen): verified delivery"
	}
	tasks, err := st.ListTasks()
	if err != nil || len(tasks) == 0 {
		return "chore(sen): verified delivery"
	}
	var ids []string
	for _, t := range tasks {
		if t.Status == "VERIFIED" {
			ids = append(ids, t.ID)
		}
	}
	if len(ids) == 0 {
		return "chore(sen): verified delivery"
	}
	if len(ids) > 4 {
		ids = ids[len(ids)-4:]
	}
	return fmt.Sprintf("feat(sen): verified delivery (%s)", strings.Join(ids, ", "))
}
