// Tệp commands_exec.go cài đặt các lệnh kiểm chứng, hoàn tác, cổng nghiệm thu cuối và tra cứu trạng thái (verify, undo, done, status).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/developerfs0110/Sen-VN/internal/autonomy"
	"github.com/developerfs0110/Sen-VN/internal/bridge"
	"github.com/developerfs0110/Sen-VN/internal/ssds"
	"github.com/developerfs0110/Sen-VN/internal/storage"
	"github.com/developerfs0110/Sen-VN/internal/verify"
	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// cmdVerify kiểm tra tính toàn vẹn phạm vi tệp, giới hạn <= 3 vòng sửa lỗi, chạy binary kiểm thử, kiểm định Comment/SEO/Security và nhắc đóng pha.
func cmdVerify(cwd string, args []string, stdout io.Writer) error {
	// Bước 1: Mở sổ cái dự án, phân tích tham số dòng lệnh và kiểm tra khuôn dạng mã task hợp lệ.
	root := resolveProjectRoot(cwd)
	st, err := openExistingStore(root)
	if err != nil {
		return err
	}
	defer st.Close()

	before, cmdArgs := splitDoubleDash(args)
	reordered := reorderFlagsFirst(before, nil)
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	skipSEO := fs.Bool("skip-seo", false, "bypass SEN-STD-SEO-001 web SEO checks for this verify run (requires human force_ask)")
	skipComments := fs.Bool("skip-comments", false, "bypass SEN-STD-CODE-001 comment checks for this verify run (requires human force_ask)")
	skipSecurity := fs.Bool("skip-security", false, "bypass SEN-STD-SEC-001 security & adversarial checks for this verify run (requires human force_ask)")
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if len(fs.Args()) == 0 || strings.TrimSpace(fs.Args()[0]) == "" {
		return errors.New("usage: sen verify <task_id> [--skip-seo] [--skip-comments] [--skip-security] -- <bin> [args...]")
	}
	taskID := strings.TrimSpace(fs.Args()[0])
	if err := workspace.ValidateTaskID(taskID); err != nil {
		return err
	}
	// Bước 2: Chạy kiểm thử kèm bộ chuẩn Comment/SEO/Security và phát chỉ thị thúc đóng pha SDLC nếu đã đủ 100% yêu cầu.
	cfg, err := loadConfig(root)
	if err != nil {
		return err
	}
	vOpts := verify.VerifyOptions{
		DomainProfile:    workspace.ResolveDomainProfile(root, cfg.DomainProfile),
		SEOStandard:      cfg.SEOStandard,
		CommentStandard:  cfg.CommentStandard,
		WebGuardStandard: cfg.WebGuardStandard,
		SecurityStandard: "auto",
		SkipSEO:          *skipSEO,
		SkipComments:     *skipComments,
		SkipSecurity:     *skipSecurity,
	}
	ev, err := verify.RunTaskVerificationWithOpts(
		context.Background(), st, root, taskID, cfg.AllowedBinaries, cmdArgs, time.Duration(cfg.TimeoutSeconds)*time.Second, vOpts,
	)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "VERIFIED %s: strength=%s tests_ran=%d hash=%s\n",
		taskID, ev.Strength, ev.TestsRan, workspace.ShortHash(ev.EntryHash))
	if closureHint := bridge.RecordAndFormatPostVerifyClosure(st, root); closureHint != "" {
		fmt.Fprint(stdout, closureHint)
	}
	return nil
}

// cmdUndo khôi phục chính xác từng byte cho task đang OPEN từ bản sao lưu snapshot và xóa cờ cách ly Quarantine.
func cmdUndo(cwd string, args []string, stdout io.Writer) error {
	root := resolveProjectRoot(cwd)
	st, err := openExistingStore(root)
	if err != nil {
		return err
	}
	defer st.Close()

	taskID := ""
	if len(args) > 0 {
		taskID = strings.TrimSpace(args[0])
	}
	if taskID == "" {
		tasks, err := st.ListTasks()
		if err != nil {
			return err
		}
		for _, t := range tasks {
			if t.Status == "OPEN" {
				taskID = t.ID
				break
			}
		}
		if taskID == "" {
			return errors.New("no OPEN task found to undo")
		}
	} else if err := workspace.ValidateTaskID(taskID); err != nil {
		return err
	}
	restored, err := workspace.UndoTask(st, root, taskID)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Undid task %s (restored/cleaned %d paths: %v)\n", taskID, len(restored), restored)
	return nil
}

// resolveDoneSuiteArgs áp đặt cổng G9 cho `sen done`: luôn ưu tiên `project_verify_cmd` đã ký, chặn ghi đè dưới tự hành/mission và chặn thu hẹp bộ test bằng cờ lọc (-run/-k/--grep).
func resolveDoneSuiteArgs(root string, cfg Config, suiteArgs []string) ([]string, error) {
	if len(suiteArgs) == 0 {
		return cfg.ProjectVerifyCmd, nil
	}
	if len(cfg.ProjectVerifyCmd) == 0 {
		return suiteArgs, nil
	}
	if equalStringSlices(suiteArgs, cfg.ProjectVerifyCmd) {
		return suiteArgs, nil
	}
	if insideMission() || bridge.AutonomyEnabled(root) {
		return nil, fmt.Errorf("G9 Verify Suite Gate: cannot override signed `project_verify_cmd` (%s) during autonomy/mission; omit `-- <suite>` to run the full signed suite", strings.Join(cfg.ProjectVerifyCmd, " "))
	}
	if hasNarrowingTestFilter(suiteArgs) && !hasNarrowingTestFilter(cfg.ProjectVerifyCmd) {
		return nil, fmt.Errorf("G9 Verify Suite Gate: cannot narrow final `sen done` suite with filter flags when signed `project_verify_cmd` (%s) is configured", strings.Join(cfg.ProjectVerifyCmd, " "))
	}
	return suiteArgs, nil
}

// equalStringSlices so sánh chính xác hai lát chuỗi theo từng phần tử.
func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// hasNarrowingTestFilter phát hiện các cờ thu hẹp phạm vi chạy test phổ biến (-run, -k, -t, --grep, --testNamePattern, --filter).
func hasNarrowingTestFilter(args []string) bool {
	for _, raw := range args {
		tok := strings.ToLower(strings.TrimSpace(raw))
		for _, prefix := range []string{"-run", "--run", "-k", "-t", "--grep", "-g", "--testnamepattern", "--filter"} {
			if tok == prefix || strings.HasPrefix(tok, prefix+"=") {
				return true
			}
		}
	}
	return false
}

// cmdDone thực thi cổng nghiệm thu đa chuyên ngành, SEO/Comment/Security, tùy chọn auto-push Git Trust-Once và vòng theo dõi CI giới hạn.
func cmdDone(cwd string, args []string, stdout io.Writer) error {
	// Bước 1: Mở sổ cái dự án và phân tích đầy đủ các cờ điều khiển nghiệm thu, vệ sinh kho mã và Git/CI.
	root := resolveProjectRoot(cwd)
	st, err := openExistingStore(root)
	if err != nil {
		return err
	}
	defer st.Close()

	before, suiteArgs := splitDoubleDash(args)
	reordered := reorderFlagsFirst(before, map[string]bool{"commit-msg": true, "max-ci-rounds": true})
	fs := flag.NewFlagSet("done", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	skipSEO := fs.Bool("skip-seo", false, "bypass SEN-STD-SEO-001 gate (requires human force_ask)")
	skipComments := fs.Bool("skip-comments", false, "bypass SEN-STD-CODE-001 gate (requires human force_ask)")
	skipSecurity := fs.Bool("skip-security", false, "bypass SEN-STD-SEC-001 gate (requires human force_ask)")
	skipHygiene := fs.Bool("skip-hygiene", false, "bypass SEN-STD-CI-001 CI-CLEAN-01 repo hygiene gate (requires human force_ask)")
	pushFlag := fs.Bool("push", false, "stage verified scope files, commit, and push to origin")
	allowMain := fs.Bool("allow-main", false, "grant Trust-Once auto-push approval for main/master on this project (requires human force_ask)")
	watchCI := fs.Bool("watch-ci", false, "watch GitHub Actions CI run after push with <= 3 bounded repair rounds")
	commitMsg := fs.String("commit-msg", "", "explicit git commit message when using --push")
	maxCIRounds := fs.Int("max-ci-rounds", 0, "override max bounded CI repair rounds (default 3)")
	if err := fs.Parse(reordered); err != nil {
		return err
	}

	// Đọc cấu hình đã ký HMAC và kiểm tra ràng buộc hợp lệ cho bộ test cuối (G9), --push trong mission và trần --max-ci-rounds <= 3.
	cfg, err := loadConfig(root)
	if err != nil {
		return err
	}
	suiteArgs, err = resolveDoneSuiteArgs(root, cfg, suiteArgs)
	if err != nil {
		return err
	}
	doPush := *pushFlag || cfg.GitAutoPush
	if doPush && insideMission() {
		return errors.New("refused inside mission: automatic push (`--push` / `git_auto_push`) is disabled inside `sen mission` until server-side CI evidence verification is enabled")
	}
	if *watchCI && !doPush {
		return errors.New("SEN-STD-CI-001: `--watch-ci` requires `--push` (or `git_auto_push: true` in `.sen/config.json`)")
	}
	doWatchCI := *watchCI || (doPush && cfg.GitWatchCI)
	if *maxCIRounds > workspace.MaxRepairRounds {
		return fmt.Errorf("SEN-STD-CI-001: `--max-ci-rounds` (%d) cannot exceed hard quarantine cap %d", *maxCIRounds, workspace.MaxRepairRounds)
	}
	if *maxCIRounds > 0 {
		cfg.MaxCIRepairRounds = *maxCIRounds
	}

	// Thực thi cổng kiểm định tổng thể (evidence, requirements, SEO, comments, security) và hoãn đóng P6 của WF_FAST cho tới khi push/CI thành công.
	opts := verify.DoneOptions{
		Version:              workspace.CurrentVersion,
		DomainProfile:        workspace.ResolveDomainProfile(root, cfg.DomainProfile),
		ExpressMode:          cfg.ExpressMode,
		Companions:           bridge.DetectCompanions(root).FormatCompact(),
		SEOStandard:          cfg.SEOStandard,
		CommentStandard:      cfg.CommentStandard,
		WebGuardStandard:     cfg.WebGuardStandard,
		SecurityStandard:     "auto",
		SkipSEO:              *skipSEO,
		SkipComments:         *skipComments,
		SkipSecurity:         *skipSecurity,
		DeferFastP6:          doPush,
		RequireSecurityAudit: doPush,
	}
	report, err := verify.EvaluateDoneGateWithOpts(
		context.Background(), st, root, cfg.AllowedBinaries, suiteArgs, time.Duration(cfg.TimeoutSeconds)*time.Second, opts,
	)
	if err != nil {
		return err
	}
	bridge.ClearClosurePending(root)
	fmt.Fprintf(stdout, "SEN DONE — 100%% Requirements Verified\n\n%s", report.TableText)

	// Nếu có --push: đẩy phạm vi đã VERIFIED theo cổng Trust-Once, theo dõi CI (nếu bật) rồi mới chốt P6 COMPLETED cho WF_FAST.
	if doPush {
		wfTier := ""
		if proj, _ := st.GetSSDSProject(); proj != nil {
			wfTier = proj.WorkflowTier
		}
		headSHA, branch, pErr := verify.StageCommitAndPush(context.Background(), st, root, cfg, verify.GitPushOptions{
			AllowMain:    *allowMain,
			CommitMsg:    *commitMsg,
			WorkflowTier: wfTier,
			SkipHygiene:  *skipHygiene,
		})
		if pErr != nil {
			return pErr
		}
		fmt.Fprintf(stdout, "\n[GIT PUSH] origin/%s @ %s\n", branch, workspace.ShortHash(headSHA))

		if doWatchCI {
			ciRes, ciErr := verify.WatchAndVerifyCI(context.Background(), st, root, cfg, headSHA)
			if ciErr != nil {
				return ciErr
			}
			fmt.Fprintf(stdout, "[CI %s] %s\n", ciRes.Status, ciRes.Summary)
		}
		if proj, _ := st.GetSSDSProject(); proj != nil && strings.EqualFold(proj.WorkflowTier, "WF_FAST") {
			if err := ssds.CompleteFastDonePhases(st, root, true); err != nil {
				return err
			}
			_ = ssds.SyncProjectStateFiles(st, root)
		}
	}
	return nil
}

// cmdStatus hiển thị tổng quan chuyên ngành, chế độ tự hành, luật, yêu cầu, task, Quarantine và mở khóa khi có --approve.
func cmdStatus(cwd string, args []string, stdout io.Writer) error {
	root := resolveProjectRoot(cwd)
	st, err := openExistingStore(root)
	if err != nil {
		return err
	}
	defer st.Close()

	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	approve := fs.Bool("approve", false, "approve all pending requirements and unlock quarantined OPEN tasks")
	express := fs.Bool("express", false, "toggle autonomous express mode")
	gcFlag := fs.Bool("gc", false, "garbage-collect closed task snapshots and orphaned .sen/objects")
	syncBaseline := fs.Bool("sync-baseline", false, "re-capture __BASELINE__ after external git pull/rebase (requires 0 OPEN tasks)")
	rekeyHMAC := fs.Bool("rekey-hmac", false, "re-sign .sen/config.hmac and .sen/ledger.hmac after verifying SHA-256 and SQLite chain integrity")
	approveAutoPushMain := fs.Bool("approve-auto-push-main", false, "grant Trust-Once auto-push approval for main/master on this project (requires human force_ask)")
	revokeAutoPushMain := fs.Bool("revoke-auto-push-main", false, "revoke Trust-Once auto-push approval for main/master on this project")
	cleanRepo := fs.Bool("clean-repo", false, "untrack CI-CLEAN-01 junk files from git index, remove cache dirs, and harden .gitignore (requires human force_ask)")
	autonomyFlag := fs.String("autonomy", "", "unattended autonomy: on|off (human-only; AI calls are always escalated)")
	decisionsFlag := fs.Bool("decisions", false, "list the deferred-decision queue and auto-approved audit log")
	decideFlag := fs.String("decide", "", "approve/reject deferred decisions: D-1=approve,D-2=reject or all=approve (human-only)")
	setTimeout := fs.Int("set-timeout", 0, "set the signed verify/done subprocess timeout in seconds (30-7200; requires human confirmation)")
	checkCIEvidence := fs.Bool("check-ci-evidence", false, "verify signed evidence chain and P6 security-audit PASS verdict for server-side CI gate (H2)")
	repairConfig := fs.Bool("repair-config", false, "human-only: show the diff, re-sign .sen/config.json with safe values (autonomy off) and archive the tamper log")
	acceptHooks := fs.Bool("accept-hooks", false, "human-only: list non-Sen PreToolUse/PermissionRequest hooks with full command and target files, then sign them after a typed confirmation code")
	keepCurrent := fs.Bool("keep-current", false, "with --repair-config: keep the current validly signed .sen/config.json (e.g. written by an older Sen) as the repair base")
	if err := fs.Parse(reorderFlagsFirst(args, map[string]bool{"autonomy": true, "decide": true, "set-timeout": true})); err != nil {
		return err
	}
	if *repairConfig && *acceptHooks {
		return fmt.Errorf("run `sen status --repair-config` and `sen status --accept-hooks` separately (each asks for its own confirmation)")
	}
	if *keepCurrent && !*repairConfig {
		return fmt.Errorf("--keep-current is only valid together with --repair-config")
	}
	// Lối phục hồi cấu hình hỏng/bị xóa chạy trước mọi bước nạp cấu hình khác (các bước đó sẽ thất bại khi chữ ký hỏng).
	if *repairConfig {
		return runRepairConfig(root, st, stdout, *keepCurrent)
	}
	// Ký nhận hook lạ: chỉ người dùng ở terminal, sau khi đã xem danh sách đầy đủ (review delta, D1).
	if *acceptHooks {
		return runAcceptHooks(root, stdout)
	}
	// Cổng kiểm chứng phía server CI (H2): xác thực chuỗi bằng chứng và biên bản P6 security-audit PASS rồi thoát ngay.
	if *checkCIEvidence {
		sum, cErr := verify.VerifyServerCIEvidence(st, root)
		if cErr != nil {
			return cErr
		}
		fmt.Fprintf(stdout, "CI EVIDENCE GATE PASS: evidence=%d verified_tasks=%d open_tasks=%d audit=%s (%s)\n",
			sum.EvidenceCount, sum.VerifiedTasks, sum.OpenTasks, sum.AuditVerdict, sum.AuditRef)
		return nil
	}
	// Điều khiển tự hành và hàng chờ quyết định trước khi in trạng thái tổng quan.
	if err := handleAutonomyFlags(root, *autonomyFlag, *decideFlag, *decisionsFlag, stdout); err != nil {
		return err
	}
	// Xử lý các tác vụ bảo mật/quản trị kho mã trước khi nạp và in trạng thái tổng quan.
	if *rekeyHMAC {
		if err := workspace.RekeyLegacyHMAC(root, st); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "Re-signed .sen/config.hmac and .sen/ledger.hmac cleanly.")
	}
	if flagVisited(fs, "set-timeout") {
		if err := applySetTimeout(root, *setTimeout, stdout); err != nil {
			return err
		}
	}
	if *approveAutoPushMain {
		// Cấp quyền Trust-Once push thẳng lên main/master là hạ trust: chỉ người ở terminal, kể cả khi tự hành tắt (Kiểm R1, P1).
		if gErr := requireHumanForLoosening("`sen status --approve-auto-push-main`", []string{"git_auto_push_main: grant Trust-Once auto-push to main/master"}); gErr != nil {
			return gErr
		}
		remoteURL, branch, aErr := verify.ApproveAutoPushMain(context.Background(), root)
		if aErr != nil {
			return aErr
		}
		fmt.Fprintf(stdout, "Approved Trust-Once auto-push to %s on remote %s (HMAC signed).\n", branch, remoteURL)
	}
	if *revokeAutoPushMain {
		if rErr := verify.RevokeAutoPushMain(root); rErr != nil {
			return rErr
		}
		fmt.Fprintln(stdout, "Revoked Trust-Once auto-push permission for main/master.")
	}
	if *cleanRepo {
		wfTier := ""
		if proj, _ := st.GetSSDSProject(); proj != nil {
			wfTier = proj.WorkflowTier
		}
		cRes, cErr := verify.CleanRepoHygiene(context.Background(), root, wfTier)
		if cErr != nil {
			return cErr
		}
		if len(cRes.AddedGitignore) > 0 {
			_ = workspace.AdvanceBaseline(st, root, []string{".gitignore"})
		}
		fmt.Fprintf(stdout, "Repo hygiene clean (CI-CLEAN-01): untracked=%d cache_dirs=%d gitignore_added=%d\n",
			len(cRes.UntrackedFromIndex), len(cRes.RemovedCacheDirs), len(cRes.AddedGitignore))
		if len(cRes.UntrackedFromIndex) > 0 {
			fmt.Fprintf(stdout, "  Untracked from Git index: %s\n", strings.Join(cRes.UntrackedFromIndex, ", "))
		}
		if len(cRes.RemovedCacheDirs) > 0 {
			fmt.Fprintf(stdout, "  Removed cache dirs: %s\n", strings.Join(cRes.RemovedCacheDirs, ", "))
		}
	}
	// Nạp cấu hình đã xác thực và xử lý mở khóa Quarantine/phê duyệt yêu cầu khi có cờ --approve.
	if err := applyExpressFlagIfVisited(root, fs, *express); err != nil {
		return err
	}
	cfg, err := loadConfig(root)
	if err != nil {
		return err
	}
	if *approve {
		if err := approveAndUnlockQuarantine(st, root, stdout); err != nil {
			return err
		}
	}
	// Dọn rác snapshot đóng (--gc) hoặc đồng bộ lại mốc __BASELINE__ (--sync-baseline) rồi kết xuất bảng trạng thái.
	if *gcFlag {
		rmDirs, rmObjs, gErr := workspace.GarbageCollectSnapshots(st, root)
		if gErr != nil {
			return gErr
		}
		fmt.Fprintf(stdout, "Garbage collected snapshots: removed %d closed task dirs, %d orphaned objects.\n", rmDirs, rmObjs)
	}
	if *syncBaseline {
		tasks, tErr := st.ListTasks()
		if tErr != nil {
			return tErr
		}
		for _, t := range tasks {
			if t.Status == "OPEN" {
				return fmt.Errorf("cannot --sync-baseline while task %q is OPEN (verify or undo it first)", t.ID)
			}
		}
		if err := workspace.CaptureBaseline(st, root); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "Re-captured workspace __BASELINE__ snapshot cleanly.")
	}
	renderStatusOverview(st, root, cfg, stdout)
	return nil
}

// Giới hạn cho `sen status --set-timeout`: đủ cho bộ test lớn nhưng không cho treo tiến trình vô hạn.
const (
	minVerifyTimeoutSeconds = 30
	maxVerifyTimeoutSeconds = 7200
)

// applySetTimeout ghi timeout_seconds mới vào cấu hình đã ký (chỉ khi cấu hình hiện tại xác minh được), thay cho việc sửa tay .sen/config.json.
func applySetTimeout(root string, seconds int, stdout io.Writer) error {
	if seconds < minVerifyTimeoutSeconds || seconds > maxVerifyTimeoutSeconds {
		return fmt.Errorf("--set-timeout must be between %d and %d seconds, got %d", minVerifyTimeoutSeconds, maxVerifyTimeoutSeconds, seconds)
	}
	cfg, err := loadConfig(root)
	if err != nil {
		return err
	}
	old := cfg.TimeoutSeconds
	cfg.TimeoutSeconds = seconds
	if err := saveConfig(root, cfg); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Verification timeout changed from %ds to %ds (signed).\n", old, seconds)
	return nil
}

// handleAutonomyFlags bật/tắt chế độ tự hành (ghi vào cấu hình ký HMAC), duyệt/từ chối quyết định bị hoãn và in hàng chờ quyết định.
func handleAutonomyFlags(root, autonomyVal, decideSpec string, listDecisions bool, stdout io.Writer) error {
	// Bước 1: Bật/tắt tự hành trong .sen/config.json (chữ ký HMAC được cập nhật bởi saveConfig).
	if v := strings.ToLower(strings.TrimSpace(autonomyVal)); v != "" {
		if v != "on" && v != "off" {
			return fmt.Errorf("invalid --autonomy %q (use on|off)", autonomyVal)
		}
		cfg, err := loadConfig(root)
		if err != nil {
			return err
		}
		cfg.Autonomy = v
		// Nonce mới cho mỗi lần bật/tắt: bản sao ngoài workspace của lần trước không còn khớp cấu hình hiện tại.
		nonce, nErr := newAutonomyNonce()
		if nErr != nil {
			return nErr
		}
		cfg.AutonomyNonce = nonce
		if err := saveConfig(root, cfg); err != nil {
			return err
		}
		// Sao trạng thái ra ngoài workspace (cạnh khóa HMAC) để cấu hình giả trong .sen không hạ được tự hành đã bật.
		if err := bridge.RecordAutonomyMirror(root, v == "on"); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Autonomy=%s: Sen sẽ %s.\n", v, map[string]string{
			"on":  "không bao giờ chặn chờ; chỉ hoãn nhóm schema DB/xóa dữ liệu, secret, thanh toán và tự phê duyệt quản trị vào hàng chờ",
			"off": "hỏi xác nhận trực tiếp như trước (chế độ có người giám sát)",
		}[v])
	}
	// Bước 2: Duyệt/từ chối các quyết định bị hoãn rồi in hàng chờ khi được yêu cầu.
	if strings.TrimSpace(decideSpec) != "" {
		q, err := autonomy.Load(root)
		if err != nil {
			return err
		}
		changed, err := q.Decide(decideSpec)
		if err != nil {
			return err
		}
		if err := q.Save(root); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Decisions updated: %s\n", strings.Join(changed, ", "))
	}
	if listDecisions {
		q, err := autonomy.Load(root)
		if err != nil {
			return err
		}
		fmt.Fprint(stdout, q.FormatMarkdown())
	}
	return nil
}

// approveAndUnlockQuarantine phê duyệt toàn bộ yêu cầu đang chờ và đặt lại bộ đếm vòng lặp sửa lỗi cho các task OPEN bị kẹt.
func approveAndUnlockQuarantine(st *storage.Store, root string, stdout io.Writer) error {
	if err := st.ApproveAllRequirements(); err != nil {
		return err
	}
	tasks, err := st.ListTasks()
	if err != nil {
		return err
	}
	for _, t := range tasks {
		if t.Status != "OPEN" {
			continue
		}
		failed, _ := workspace.ActiveFailedVerifyCount(st, root, t.ID)
		if failed > 0 {
			if err := workspace.WriteQuarantineReset(st, root, t.ID); err != nil {
				return err
			}
			fmt.Fprintf(stdout, "Unlocked repair loop for task %s (previous failed verifies=%d)\n", t.ID, failed)
		}
	}
	if ciFailed, _ := workspace.ActiveFailedVerifyCount(st, root, verify.CIGateTaskID); ciFailed > 0 {
		if err := workspace.WriteQuarantineReset(st, root, verify.CIGateTaskID); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Unlocked CI auto-fix loop (previous failed CI runs=%d)\n", ciFailed)
	}
	return nil
}

// renderStatusOverview in bảng trạng thái chi tiết của dự án ra luồng stdout.
func renderStatusOverview(st *storage.Store, root string, cfg Config, stdout io.Writer) {
	rules, _ := st.ListRules()
	reqs, _ := st.ListRequirements()
	tasks, _ := st.ListTasks()
	evs, _ := st.ListEvidence()
	chainStatus := "VALID"
	if err := st.VerifyEvidenceChain(); err != nil {
		chainStatus = "TAMPERED (" + err.Error() + ")"
	}
	comp := bridge.DetectCompanions(root)
	prof := workspace.ResolveDomainProfile(root, cfg.DomainProfile)
	expLabel := "off"
	if cfg.ExpressMode {
		expLabel = "on"
	}

	fmt.Fprintf(stdout, "=== SEN STATUS ===\n")
	fmt.Fprintf(stdout, "Profile: %s | Express: %s | Rules: %d/%d | Companions: %s | Evidence: %d (%s)\n",
		prof, expLabel, len(rules), storage.MaxRules, comp.FormatCompact(), len(evs), chainStatus)
	fmt.Fprintln(stdout, "\nRequirements:")
	for _, r := range reqs {
		state := "PENDING"
		if r.Approved {
			state = "APPROVED"
		}
		fmt.Fprintf(stdout, "  [%s] %s — %s (quote: %q)\n", state, r.ID, r.Summary, r.UserQuote)
	}
	fmt.Fprintln(stdout, "\nTasks:")
	for _, t := range tasks {
		qTag := ""
		if t.Status == "OPEN" {
			if failed, _ := workspace.ActiveFailedVerifyCount(st, root, t.ID); failed >= workspace.MaxRepairRounds {
				qTag = " [QUARANTINE 3/3]"
			}
		}
		fmt.Fprintf(stdout, "  [%s]%s %s (kind=%s risk=%s reqs=%v files=%v)\n",
			t.Status, qTag, t.ID, t.Kind, t.RiskAuto, t.ReqIDs, t.ScopeFiles)
	}
}
