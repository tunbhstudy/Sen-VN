// Tệp runner.go khởi chạy tiến trình con trực tiếp, khóa vòng lặp sửa lỗi <= 3 vòng (Quarantine) và ghi nhận bằng chứng.
package verify

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/developerfs0110/Sen-VN/internal/redact"
	"github.com/developerfs0110/Sen-VN/internal/standards/comment"
	"github.com/developerfs0110/Sen-VN/internal/standards/docsync"
	"github.com/developerfs0110/Sen-VN/internal/standards/security"
	"github.com/developerfs0110/Sen-VN/internal/standards/seo"
	"github.com/developerfs0110/Sen-VN/internal/storage"
	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// VerifyOptions cấu hình các tiêu chuẩn kiểm định tự động (SEO Web, Comment mã nguồn, An ninh SEN-STD-SEC-001 và WebGuard) chạy kèm trong sen verify.
type VerifyOptions struct {
	DomainProfile    string
	SEOStandard      string
	CommentStandard  string
	SecurityStandard string
	WebGuardStandard string
	SkipSEO          bool
	SkipComments     bool
	SkipSecurity     bool
}

// DefaultWatchdogMaxSeconds quy định ngưỡng tối đa 10 phút (600 giây) cho cơ chế watchdog giám sát tiến trình nền bị treo.
const DefaultWatchdogMaxSeconds = 600

// maxStoredOutputBytes giới hạn dung lượng đầu ra lưu trong SQLite ở mức 64KB để giữ tệp state.db gọn nhẹ.
const maxStoredOutputBytes = 64 * 1024

// maxSubprocessCaptureBytes giới hạn bộ đệm thu gom đầu ra trong RAM ở mức 2MB để tránh tràn bộ nhớ khi tiến trình in log vô hạn.
const maxSubprocessCaptureBytes = 2 * 1024 * 1024

// syncBuffer cung cấp bộ đệm bytes.Buffer an toàn đa luồng kèm giới hạn dung lượng cho stdout/stderr tiến trình con.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

// Write ghi dữ liệu an toàn theo mutex và tự cắt khi vượt ngưỡng maxSubprocessCaptureBytes.
func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rem := maxSubprocessCaptureBytes - s.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			_, _ = s.buf.Write(p[:rem])
		} else {
			_, _ = s.buf.Write(p)
		}
	}
	return len(p), nil
}

// String trả về bản sao chuỗi hiện tại trong bộ đệm dưới khóa mutex.
func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

// execResult đóng gói kết quả thực thi tiến trình con sau khi đã phân tích độ mạnh và ẩn thông tin nhạy cảm.
type execResult struct {
	commandLine    string
	strength       string
	testsRan       int
	rawExitCode    int
	redactedOutput string
	zeroTestErr    error
	execErr        error
}

// stripRunnerInjectionEnv loại các biến môi trường tiêm mã/cờ biên dịch nguy hiểm cho mọi runner kiểm thử (C2).
func stripRunnerInjectionEnv(env []string) []string {
	blocked := map[string]bool{
		"NODE_OPTIONS":   true,
		"NODE_PATH":      true,
		"GOFLAGS":        true,
		"PYTEST_ADDOPTS": true,
		"PYTEST_PLUGINS": true,
		"RUSTFLAGS":      true,
		"RUBYOPT":        true,
	}
	out := make([]string, 0, len(env))
	for _, kv := range env {
		idx := strings.IndexByte(kv, '=')
		if idx <= 0 {
			continue
		}
		key := strings.ToUpper(strings.TrimSpace(kv[:idx]))
		if blocked[key] {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// hardenGoEnv bảo lưu các khóa hợp lệ (GOPROXY/GOPRIVATE/GONOSUMDB/GOSUMDB/GOTOOLCHAIN) từ `go env` rồi khóa GOENV=off và GOWORK=off (nếu dự án không có go.work) để chặn lách qua `go env -w GOFLAGS=...` (C2).
func hardenGoEnv(ctx context.Context, goBin, root string, env []string) []string {
	safeKeys := []string{"GOPROXY", "GOPRIVATE", "GONOSUMDB", "GOSUMDB", "GOTOOLCHAIN"}
	preserved := map[string]string{}
	qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	q := exec.CommandContext(qctx, goBin, append([]string{"env"}, safeKeys...)...)
	q.Dir = root
	if raw, err := q.Output(); err == nil {
		lines := strings.Split(strings.TrimRight(string(raw), "\r\n"), "\n")
		for i, k := range safeKeys {
			if i < len(lines) {
				if v := strings.TrimSpace(lines[i]); v != "" {
					preserved[k] = v
				}
			}
		}
	}
	// Loại bỏ GOENV, GOFLAGS, GOWORK (nếu không có go.work) cùng các khóa sẽ được gán lại tường minh.
	hasGoWork := false
	if _, err := os.Stat(filepath.Join(root, "go.work")); err == nil {
		hasGoWork = true
	}
	drop := map[string]bool{"GOENV": true, "GOFLAGS": true, "GOTOOLCHAIN": true, "GOPROXY": true, "GOPRIVATE": true, "GONOSUMDB": true, "GOSUMDB": true}
	if !hasGoWork {
		drop["GOWORK"] = true
	}
	out := make([]string, 0, len(env)+len(safeKeys)+2)
	for _, kv := range env {
		idx := strings.IndexByte(kv, '=')
		if idx <= 0 {
			continue
		}
		if drop[strings.ToUpper(strings.TrimSpace(kv[:idx]))] {
			continue
		}
		out = append(out, kv)
	}
	for _, k := range safeKeys {
		if v, ok := preserved[k]; ok {
			out = append(out, k+"="+v)
		}
	}
	out = append(out, "GOENV=off")
	if !hasGoWork {
		out = append(out, "GOWORK=off")
	}
	return out
}

// stripNodePreloadEnv loại mọi biến NODE_* (trừ NODE_ENV, NODE_EXTRA_CA_CERTS) khỏi môi trường `node --test`: NODE_OPTIONS nạp mã giả lập kết quả, NODE_PATH đổi hướng phân giải module, các biến khác đổi hành vi runner.
func stripNodePreloadEnv(env []string) []string {
	out := env[:0:0]
	for _, kv := range env {
		key := strings.ToUpper(kv[:max(strings.IndexByte(kv, '='), 0)])
		if strings.HasPrefix(key, "NODE_") && key != "NODE_ENV" && key != "NODE_EXTRA_CA_CERTS" {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// executeFilteredSubprocess chạy trực tiếp binary qua exec.CommandContext (không qua shell) với biến môi trường sạch.
func executeFilteredSubprocess(ctx context.Context, root string, allowedBins []string, cmdArgs []string, timeout time.Duration) (*execResult, error) {
	if len(cmdArgs) == 0 {
		return nil, errors.New("missing verification command after --")
	}
	resolvedBin, err := ResolveSafeBinary(cmdArgs[0], allowedBins, root)
	if err != nil {
		return nil, err
	}
	if err := ValidateCommandArgs(NormalizeBinName(cmdArgs[0]), cmdArgs[1:]); err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(tctx, resolvedBin, cmdArgs[1:]...)
	cmd.Dir = root
	filteredEnv := stripRunnerInjectionEnv(redact.FilterEnv(os.Environ()))
	if managedBins := ManagedToolchainBinDirs(); len(managedBins) > 0 {
		filteredEnv = prependPathEnv(filteredEnv, managedBins)
	}
	normBin := NormalizeBinName(cmdArgs[0])
	if normBin == "node" {
		filteredEnv = stripNodePreloadEnv(filteredEnv)
	} else if normBin == "go" {
		filteredEnv = hardenGoEnv(tctx, resolvedBin, root, filteredEnv)
	}
	cmd.Env = filteredEnv

	// Bước 1: Khởi chạy tiến trình con trực tiếp với cmd.Cancel (diệt cây tiến trình trước khi reap PID) và cmd.WaitDelay chống treo pipe.
	var combined syncBuffer
	cmd.Stdout = &combined
	cmd.Stderr = &combined
	cmd.Cancel = func() error {
		killProcessTree(cmd)
		return nil
	}
	cmd.WaitDelay = 3 * time.Second

	runErr := cmd.Run()
	timedOut := errors.Is(tctx.Err(), context.DeadlineExceeded)

	// Bước 2: Phân tích mã thoát, gắn chẩn đoán [SEN WATCHDOG TIMEOUT] nếu tiến trình bị treo và ẩn thông tin nhạy cảm.
	exitCode := 0
	if timedOut {
		exitCode = 124
		if runErr == nil {
			runErr = fmt.Errorf("watchdog timeout after %s", timeout)
		}
	} else if runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
		}
	}

	rawOut := combined.String()
	if timedOut {
		rawOut += fmt.Sprintf("\n[SEN WATCHDOG TIMEOUT] subprocess exceeded %s and process tree was terminated; inspect last output lines, fix stall/deadlock, and retry.\n%s",
			timeout, tailLines(rawOut, 20))
	}
	strength, testsRan, zeroErr := ParseTestRun(cmdArgs[0], cmdArgs[1:], rawOut, exitCode)
	redacted := redact.ScrubText(rawOut)
	if len(redacted) > maxStoredOutputBytes {
		redacted = redacted[:maxStoredOutputBytes] + "\n...[truncated]..."
	}

	return &execResult{
		commandLine:    strings.Join(cmdArgs, " "),
		strength:       strength,
		testsRan:       testsRan,
		rawExitCode:    exitCode,
		redactedOutput: redacted,
		zeroTestErr:    zeroErr,
		execErr:        runErr,
	}, nil
}

// killProcessTree chấm dứt sạch tiến trình con và toàn bộ tiến trình cháu khi chạm ngưỡng watchdog timeout (tránh tiến trình mồ côi trên Windows).
func killProcessTree(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	if runtime.GOOS == "windows" {
		// Ưu tiên gọi trực tiếp SystemRoot\System32\taskkill.exe để diệt trọn cây tiến trình con theo PID.
		tkBin := "taskkill"
		if sysRoot := strings.TrimSpace(os.Getenv("SystemRoot")); sysRoot != "" {
			cand := filepath.Join(sysRoot, "System32", "taskkill.exe")
			if _, err := os.Stat(cand); err == nil {
				tkBin = cand
			}
		}
		_ = exec.Command(tkBin, "/T", "/F", "/PID", strconv.Itoa(cmd.Process.Pid)).Run()
	}
	_ = cmd.Process.Kill()
}

// tailLines trích xuất tối đa maxLines dòng cuối cùng của log để hỗ trợ AI chẩn đoán nhanh điểm treo tiến trình.
func tailLines(raw string, maxLines int) string {
	lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(raw, "\r\n", "\n")), "\n")
	if len(lines) <= maxLines {
		return strings.Join(lines, "\n")
	}
	return strings.Join(lines[len(lines)-maxLines:], "\n")
}

// RunTaskVerification giữ chữ ký tương thích ngược và ủy quyền cho RunTaskVerificationWithOpts (tắt cổng SEO/Comment nếu gọi trực tiếp không truyền opts).
func RunTaskVerification(
	ctx context.Context,
	st *storage.Store,
	root, taskID string,
	allowedBins []string,
	cmdArgs []string,
	timeout time.Duration,
) (*storage.Evidence, error) {
	return RunTaskVerificationWithOpts(ctx, st, root, taskID, allowedBins, cmdArgs, timeout, VerifyOptions{
		SEOStandard: "off", CommentStandard: "off", SecurityStandard: "off",
	})
}

// RunTaskVerificationWithOpts kiểm tra Quarantine <= 3 vòng, tính toàn vẹn, chạy binary kiểm thử, kiểm định Comment/SEO và ghi chuỗi evidence.
func RunTaskVerificationWithOpts(
	ctx context.Context,
	st *storage.Store,
	root, taskID string,
	allowedBins []string,
	cmdArgs []string,
	timeout time.Duration,
	opts VerifyOptions,
) (*storage.Evidence, error) {
	if err := workspace.ValidateTaskID(taskID); err != nil {
		return nil, err
	}
	task, err := st.GetTask(taskID)
	if err != nil {
		return nil, err
	}
	failedBefore, err := workspace.ConsumeQuarantineResetForAttempt(st, root, taskID)
	if err != nil {
		return nil, err
	}
	if failedBefore >= workspace.MaxRepairRounds {
		return nil, fmt.Errorf(
			"bounded repair loop exceeded (3/3 consecutive failed verify attempts on task %q); present objective dialectical root-cause to user (unlock via 'sen status --approve') or rollback via 'sen undo %s'",
			taskID, taskID,
		)
	}
	if err := workspace.CheckIntegrity(st, root, taskID, task.ScopeFiles); err != nil {
		return nil, err
	}
	if len(cmdArgs) > 0 && NormalizeBinName(cmdArgs[0]) == "ffprobe" {
		if err := validateFFprobeTargetInScope(root, cmdArgs[1:], task.ScopeFiles); err != nil {
			return nil, err
		}
	}

	res, err := executeFilteredSubprocess(ctx, root, allowedBins, cmdArgs, timeout)
	if err != nil {
		return nil, err
	}
	// Kiểm tra lại toàn vẹn ngay sau khi tiến trình con kết thúc để chặn test tự sửa tệp ngoài phạm vi.
	if err := workspace.CheckIntegrity(st, root, taskID, task.ScopeFiles); err != nil {
		return nil, err
	}
	return finalizeTaskVerification(st, root, task, failedBefore, res, opts)
}

// shouldRunCommentStandard quyết định có kích hoạt kiểm định SEN-STD-CODE-001 hay không theo cấu hình và chuyên ngành dự án.
func shouldRunCommentStandard(profile, setting string, skip bool) bool {
	if skip {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(setting)) {
	case "off":
		return false
	case "on":
		return true
	default:
		return workspace.IsCodeOrWebProfile(profile)
	}
}

// shouldRunSEOStandard quyết định có kích hoạt kiểm định SEN-STD-SEO-001 hay không theo cấu hình và chuyên ngành dự án (miễn web-internal ở chế độ auto).
func shouldRunSEOStandard(profile, setting string, skip bool) bool {
	if skip {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(setting)) {
	case "off":
		return false
	case "on":
		return true
	default:
		return workspace.IsWebPublicProfile(profile)
	}
}

// shouldRunSecurityStandard quyết định có kích hoạt kiểm định an ninh đối kháng SEN-STD-SEC-001 hay không theo cấu hình dự án.
func shouldRunSecurityStandard(profile, setting string, skip bool) bool {
	if skip {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(setting)) {
	case "off":
		return false
	case "on":
		return true
	default:
		return workspace.IsCodeOrWebProfile(profile)
	}
}

// shouldRunWebGuardStandard quyết định có bật lớp chống dò source SEC-WEB-GUARD-01 hay không (mặc định bật trên web/web-public, tắt trên web-internal).
func shouldRunWebGuardStandard(profile, setting string, skipSecurity bool) bool {
	if skipSecurity {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(setting)) {
	case "off":
		return false
	case "on":
		return true
	default:
		return workspace.IsWebPublicProfile(profile)
	}
}

// finalizeTaskVerification áp dụng chính sách BUGFIX, kiểm định Comment/SEO/Security, gắn nhãn [QUARANTINE 3/3] hoặc nâng __BASELINE__.
func finalizeTaskVerification(
	st *storage.Store,
	root string,
	task *storage.Task,
	failedBefore int,
	res *execResult,
	opts VerifyOptions,
) (*storage.Evidence, error) {
	// Bước 1: Kiểm tra kết quả chạy test rỗng, chặn thêm mới t.Skip/.only/.skip (G6) và ràng buộc độ mạnh TEST cho task sửa lỗi (BUGFIX).
	policyErr := res.zeroTestErr
	if policyErr == nil && res.rawExitCode == 0 && !workspace.TaskAllowsEditTests(root, task.ID) {
		if skipFindings := DetectNewSkipOrOnly(root, task.ScopeFiles, loadTaskPreSnapshots(st, root, task.ID)); len(skipFindings) > 0 {
			policyErr = fmt.Errorf("G6 Anti-Regression Gate: %s", strings.Join(skipFindings, "; "))
		}
	}
	if policyErr == nil && taskRequiresTestStrength(st, task) && (res.strength != "TEST" || res.testsRan <= 0) {
		policyErr = fmt.Errorf("BUGFIX task %q requires TEST verification strength with tests_ran > 0 (got %s, tests_ran=%d)",
			task.ID, res.strength, res.testsRan)
	}

	// Bước 2: Chạy kiểm định Comment (SEN-STD-CODE-001), SEO Web (SEN-STD-SEO-001) và An ninh (SEN-STD-SEC-001) ngay sau khi test thoát mã 0.
	var auditMarkers []string
	if policyErr == nil && res.rawExitCode == 0 && res.execErr == nil {
		resolvedProf := workspace.ResolveDomainProfile(root, opts.DomainProfile)
		if shouldRunCommentStandard(resolvedProf, opts.CommentStandard, opts.SkipComments) {
			cmtRep, cErr := comment.AuditScopeFiles(st, root, task.ID, task.ScopeFiles)
			if cErr != nil {
				policyErr = fmt.Errorf("SEN-STD-CODE-001 audit error: %w", cErr)
			} else if !cmtRep.Passed {
				var lines []string
				for _, f := range cmtRep.Findings {
					lines = append(lines, fmt.Sprintf("[%s] %s:%d (%s) — %s", f.RuleID, f.File, f.Line, f.Symbol, f.Message))
				}
				policyErr = fmt.Errorf("SEN-STD-CODE-001 comment violation (%d): %s", len(cmtRep.Findings), strings.Join(lines, "; "))
			} else {
				auditMarkers = append(auditMarkers, "[comment_audit=PASS]")
			}
		} else if opts.SkipComments {
			auditMarkers = append(auditMarkers, "[comment_audit=SKIPPED]")
		}

		// Bước 3: Kiểm định chuẩn SEO Web và chuẩn an ninh đối kháng SEN-STD-SEC-001 (chặn mã đi tắt & ngộ nhận Unit Test).
		if policyErr == nil && shouldRunSEOStandard(resolvedProf, opts.SEOStandard, opts.SkipSEO) {
			seoRep, sErr := seo.AuditProject(root, task.ScopeFiles, false)
			if sErr != nil {
				policyErr = fmt.Errorf("SEN-STD-SEO-001 audit error: %w", sErr)
			} else if !seoRep.Passed {
				var lines []string
				for _, f := range seoRep.RequiredFails {
					lines = append(lines, fmt.Sprintf("[%s] %s:%d — %s", f.RuleID, f.File, f.Line, f.Message))
				}
				policyErr = fmt.Errorf("SEN-STD-SEO-001 SEO violation (%d): %s", len(seoRep.RequiredFails), strings.Join(lines, "; "))
			} else {
				auditMarkers = append(auditMarkers, "[seo_audit=PASS]")
			}
		} else if opts.SkipSEO {
			auditMarkers = append(auditMarkers, "[seo_audit=SKIPPED]")
		}

		if policyErr == nil && shouldRunSecurityStandard(resolvedProf, opts.SecurityStandard, opts.SkipSecurity) {
			secRep, secErr := security.AuditScopeFiles(st, root, task.ID, task.ScopeFiles)
			if secErr != nil {
				policyErr = fmt.Errorf("SEN-STD-SEC-001 audit error: %w", secErr)
			} else if !secRep.Passed {
				var lines []string
				for _, f := range secRep.Findings {
					lines = append(lines, fmt.Sprintf("[%s] %s:%d — %s", f.RuleID, f.File, f.Line, f.Message))
				}
				policyErr = fmt.Errorf("SEN-STD-SEC-001 security violation (%d): %s", len(secRep.Findings), strings.Join(lines, "; "))
			} else if shouldRunWebGuardStandard(resolvedProf, opts.WebGuardStandard, opts.SkipSecurity) {
				wgRep, wgErr := security.AuditWebSourceGuard(root)
				if wgErr != nil {
					policyErr = fmt.Errorf("SEC-WEB-GUARD-01 audit error: %w", wgErr)
				} else if !wgRep.Passed {
					var lines []string
					for _, f := range wgRep.Findings {
						lines = append(lines, fmt.Sprintf("[%s] %s:%d — %s", f.RuleID, f.File, f.Line, f.Message))
					}
					policyErr = fmt.Errorf("SEN-STD-SEC-001 web source-guard violation (%d): %s", len(wgRep.Findings), strings.Join(lines, "; "))
				} else {
					auditMarkers = append(auditMarkers, "[security_audit=PASS]", "[web_source_guard=PASS]")
				}
			} else {
				auditMarkers = append(auditMarkers, "[security_audit=PASS]")
			}
		} else if opts.SkipSecurity {
			auditMarkers = append(auditMarkers, "[security_audit=SKIPPED]")
		}

		// Bước 4: Kiểm định đồng bộ tài liệu SEN-STD-DOC-001 (README.md & README.vi.md).
		if policyErr == nil {
			// Ở bước verify, DOC-001 chỉ nhắc nhở (không chặn); việc chặn lệch CHANGELOG<->README dời sang sen done.
			docRes, docErr := docsync.AuditForGate(root, false)
			if docErr != nil {
				policyErr = fmt.Errorf("SEN-STD-DOC-001 audit error: %w", docErr)
			} else if len(docRes.Advisories) > 0 {
				auditMarkers = append(auditMarkers, fmt.Sprintf("[doc_sync_audit=ADVISORY:%d]", len(docRes.Advisories)))
			} else {
				auditMarkers = append(auditMarkers, "[doc_sync_audit=PASS]")
			}
		}
	}

	// Bước 4: Lưu bản ghi bằng chứng đã ký neo HMAC và xử lý tăng đếm Quarantine 3/3 nếu bất kỳ cổng nào thất bại.
	storedExit := res.rawExitCode
	storedOut := res.redactedOutput
	if len(auditMarkers) > 0 {
		storedOut = storedOut + "\n" + strings.Join(auditMarkers, " ")
	}
	if storedExit == 0 && policyErr != nil {
		storedExit = 1
		tag := policyErr.Error()
		if !strings.HasPrefix(tag, "[SEN REJECTED]") {
			tag = "[SEN REJECTED] " + tag
		}
		storedOut = storedOut + "\n" + tag
	}

	ev, err := st.AppendEvidence(task.ID, res.commandLine, res.strength, res.testsRan, storedExit, storedOut)
	if err != nil {
		return nil, err
	}
	if lastGov, gErr := st.LastGovernanceHash(); gErr == nil {
		_ = workspace.WriteLedgerAnchor(root, ev.EntryHash, lastGov)
	}
	if policyErr != nil || res.rawExitCode != 0 || res.execErr != nil {
		failState := "EXECUTED"
		if strings.EqualFold(res.strength, "TEST") {
			failState = "TESTED"
		}
		_ = st.UpdateTaskExecutionState(task.ID, failState, "FAIL", "OPEN")
		retErr := policyErr
		if retErr == nil {
			retErr = fmt.Errorf("verification failed (exit %d): %s", res.rawExitCode, res.commandLine)
		}
		if failedBefore+1 >= workspace.MaxRepairRounds {
			retErr = fmt.Errorf("[QUARANTINE 3/3] %w", retErr)
		}
		return ev, retErr
	}

	// Bước 5: Nâng ảnh chụp __BASELINE__, chuyển task sang VERIFIED và xóa cờ đặt lại Quarantine khi toàn bộ kiểm định đạt PASS.
	if err := workspace.AdvanceBaseline(st, root, task.ScopeFiles); err != nil {
		return ev, fmt.Errorf("advance baseline: %w", err)
	}
	passState := "EXECUTED"
	nextStatus := "VERIFIED"
	if strings.EqualFold(res.strength, "TEST") && res.testsRan > 0 {
		passState = "VERIFIED"
	} else if proj, _ := st.GetSSDSProject(); proj != nil && strings.EqualFold(task.PhaseID, "P5") {
		// Tránh deadlock P5: giữ task ở OPEN (ExecState=EXECUTED) nếu mới chỉ chạy BUILD/RUN thay vì TEST thực.
		nextStatus = "OPEN"
	}
	if err := st.UpdateTaskExecutionState(task.ID, passState, "PASS", nextStatus); err != nil {
		return ev, err
	}
	if nextStatus == "OPEN" {
		return ev, fmt.Errorf("SSDS P5 requires TEST verification with tests_ran > 0 (got %s); task %s recorded as EXECUTED and remains OPEN for test verification", res.strength, task.ID)
	}
	workspace.ClearQuarantineReset(root, task.ID)
	return ev, nil
}

// taskRequiresTestStrength xác định xem task có thuộc diện sửa lỗi (BUGFIX) bắt buộc kiểm chứng bằng TEST thực hay không.
func taskRequiresTestStrength(st *storage.Store, task *storage.Task) bool {
	if strings.EqualFold(task.Kind, "BUGFIX") {
		return true
	}
	reqs, err := st.ListRequirements()
	if err != nil {
		return false
	}
	bugMap := make(map[string]bool, len(reqs))
	for _, r := range reqs {
		if r.IsBugfix {
			bugMap[r.ID] = true
		}
	}
	for _, id := range task.ReqIDs {
		if bugMap[id] {
			return true
		}
	}
	return false
}

// prependPathEnv đưa các thư mục bin của toolchain do Sen quản lý lên đầu biến PATH của tiến trình con.
func prependPathEnv(env []string, extraDirs []string) []string {
	prefix := strings.Join(extraDirs, string(os.PathListSeparator))
	out := make([]string, 0, len(env)+1)
	found := false
	for _, entry := range env {
		idx := strings.IndexByte(entry, '=')
		if idx > 0 && strings.EqualFold(entry[:idx], "PATH") {
			out = append(out, entry[:idx+1]+prefix+string(os.PathListSeparator)+entry[idx+1:])
			found = true
			continue
		}
		out = append(out, entry)
	}
	if !found {
		out = append(out, "PATH="+prefix)
	}
	return out
}

// validateFFprobeTargetInScope đảm bảo tệp media được ffprobe kiểm định nằm trong scope_files của task và không phải tệp raw/master gốc.
func validateFFprobeTargetInScope(root string, args []string, scopeFiles []string) error {
	scopeKeys := make(map[string]bool, len(scopeFiles))
	for _, sf := range scopeFiles {
		if rel, err := workspace.NormalizeRelPath(root, sf); err == nil {
			scopeKeys[workspace.PathKey(rel)] = true
		}
	}
	ffprobeValFlags := map[string]bool{
		"-v": true, "-loglevel": true, "-print_format": true, "-of": true,
		"-show_entries": true, "-select_streams": true, "-i": true, "-f": true,
	}
	var targets []string
	for i := 0; i < len(args); i++ {
		tok := strings.TrimSpace(args[i])
		if tok == "" {
			continue
		}
		if tok == "-i" && i+1 < len(args) {
			i++
			targets = append(targets, args[i])
			continue
		}
		if ffprobeValFlags[strings.ToLower(tok)] && i+1 < len(args) {
			i++
			continue
		}
		if strings.HasPrefix(tok, "-") {
			continue
		}
		targets = append(targets, tok)
	}
	if len(targets) == 0 {
		return errors.New("ffprobe verification requires an explicit media file path inside task scope_files")
	}
	for _, t := range targets {
		rel, err := workspace.NormalizeRelPath(root, t)
		if err != nil {
			return fmt.Errorf("ffprobe target %q escapes workspace: %w", t, err)
		}
		if workspace.IsLockedRawMedia(rel) {
			return fmt.Errorf("ffprobe target %q cannot point to immutable raw/master media; verify the newly generated output file", rel)
		}
		if !scopeKeys[workspace.PathKey(rel)] {
			return fmt.Errorf("ffprobe target %q is outside task scope_files %v", rel, scopeFiles)
		}
	}
	return nil
}
