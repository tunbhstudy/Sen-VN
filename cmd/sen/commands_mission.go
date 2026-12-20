// Tệp commands_mission.go cài đặt lệnh `sen mission` (v1.8.0): giao một mục tiêu lớn cho AI Harness chạy headless không người trực, theo dõi, dừng và xuất báo cáo.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/developerfs0110/Sen-VN/internal/autonomy"
	"github.com/developerfs0110/Sen-VN/internal/bridge"
	"github.com/developerfs0110/Sen-VN/internal/mission"
	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// cmdMission định tuyến các lệnh con của `sen mission`.
func cmdMission(cwd string, args []string, stdout io.Writer) error {
	root := resolveProjectRoot(cwd)
	if len(args) == 0 {
		return errors.New("usage: sen mission <start|run|status|report|stop|list> [...]")
	}
	sub, rest := strings.TrimSpace(args[0]), args[1:]
	// Mỗi lệnh con nhận mã mission tuỳ chọn; bỏ trống nghĩa là mission mới nhất.
	switch sub {
	case "start":
		return missionStart(root, rest, stdout)
	case "run":
		return missionRun(root, firstArg(rest), stdout)
	case "status":
		return missionStatus(root, firstArg(rest), stdout)
	case "report":
		return missionReport(root, firstArg(rest), stdout)
	case "stop":
		return missionStop(root, firstArg(rest), stdout)
	case "list":
		for _, id := range mission.List(root) {
			if m, err := mission.Load(root, id); err == nil {
				fmt.Fprintf(stdout, "%s  %-10s  %s\n", id, m.Status, truncateLine(m.Goal, 80))
			}
		}
		return nil
	default:
		return fmt.Errorf("unknown mission subcommand %q (start|run|status|report|stop|list)", sub)
	}
}

// missionStart tạo mission mới từ --goal/--spec, tạo nhánh Git riêng nếu kho sạch, rồi chạy nền (--detach) hoặc chạy ngay.
func missionStart(root string, args []string, stdout io.Writer) error {
	// Bước 1: Phân tích cờ và kiểm tra dự án đã khởi tạo Sen.
	fs := flag.NewFlagSet("mission start", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	goal := fs.String("goal", "", "mục tiêu tổng (văn bản)")
	spec := fs.String("spec", "", "tệp spec/checklist Markdown ('- [ ] mục')")
	agents := fs.String("agents", "claude,codex", "danh sách agent theo thứ tự ưu tiên")
	until := fs.String("until", "", "hạn dừng: HH:MM hoặc khoảng thời gian (8h, 90m)")
	maxItems := fs.Int("max-items", 20, "số mục tối đa")
	detach := fs.Bool("detach", false, "chạy nền tách khỏi terminal")
	noBranch := fs.Bool("no-branch", false, "không tạo nhánh Git sen/mission-<id>")
	permission := fs.String("permission", mission.PermissionSafe, "safe|bypass")
	agentTimeout := fs.String("agent-timeout", "45m", "thời gian tối đa mỗi lượt agent")
	reviewer := fs.String("reviewer", "", "agent reviewer độc lập (mặc định tự chọn khác model với implementer)")
	workflow := fs.String("workflow", "WF_FAST", "WF_FAST (2 pha) | WF_STANDARD | WF_CRITICAL (3 pha)")
	maxTurns := fs.Int("max-turns", 0, "giới hạn tổng số lượt agent tối đa cho mission (0 = không giới hạn)")
	noReview := fs.Bool("no-review", false, "tắt pha Independent Reviewer sau mỗi mục")
	if err := fs.Parse(reorderFlagsFirst(args, map[string]bool{"goal": true, "spec": true, "agents": true, "until": true, "max-items": true, "permission": true, "agent-timeout": true, "reviewer": true, "workflow": true, "max-turns": true})); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(root, ".sen", "state.db")); err != nil {
		return errors.New("workspace not initialized; run `sen init` first")
	}
	if *permission != mission.PermissionSafe && *permission != mission.PermissionBypass {
		return fmt.Errorf("--permission must be safe or bypass")
	}
	if _, err := time.ParseDuration(*agentTimeout); err != nil {
		return fmt.Errorf("invalid --agent-timeout: %w", err)
	}
	// Bước 2: Dựng mission từ mục tiêu và/hoặc tệp spec.
	now := time.Now()
	m := &mission.Mission{
		ID: mission.NewID(now), Root: root, Goal: strings.TrimSpace(*goal), Agents: splitCSV(*agents),
		ReviewerAgent: strings.TrimSpace(*reviewer), ReviewRequired: !*noReview, WorkflowTier: strings.ToUpper(strings.TrimSpace(*workflow)),
		MaxTurns: *maxTurns, Permission: *permission, MaxItems: *maxItems, AgentTimeout: *agentTimeout, Status: mission.StatusPlanned, CreatedAt: now,
	}
	if *spec != "" {
		raw, err := os.ReadFile(resolveUnder(root, *spec))
		if err != nil {
			return fmt.Errorf("read --spec: %w", err)
		}
		m.Items = mission.ParseChecklist(string(raw), *maxItems)
		if len(m.Items) == 0 {
			return errors.New("--spec has no '- [ ] item' or numbered lines")
		}
		if m.Goal == "" {
			m.Goal = "Hoàn thành checklist trong " + *spec
		}
	}
	if m.Goal == "" {
		return errors.New("--goal or --spec is required")
	}
	if *until != "" {
		t, err := parseUntil(*until, now)
		if err != nil {
			return err
		}
		m.Until = t
	}
	// Bước 3: Kiểm tra agent khả dụng và tạo nhánh Git riêng cho mission khi kho sạch.
	backends, notes := mission.ResolveBackends(root, m.Agents, m.Permission)
	m.Notes = append(m.Notes, notes...)
	if len(backends) == 0 {
		return mission.ErrNoBackend
	}
	if !*noBranch {
		m.Branch, notes = prepareMissionBranch(root, m.ID)
		m.Notes = append(m.Notes, notes...)
	}
	if err := m.Save(); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Mission %s created (%d items%s). Agents: %s\n", m.ID, len(m.Items), planHint(m), strings.Join(m.Agents, ","))
	for _, n := range m.Notes {
		fmt.Fprintf(stdout, "  note: %s\n", n)
	}
	// Bước 4: Chạy nền tách rời hoặc chạy trực tiếp.
	if *detach {
		return spawnDetachedRunner(root, m.ID, stdout)
	}
	return missionRun(root, m.ID, stdout)
}

// missionRun chạy (hoặc tiếp tục) một mission ở tiền cảnh; giữ khoá ACTIVE để không có hai runner cùng lúc.
func missionRun(root, id string, stdout io.Writer) error {
	// Bước 1: Nạp mission, giành khoá, mở lại các mục bị chặn bởi quyết định đã được duyệt.
	id, err := resolveMissionID(root, id)
	if err != nil {
		return err
	}
	m, err := mission.Load(root, id)
	if err != nil {
		return err
	}
	release, err := acquireMissionLock(root, id)
	if err != nil {
		return err
	}
	defer release()
	_ = os.Remove(mission.StopFile(root, id))
	for i := range m.Items {
		if m.Items[i].Status == mission.ItemBlocked {
			m.Items[i].Status = mission.ItemPending
		}
	}
	backends, notes := mission.ResolveBackends(root, m.Agents, m.Permission)
	for _, n := range notes {
		fmt.Fprintf(stdout, "note: %s\n", n)
	}
	// Bước 2: Mở log và dựng các hook đọc sổ cái Sen, hàng đợi quyết định và undo.
	logF, err := os.OpenFile(filepath.Join(mission.Dir(root, id), "runner.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer logF.Close()
	hooks := mission.Hooks{
		Inspect:          func(prefix string) (mission.LedgerView, error) { return inspectLedger(root, prefix) },
		Undo:             func(taskID string) error { return undoLedgerTask(root, taskID) },
		PendingDecisions: func() int { return pendingDecisionCount(root) },
		Preflight:        func() error { return bridge.HarnessWiringError(root) },
		Log:              io.MultiWriter(logF, stdout),
	}
	timeout, _ := time.ParseDuration(m.AgentTimeout)
	opts := mission.Options{AgentTimeout: timeout}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	// Bước 3: Lập kế hoạch nếu chưa có checklist, chạy mission và xuất báo cáo.
	if len(m.Items) == 0 {
		if err := mission.Plan(ctx, m, backends, hooks, opts); err != nil {
			return err
		}
	}
	runErr := mission.Run(ctx, m, backends, hooks, opts)
	if p, err := mission.WriteReport(m); err == nil {
		fmt.Fprintf(stdout, "Report: %s\n", p)
	}
	return runErr
}

// missionStatus in checklist và trạng thái hiện tại của mission.
func missionStatus(root, id string, stdout io.Writer) error {
	id, err := resolveMissionID(root, id)
	if err != nil {
		return err
	}
	m, err := mission.Load(root, id)
	if err != nil {
		return err
	}
	fmt.Fprint(stdout, m.ChecklistMarkdown())
	if n := pendingDecisionCount(root); n > 0 {
		fmt.Fprintf(stdout, "\n%d decision(s) waiting: `sen status --decisions`\n", n)
	}
	return nil
}

// missionReport ghi và in REPORT.md của mission.
func missionReport(root, id string, stdout io.Writer) error {
	id, err := resolveMissionID(root, id)
	if err != nil {
		return err
	}
	m, err := mission.Load(root, id)
	if err != nil {
		return err
	}
	p, err := mission.WriteReport(m)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%s\n(saved to %s)\n", mission.BuildReport(m), p)
	return nil
}

// missionStop tạo tệp STOP để runner dừng an toàn sau lượt agent hiện tại.
func missionStop(root, id string, stdout io.Writer) error {
	id, err := resolveMissionID(root, id)
	if err != nil {
		return err
	}
	if err := os.WriteFile(mission.StopFile(root, id), []byte(time.Now().Format(time.RFC3339)), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Stop requested for mission %s; it will stop after the current agent turn.\n", id)
	return nil
}

// inspectLedger đọc sổ cái Sen và trả về các task theo tiền tố mục (VERIFIED và OPEN).
func inspectLedger(root, prefix string) (mission.LedgerView, error) {
	var v mission.LedgerView
	st, err := openExistingStore(root)
	if err != nil {
		return v, err
	}
	defer st.Close()
	tasks, err := st.ListTasks()
	if err != nil {
		return v, err
	}
	for _, t := range tasks {
		if !strings.HasPrefix(strings.ToUpper(t.ID), strings.ToUpper(prefix)) {
			continue
		}
		switch t.Status {
		case "VERIFIED":
			v.Verified = append(v.Verified, t.ID)
		case "OPEN":
			v.Open = append(v.Open, t.ID)
		}
	}
	return v, nil
}

// undoLedgerTask hoàn tác một task OPEN của mục bị cách ly để không để lại thay đổi dở dang.
func undoLedgerTask(root, taskID string) error {
	st, err := openExistingStore(root)
	if err != nil {
		return err
	}
	defer st.Close()
	_, err = workspace.UndoTask(st, root, taskID)
	return err
}

// pendingDecisionCount đếm các quyết định quan trọng đang chờ người dùng duyệt.
func pendingDecisionCount(root string) int {
	q, err := autonomy.Load(root)
	if err != nil {
		return 0
	}
	return len(q.Pending())
}

// acquireMissionLock tạo khoá .sen/mission/ACTIVE (chứa mã mission và PID); từ chối nếu runner khác còn sống.
func acquireMissionLock(root, id string) (func(), error) {
	lock := filepath.Join(root, ".sen", "mission", "ACTIVE")
	// Khoá cũ của runner đã chết (máy khởi động lại, bị kill) được ghi đè; khoá của runner còn sống thì từ chối.
	if raw, err := os.ReadFile(lock); err == nil {
		parts := strings.Fields(string(raw))
		if len(parts) == 2 {
			if pid, perr := strconv.Atoi(parts[1]); perr == nil && pid != os.Getpid() && mission.ProcessAlive(pid) {
				return nil, fmt.Errorf("mission %s is already running (pid %d); use `sen mission stop %s` first", parts[0], pid, parts[0])
			}
		}
	}
	if err := os.MkdirAll(filepath.Dir(lock), 0o755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(lock, []byte(fmt.Sprintf("%s %d", id, os.Getpid())), 0o644); err != nil {
		return nil, err
	}
	return func() { _ = os.Remove(lock) }, nil
}

// spawnDetachedRunner khởi chạy `sen mission run <id>` ở tiến trình nền tách rời, ghi đầu ra vào runner.out.
func spawnDetachedRunner(root, id string, stdout io.Writer) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	out, err := os.OpenFile(filepath.Join(mission.Dir(root, id), "runner.out"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer out.Close()
	nonce, err := issueRunnerNonce(root, id)
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, "--project", root, "mission", "run", id)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), runnerNonceEnv+"="+nonce)
	cmd.Stdout, cmd.Stderr = out, out
	mission.ConfigureDetached(cmd)
	if err := cmd.Start(); err != nil {
		return err
	}
	_ = cmd.Process.Release()
	fmt.Fprintf(stdout, "Mission %s running in background. Track: `sen mission status %s` · Stop: `sen mission stop %s` · Report: `sen mission report %s`\n", id, id, id, id)
	return nil
}

// prepareMissionBranch tạo nhánh sen/mission-<id> nếu dự án là kho Git sạch; trả về tên nhánh và ghi chú.
func prepareMissionBranch(root, id string) (string, []string) {
	if gitCmd(root, "rev-parse", "--is-inside-work-tree") != "true" {
		return "", []string{"không phải kho Git — làm việc trực tiếp trên thư mục"}
	}
	if gitCmd(root, "status", "--porcelain") != "" {
		return "", []string{"kho Git có thay đổi chưa commit — không tạo nhánh mission, làm việc trên nhánh hiện tại"}
	}
	branch := "sen/mission-" + id
	cmd := exec.Command("git", "checkout", "-b", branch)
	cmd.Dir = root
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", []string{"không tạo được nhánh mission: " + strings.TrimSpace(string(out))}
	}
	return branch, nil
}

// gitCmd chạy lệnh git chỉ đọc và trả về đầu ra đã cắt khoảng trắng (rỗng nếu lỗi).
func gitCmd(root string, args ...string) string {
	cmd := exec.Command("git", args...)
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// resolveMissionID trả về mã được chỉ định hoặc mission mới nhất của dự án.
func resolveMissionID(root, id string) (string, error) {
	if id != "" {
		return id, mission.ValidID(id)
	}
	if ids := mission.List(root); len(ids) > 0 {
		return ids[0], nil
	}
	return "", errors.New("no mission found; start one with `sen mission start --goal \"...\"`")
}

// parseUntil hiểu "HH:MM" (lần tới của giờ đó) hoặc khoảng thời gian Go ("8h", "90m").
func parseUntil(raw string, now time.Time) (time.Time, error) {
	if d, err := time.ParseDuration(raw); err == nil {
		return now.Add(d), nil
	}
	t, err := time.ParseInLocation("15:04", raw, now.Location())
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid --until %q (use HH:MM or a duration like 8h)", raw)
	}
	at := time.Date(now.Year(), now.Month(), now.Day(), t.Hour(), t.Minute(), 0, 0, now.Location())
	if !at.After(now) {
		at = at.Add(24 * time.Hour)
	}
	return at, nil
}

// planHint mô tả cách checklist sẽ được tạo khi chưa có mục nào.
func planHint(m *mission.Mission) string {
	if len(m.Items) == 0 {
		return "; checklist will be planned by the first agent"
	}
	return ""
}

// resolveUnder trả về đường dẫn tuyệt đối, coi đường dẫn tương đối là nằm dưới gốc dự án.
func resolveUnder(root, p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(root, p)
}

// firstArg trả về đối số đầu tiên đã cắt khoảng trắng (rỗng nếu không có).
func firstArg(args []string) string {
	if len(args) == 0 {
		return ""
	}
	return strings.TrimSpace(args[0])
}

// truncateLine rút gọn chuỗi một dòng để hiển thị trong danh sách.
func truncateLine(s string, max int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len([]rune(s)) <= max {
		return s
	}
	return string([]rune(s)[:max]) + "…"
}
