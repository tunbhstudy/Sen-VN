// Tệp runner.go cài đặt vòng lặp điều phối mission: giao từng mục cho agent, chấm điểm bằng sổ cái Sen, xoay vòng agent khi hết hạn mức, cách ly mục thất bại và dừng theo STOP/hạn giờ.
package mission

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// LedgerView là ảnh chụp các task Sen thuộc một tiền tố mục (đã VERIFIED và còn OPEN).
type LedgerView struct {
	Verified []string
	Open     []string
}

// Hooks gom các phụ thuộc bên ngoài của runner để kiểm thử được bằng backend giả.
type Hooks struct {
	Inspect          func(prefix string) (LedgerView, error)
	Undo             func(taskID string) error
	PendingDecisions func() int
	// Preflight kiểm tra an toàn trước mỗi lượt (hook Harness còn nguyên); lỗi -> dừng mission, không giao thêm việc.
	Preflight func() error
	Sleep     func(time.Duration)
	Now       func() time.Time
	Log       io.Writer
}

// Options điều chỉnh thời gian chờ của runner.
type Options struct {
	AgentTimeout time.Duration
	Cooldown     time.Duration
}

// DefaultAgentTimeout là thời gian tối đa cho một lượt agent trước khi watchdog dừng nó.
const DefaultAgentTimeout = 45 * time.Minute

// DefaultCooldown là thời gian nghỉ một agent sau khi gặp giới hạn hạn mức.
const DefaultCooldown = 20 * time.Minute

// StopFile trả về đường dẫn tệp tín hiệu dừng; `sen mission stop` tạo tệp này để runner dừng sau lượt hiện tại.
func StopFile(root, id string) string { return filepath.Join(Dir(root, id), "STOP") }

// logf ghi một dòng nhật ký có dấu thời gian vào log của runner.
func (h *Hooks) logf(format string, a ...any) {
	if h.Log == nil {
		return
	}
	fmt.Fprintf(h.Log, "[%s] %s\n", h.Now().Format("2006-01-02 15:04:05"), fmt.Sprintf(format, a...))
}

// fillDefaults gán giá trị mặc định cho các hook và tuỳ chọn còn trống.
func (h *Hooks) fillDefaults(o *Options) {
	if h.Now == nil {
		h.Now = time.Now
	}
	if h.Sleep == nil {
		h.Sleep = time.Sleep
	}
	if h.PendingDecisions == nil {
		h.PendingDecisions = func() int { return 0 }
	}
	if h.Undo == nil {
		h.Undo = func(string) error { return nil }
	}
	if o.AgentTimeout <= 0 {
		o.AgentTimeout = DefaultAgentTimeout
	}
	if o.Cooldown <= 0 {
		o.Cooldown = DefaultCooldown
	}
}

// Plan chạy lượt lập kế hoạch với agent đầu tiên khả dụng và nạp checklist vào mission.
func Plan(ctx context.Context, m *Mission, backends []Backend, h Hooks, o Options) error {
	h.fillDefaults(&o)
	if len(backends) == 0 {
		return ErrNoBackend
	}
	for _, b := range backends {
		h.logf("planning with %s", b.Name())
		out, err := runOnce(ctx, b, m.Root, PlanPrompt(m.Goal, m.MaxItems), o.AgentTimeout, h.Log)
		items := ParseChecklist(out, m.MaxItems)
		if len(items) > 0 {
			m.Items = items
			m.Status = StatusPlanned
			return m.Save()
		}
		h.logf("planning with %s produced no checklist (err=%v)", b.Name(), err)
	}
	return fmt.Errorf("no agent produced a checklist for the goal; give a --spec file with '- [ ] item' lines")
}

// runOnce chạy một lượt agent với watchdog thời gian.
func runOnce(ctx context.Context, b Backend, dir, prompt string, timeout time.Duration, logW io.Writer) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return b.Run(cctx, dir, prompt, logW)
}

// Run thực thi mission tới khi hết mục, có tệp STOP, quá hạn giờ hoặc ctx bị huỷ; trạng thái được lưu sau mỗi lượt.
func Run(ctx context.Context, m *Mission, backends []Backend, h Hooks, o Options) error {
	h.fillDefaults(&o)
	if len(backends) == 0 {
		return ErrNoBackend
	}
	if h.Inspect == nil {
		return fmt.Errorf("mission runner needs a ledger inspector")
	}
	m.Status = StatusRunning
	_ = m.Save()
	cooldownUntil := map[string]time.Time{}
	next := 0
	for {
		// Bước 1: Kiểm tra điều kiện dừng (ctx, STOP, hạn giờ, trần --max-turns, hết mục).
		if stop := m.checkStop(ctx, h.Now()); stop != "" {
			return m.finish(stop, h)
		}
		if m.MaxTurns > 0 && m.TotalTurns >= m.MaxTurns {
			m.Notes = append(m.Notes, fmt.Sprintf("dừng an toàn do đạt trần --max-turns (%d/%d)", m.TotalTurns, m.MaxTurns))
			return m.finish(StatusBudget, h)
		}
		it := m.NextPending()
		if it == nil {
			return m.finish(StatusCompleted, h)
		}
		if h.Preflight != nil {
			if err := h.Preflight(); err != nil {
				m.Notes = append(m.Notes, "dừng vì kiểm tra an toàn thất bại: "+err.Error())
				_ = m.finish(StatusStopped, h)
				return err
			}
		}
		// Bước 2: Chọn agent khả dụng theo vòng tròn; nếu tất cả đang nghỉ hạn mức thì ngủ tới khi agent sớm nhất hồi.
		b, wait := pickBackend(backends, cooldownUntil, &next, h.Now())
		if b == nil {
			h.logf("all agents are rate-limited; sleeping %s", wait.Round(time.Second))
			h.Sleep(wait)
			continue
		}
		// Bước 2b: Với WF_STANDARD/WF_CRITICAL (3 pha), chạy Pha Contract/Acceptance Test-Author trước lần Implement đầu tiên.
		if IsThreePhaseTier(m.WorkflowTier) && !it.ContractDone {
			author := SelectReviewerBackend(b, backends, m.ReviewerAgent)
			h.logf("item %02d phase-0 contract-test-author via %s", it.Index, author.Name())
			_, _ = runOnce(ctx, author, m.Root, BuildContractTestPrompt(m, *it), o.AgentTimeout, h.Log)
			m.TotalTurns++
			it.ContractDone = true
			_ = m.Save()
			if m.MaxTurns > 0 && m.TotalTurns >= m.MaxTurns {
				m.Notes = append(m.Notes, fmt.Sprintf("dừng an toàn sau pha contract test do đạt --max-turns (%d/%d)", m.TotalTurns, m.MaxTurns))
				return m.finish(StatusBudget, h)
			}
		}
		// Bước 3: Giao mục cho Implementer với các task còn mở từ lần trước và ghi nhận số quyết định chờ duyệt trước khi chạy.
		prefix := m.TaskPrefix(*it)
		before, err := h.Inspect(prefix)
		if err != nil {
			return fmt.Errorf("inspect ledger: %w", err)
		}
		pendingBefore := h.PendingDecisions()
		h.logf("item %02d attempt %d via %s: %s", it.Index, it.Attempts+1, b.Name(), it.Text)
		out, runErr := runOnce(ctx, b, m.Root, ItemPrompt(m, *it, before.Open), o.AgentTimeout, h.Log)
		if ctx.Err() != nil {
			return m.finish(StatusStopped, h)
		}
		// Bước 4: Hết hạn mức không tính là một lần thử; cho agent nghỉ và thử lại với agent khác.
		if IsRateLimited(out, runErr) {
			cooldownUntil[b.Name()] = h.Now().Add(o.Cooldown)
			h.logf("%s hit a usage/rate limit; cooling down %s", b.Name(), o.Cooldown)
			_ = m.Save()
			continue
		}
		m.TotalTurns++
		it.Attempts++
		it.Agent = b.Name()
		// Bước 5: Chấm điểm bằng sổ cái Sen — chỉ VERIFIED và không còn task OPEN mới được tính là xong; nếu bật ReviewRequired thì chạy Pha Independent Reviewer khác tiến trình/model.
		after, err := h.Inspect(prefix)
		if err != nil {
			return fmt.Errorf("inspect ledger: %w", err)
		}
		it.TaskIDs = mergeIDs(it.TaskIDs, after.Verified, after.Open)
		m.grade(it, after, pendingBefore, h, out, runErr)
		if it.Status == ItemDone && m.ReviewRequired {
			m.runIndependentReviewPhase(ctx, it, b, backends, h, o, out)
		}
		_ = m.Save()
	}
}

// runIndependentReviewPhase chạy tiến trình Independent Reviewer (ưu tiên khác model), ký HMAC biên bản và quay lại sửa (<= 3 vòng) nếu bị REJECT.
func (m *Mission) runIndependentReviewPhase(ctx context.Context, it *Item, impl Backend, backends []Backend, h Hooks, o Options, implOut string) {
	revBackend := SelectReviewerBackend(impl, backends, m.ReviewerAgent)
	gitDiff := gitOutput(m.Root, "diff", "HEAD")
	h.logf("item %02d independent review via %s (impl=%s)", it.Index, revBackend.Name(), it.Agent)
	revOut, _ := runOnce(ctx, revBackend, m.Root, BuildIndependentReviewPrompt(m, *it, gitDiff, implOut), o.AgentTimeout, h.Log)
	m.TotalTurns++
	verdict, notes := ParseReviewVerdict(revOut)
	it.Reviewer = revBackend.Name()
	it.ReviewVerdict = verdict
	it.ReviewNotes = notes
	it.ReviewSig = SignReviewEvidence(m.Root, m.ID, it.Index, it.Agent, it.Reviewer, verdict)
	if verdict == ReviewPass {
		h.logf("item %02d INDEPENDENT REVIEW PASS (reviewer=%s)", it.Index, it.Reviewer)
		return
	}
	it.RejectCount++
	it.LastError = fmt.Sprintf("Independent Reviewer (%s) REJECTED: %s", it.Reviewer, notes)
	if it.Attempts >= MaxAttemptsPerItem {
		it.Status = ItemQuarantined
		h.logf("item %02d QUARANTINED after reviewer REJECT on attempt %d/%d", it.Index, it.Attempts, MaxAttemptsPerItem)
		return
	}
	it.Status = ItemPending
	h.logf("item %02d returned to PENDING after reviewer REJECT (reject #%d)", it.Index, it.RejectCount)
}

// grade cập nhật trạng thái một mục sau lượt chạy: DONE, BLOCKED_ON_DECISION, QUARANTINED (sau khi undo) hoặc giữ PENDING để thử lại.
func (m *Mission) grade(it *Item, after LedgerView, pendingBefore int, h Hooks, out string, runErr error) {
	// Thứ tự ưu tiên: bằng chứng VERIFIED > chờ quyết định người dùng > hết lượt thử (undo + cách ly) > thử lại.
	switch {
	case len(after.Verified) > 0 && len(after.Open) == 0:
		it.Status, it.LastError = ItemDone, ""
		h.logf("item %02d DONE (verified: %s)", it.Index, strings.Join(after.Verified, ", "))
	case len(after.Verified) == 0 && h.PendingDecisions() > pendingBefore:
		it.Status = ItemBlocked
		it.LastError = "waiting for a deferred human decision (see `sen status --decisions`)"
		h.logf("item %02d BLOCKED_ON_DECISION", it.Index)
	case it.Attempts >= MaxAttemptsPerItem:
		for _, id := range after.Open {
			if err := h.Undo(id); err != nil {
				h.logf("undo %s failed: %v", id, err)
			}
		}
		it.Status = ItemQuarantined
		it.LastError = summarizeFailure(out, runErr, after)
		h.logf("item %02d QUARANTINED after %d attempts", it.Index, it.Attempts)
	default:
		it.LastError = summarizeFailure(out, runErr, after)
		h.logf("item %02d not verified yet (attempt %d/%d)", it.Index, it.Attempts, MaxAttemptsPerItem)
	}
}

// checkStop trả về trạng thái dừng nếu ctx bị huỷ, có tệp STOP hoặc đã quá hạn --until; chuỗi rỗng nghĩa là tiếp tục.
func (m *Mission) checkStop(ctx context.Context, now time.Time) string {
	if ctx.Err() != nil {
		return StatusStopped
	}
	if _, err := os.Stat(StopFile(m.Root, m.ID)); err == nil {
		return StatusStopped
	}
	if !m.Until.IsZero() && now.After(m.Until) {
		return StatusDeadline
	}
	return ""
}

// finish chốt trạng thái cuối của mission và lưu lại.
func (m *Mission) finish(status string, h Hooks) error {
	m.Status = status
	m.FinishedAt = h.Now()
	h.logf("mission %s finished: %s", m.ID, status)
	return m.Save()
}

// pickBackend chọn agent kế tiếp không trong thời gian nghỉ; nếu không có, trả về khoảng chờ tới agent hồi sớm nhất.
func pickBackend(backends []Backend, cooldown map[string]time.Time, next *int, now time.Time) (Backend, time.Duration) {
	var soonest time.Time
	for i := 0; i < len(backends); i++ {
		b := backends[(*next+i)%len(backends)]
		until := cooldown[b.Name()]
		if !now.Before(until) {
			*next = (*next + i) % len(backends)
			return b, 0
		}
		if soonest.IsZero() || until.Before(soonest) {
			soonest = until
		}
	}
	return nil, soonest.Sub(now)
}

// mergeIDs hợp các danh sách mã task, giữ thứ tự xuất hiện và bỏ trùng.
func mergeIDs(lists ...[]string) []string {
	seen := map[string]bool{}
	var out []string
	for _, l := range lists {
		for _, id := range l {
			if !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	return out
}

// summarizeFailure tóm tắt lý do mục chưa VERIFIED (lỗi agent và đuôi đầu ra) để gửi kèm lần thử sau.
func summarizeFailure(out string, runErr error, after LedgerView) string {
	var parts []string
	if runErr != nil {
		parts = append(parts, "agent error: "+runErr.Error())
	}
	if len(after.Open) > 0 {
		parts = append(parts, "tasks still OPEN (not verified): "+strings.Join(after.Open, ", "))
	} else if len(after.Verified) == 0 {
		parts = append(parts, "no task with the required prefix reached VERIFIED")
	}
	tail := strings.TrimSpace(out)
	if len(tail) > 1500 {
		tail = "..." + tail[len(tail)-1500:]
	}
	if tail != "" {
		parts = append(parts, "agent output tail:\n"+tail)
	}
	return strings.Join(parts, "\n")
}
