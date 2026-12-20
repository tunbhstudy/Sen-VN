// Package mission cài đặt bộ điều phối `sen mission` (Sen-VN v1.8.0): nhận một mục tiêu, tách thành checklist, lần lượt giao từng mục cho AI Harness chạy headless (Claude Code / Codex / tùy chỉnh) và chỉ coi mục là xong khi sổ cái Sen có task VERIFIED.
package mission

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Trạng thái của từng mục công việc trong mission.
const (
	ItemPending     = "PENDING"
	ItemDone        = "DONE"
	ItemQuarantined = "QUARANTINED"
	ItemBlocked     = "BLOCKED_ON_DECISION"
)

// Trạng thái tổng của mission.
const (
	StatusRunning   = "RUNNING"
	StatusCompleted = "COMPLETED"
	StatusStopped   = "STOPPED"
	StatusDeadline  = "DEADLINE"
	StatusBudget    = "BUDGET_STOPPED"
	StatusPlanned   = "PLANNED"
)

// MaxAttemptsPerItem là số lần thử tối đa cho mỗi mục trước khi cách ly (đồng bộ với giới hạn <= 3 vòng sửa của Sen).
const MaxAttemptsPerItem = 3

// Item là một mục công việc có thể kiểm chứng độc lập trong mission, kèm biên bản review độc lập ký HMAC (Đợt 3).
type Item struct {
	Index         int      `json:"index"`
	Text          string   `json:"text"`
	Status        string   `json:"status"`
	Attempts      int      `json:"attempts"`
	Agent         string   `json:"agent,omitempty"`
	Reviewer      string   `json:"reviewer,omitempty"`
	ReviewVerdict string   `json:"review_verdict,omitempty"`
	ReviewNotes   string   `json:"review_notes,omitempty"`
	ReviewSig     string   `json:"review_sig,omitempty"`
	RejectCount   int      `json:"reject_count,omitempty"`
	ContractDone  bool     `json:"contract_done,omitempty"`
	TaskIDs       []string `json:"task_ids,omitempty"`
	LastError     string   `json:"last_error,omitempty"`
}

// Mission là toàn bộ trạng thái bền vững của một lần giao việc tự hành (hỗ trợ 2/3 pha, chéo model và giới hạn lượt --max-turns).
type Mission struct {
	ID             string    `json:"id"`
	Root           string    `json:"root"`
	Goal           string    `json:"goal"`
	Agents         []string  `json:"agents"`
	ReviewerAgent  string    `json:"reviewer_agent,omitempty"`
	ReviewRequired bool      `json:"review_required,omitempty"`
	WorkflowTier   string    `json:"workflow_tier,omitempty"`
	MaxTurns       int       `json:"max_turns,omitempty"`
	TotalTurns     int       `json:"total_turns,omitempty"`
	Permission     string    `json:"permission"`
	Until          time.Time `json:"until,omitempty"`
	MaxItems       int       `json:"max_items"`
	AgentTimeout   string    `json:"agent_timeout"`
	Branch         string    `json:"branch,omitempty"`
	Notes          []string  `json:"notes,omitempty"`
	Status         string    `json:"status"`
	CreatedAt      time.Time `json:"created_at"`
	FinishedAt     time.Time `json:"finished_at,omitempty"`
	Items          []Item    `json:"items"`
}

// Dir trả về thư mục lưu trạng thái mission (.sen/mission/<id>), nằm trong vùng Sen bỏ qua khi kiểm tra toàn vẹn.
func Dir(root, id string) string {
	return filepath.Join(root, ".sen", "mission", id)
}

// NewID sinh mã mission theo thời điểm tạo (yyMMdd-HHmmss) để dễ đọc và sắp xếp.
func NewID(now time.Time) string {
	return now.Format("060102-150405")
}

// TaskPrefix trả về tiền tố mã task bắt buộc cho một mục, ví dụ "M150405-03", dùng để Sen chấm điểm đúng mục.
func (m *Mission) TaskPrefix(it Item) string {
	compact := strings.ReplaceAll(m.ID, "-", "")
	if len(compact) > 6 {
		compact = compact[len(compact)-6:]
	}
	return fmt.Sprintf("M%s-%02d", compact, it.Index)
}

// Save ghi mission.json và bản checklist dễ đọc MISSION.md vào thư mục mission.
func (m *Mission) Save() error {
	dir := Dir(m.Root, m.ID)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, "mission.json.tmp")
	if err := os.WriteFile(tmp, append(data, '\n'), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, "mission.json")); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "MISSION.md"), []byte(m.ChecklistMarkdown()), 0o644)
}

// reMissionID là khuôn dạng mã mission hợp lệ (yyMMdd-HHmmss); chặn path traversal qua đối số dòng lệnh.
var reMissionID = regexp.MustCompile(`^\d{6}-\d{6}$`)

// ValidID kiểm tra mã mission đúng khuôn dạng do NewID sinh ra.
func ValidID(id string) error {
	if !reMissionID.MatchString(id) {
		return fmt.Errorf("invalid mission id %q (expected yyMMdd-HHmmss)", id)
	}
	return nil
}

// Load đọc mission theo mã từ thư mục dự án; mã sai khuôn dạng bị từ chối và quyền lạ được hạ về "safe".
func Load(root, id string) (*Mission, error) {
	if err := ValidID(id); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(filepath.Join(Dir(root, id), "mission.json"))
	if err != nil {
		return nil, err
	}
	m := &Mission{}
	if err := json.Unmarshal(raw, m); err != nil {
		return nil, fmt.Errorf("corrupted mission %s: %w", id, err)
	}
	m.Root = root
	if m.Permission != PermissionBypass {
		m.Permission = PermissionSafe
	}
	return m, nil
}

// List trả về mã các mission của dự án theo thứ tự mới nhất trước.
func List(root string) []string {
	entries, err := os.ReadDir(filepath.Join(root, ".sen", "mission"))
	if err != nil {
		return nil
	}
	var ids []string
	for i := len(entries) - 1; i >= 0; i-- {
		if entries[i].IsDir() && ValidID(entries[i].Name()) == nil {
			ids = append(ids, entries[i].Name())
		}
	}
	return ids
}

// reChecklist nhận diện dòng checklist Markdown "- [ ] việc cần làm" hoặc danh sách đánh số "1. việc cần làm".
var reChecklist = regexp.MustCompile(`^\s*(?:[-*]\s*\[[ xX]?\]\s+|\d+[.)]\s+)(.+?)\s*$`)

// ParseChecklist trích các mục công việc từ văn bản (đầu ra lượt lập kế hoạch của AI hoặc tệp spec), tối đa max mục.
func ParseChecklist(text string, max int) []Item {
	var items []Item
	for _, line := range strings.Split(text, "\n") {
		m := reChecklist.FindStringSubmatch(line)
		if len(m) < 2 {
			continue
		}
		t := strings.TrimSpace(m[1])
		if t == "" {
			continue
		}
		items = append(items, Item{Index: len(items) + 1, Text: t, Status: ItemPending})
		if max > 0 && len(items) >= max {
			break
		}
	}
	return items
}

// NextPending trả về con trỏ tới mục chưa làm đầu tiên (nil nếu đã hết).
func (m *Mission) NextPending() *Item {
	for i := range m.Items {
		if m.Items[i].Status == ItemPending {
			return &m.Items[i]
		}
	}
	return nil
}

// ChecklistMarkdown kết xuất checklist hiện tại của mission dạng Markdown cho người đọc.
func (m *Mission) ChecklistMarkdown() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "# Mission %s — %s\n\n**Mục tiêu:** %s\n\n", m.ID, m.Status, m.Goal)
	for _, it := range m.Items {
		box := " "
		switch it.Status {
		case ItemDone:
			box = "x"
		case ItemQuarantined, ItemBlocked:
			box = "!"
		}
		fmt.Fprintf(&sb, "- [%s] %02d. %s", box, it.Index, it.Text)
		if it.Status != ItemPending && it.Status != ItemDone {
			fmt.Fprintf(&sb, " — %s", it.Status)
		}
		sb.WriteString("\n")
	}
	return sb.String()
}

// PlanPrompt dựng câu lệnh cho lượt lập kế hoạch: tách mục tiêu thành checklist kiểm chứng được, không sửa mã.
func PlanPrompt(goal string, maxItems int) string {
	return fmt.Sprintf(`You are the planning step of an unattended Sen-VN mission. The user is away; do not ask questions.
Read the project (AGENTS.md, README, code layout) but DO NOT modify any file and DO NOT run sen begin/verify.
Break the goal below into %d or fewer small, independently verifiable work items, in execution order.
Each item must be completable and testable in one focused session. Output ONLY the checklist, one item per line, formatted exactly as:
- [ ] <imperative description of the work item>

GOAL:
%s`, maxItems, goal)
}

// ItemPrompt dựng câu lệnh giao một mục cho AI Harness: bối cảnh mục tiêu, quy tắc tự hành và tiền tố mã task bắt buộc.
func ItemPrompt(m *Mission, it Item, openTasks []string) string {
	// Bước 1: Liệt kê các mục đã xong để agent hiểu bối cảnh tiến độ.
	var done []string
	for _, x := range m.Items {
		if x.Status == ItemDone {
			done = append(done, fmt.Sprintf("%02d. %s", x.Index, x.Text))
		}
	}
	doneText := "(none yet)"
	if len(done) > 0 {
		doneText = strings.Join(done, "\n")
	}
	// Bước 2: Ghép mục tiêu, mục hiện tại, quy tắc tự hành và dấu vết lần thử trước.
	var sb strings.Builder
	fmt.Fprintf(&sb, "[SEN MISSION %s — item %d/%d] You are running UNATTENDED: the user is away and cannot answer.\n", m.ID, it.Index, len(m.Items))
	fmt.Fprintf(&sb, "Overall goal:\n%s\n\nAlready completed items:\n%s\n\nYOUR WORK ITEM NOW:\n%02d. %s\n\n", m.Goal, doneText, it.Index, it.Text)
	sb.WriteString("Rules:\n")
	sb.WriteString("1. Never ask questions or wait for confirmation; make reasonable decisions and state assumptions in your final summary.\n")
	fmt.Fprintf(&sb, "2. Follow the Sen workflow in AGENTS.md: `sen intake` (if no fitting requirement) -> `sen begin <TASK_ID> --reqs ... --files ...` -> implement + tests -> `sen verify <TASK_ID> -- <test cmd>`. Every TASK_ID you create MUST start with `%s` (e.g. `%s-A`).\n", m.TaskPrefix(it), m.TaskPrefix(it))
	sb.WriteString("3. The item is finished only when its task is VERIFIED by `sen verify`. Do not claim success without it.\n")
	sb.WriteString("4. If Sen answers `[SEN AUTONOMY] Deferred D-n`, do NOT retry or work around it; finish everything else you can and mention the decision.\n")
	sb.WriteString("5. Stay within this work item; do not push, deploy, or start other items.\n")
	if len(openTasks) > 0 {
		fmt.Fprintf(&sb, "\nNOTE: these tasks from a previous attempt are still OPEN: %s. Continue and verify them, or `sen undo` them before starting over.\n", strings.Join(openTasks, ", "))
	}
	if strings.TrimSpace(it.LastError) != "" {
		fmt.Fprintf(&sb, "\nPrevious attempt did not reach VERIFIED. Last observed problem:\n%s\n", it.LastError)
	}
	return sb.String()
}
