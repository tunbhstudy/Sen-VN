// Tệp parse.go phân tích tệp JSONL của Antigravity, Claude Code và Codex thành chuỗi lượt hội thoại có cấu trúc (ẩn bí mật trước khi xuất ra cloud).
package archive

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/developerfs0110/Sen-VN/internal/redact"
)

// Turn biểu diễn một vòng tương tác đầy đủ: lời nhắn người dùng -> tệp đã sửa + lệnh đã chạy -> phản hồi của AI.
type Turn struct {
	Index            int
	Timestamp        string
	UserPrompt       string
	FilesTouched     []string
	CommandsRun      []string
	AssistantParts   []string
	AssistantSummary string
}

// ParsedConversation chứa toàn bộ dữ liệu đã chuẩn hóa và ẩn bí mật của một cuộc trò chuyện.
type ParsedConversation struct {
	ConversationID string
	Harness        string
	Project        string
	SourcePath     string
	SourceSHA256   string
	StartedAt      time.Time
	LastActivityAt time.Time
	Turns          []Turn
	AllFiles       []string
}

// rawTranscriptLine ánh xạ các trường chung của bản ghi JSONL trên Antigravity, Claude Code và Codex.
type rawTranscriptLine struct {
	Source    string          `json:"source"`
	Type      string          `json:"type"`
	Role      string          `json:"role"`
	CreatedAt string          `json:"created_at"`
	Timestamp string          `json:"timestamp"`
	Content   json.RawMessage `json:"content"`
	Message   *rawMessage     `json:"message"`
	ToolCalls []rawToolCall   `json:"tool_calls"`
}

// rawMessage ánh xạ trường message lồng nhau trong JSONL của Claude Code / Codex.
type rawMessage struct {
	Role    string          `json:"role"`
	Content json.RawMessage `json:"content"`
}

// rawToolCall ánh xạ một lời gọi công cụ trong PLANNER_RESPONSE của Antigravity.
type rawToolCall struct {
	Name string         `json:"name"`
	Args map[string]any `json:"args"`
}

var (
	reUserRequestTag = regexp.MustCompile(`(?s)<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>`)
	reProjectPathWin = regexp.MustCompile(`(?i)[A-Z]:[\\/](?:[^\\/\r\n"'<>|]+[\\/])*?(?:Projects|Platform)[\\/]([A-Za-z0-9._-]+)`)
)

// ParseTranscript đọc một tệp transcript JSONL, tách từng vòng tương tác và lọc sạch mọi bí mật qua redact.ScrubText.
func ParseTranscript(disc DiscoveredConversation) (*ParsedConversation, error) {
	rawBytes, err := os.ReadFile(disc.TranscriptPath)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(rawBytes)
	res := &ParsedConversation{
		ConversationID: disc.ConversationID,
		Harness:        disc.Harness,
		SourcePath:     disc.TranscriptPath,
		SourceSHA256:   hex.EncodeToString(sum[:]),
		LastActivityAt: disc.ModTime.UTC(),
	}

	// Bước 1: Quét từng dòng JSONL, tách lượt USER_INPUT/user và gom tool_calls + phản hồi AI vào đúng vòng hiện hành.
	scanner := bufio.NewScanner(strings.NewReader(string(rawBytes)))
	scanner.Buffer(make([]byte, 64*1024), 8*1024*1024)
	var cur *Turn
	fileSeen := map[string]bool{}
	cmdSeen := map[string]bool{}
	allFileSet := map[string]bool{}
	projectVotes := map[string]int{}

	flushTurn := func() {
		if cur == nil {
			return
		}
		cur.AssistantSummary = buildAssistantSummary(cur.AssistantParts)
		res.Turns = append(res.Turns, *cur)
		cur = nil
		fileSeen = map[string]bool{}
		cmdSeen = map[string]bool{}
	}

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var ev rawTranscriptLine
		if json.Unmarshal([]byte(line), &ev) != nil {
			continue
		}
		tsStr := firstNonEmpty(ev.CreatedAt, ev.Timestamp)
		ts := parseFlexibleTime(tsStr)
		if !ts.IsZero() {
			if res.StartedAt.IsZero() || ts.Before(res.StartedAt) {
				res.StartedAt = ts
			}
			if ts.After(res.LastActivityAt) {
				res.LastActivityAt = ts
			}
		}

		// Bước 2: Phân loại dòng người dùng, dòng tool call hay dòng phản hồi trợ lý (bỏ qua SYSTEM_MESSAGE).
		if isSystemTranscriptEvent(ev) {
			continue
		}
		if userText, ok := extractUserTurnText(ev); ok {
			flushTurn()
			cleanUser := redact.ScrubText(userText)
			voteProjectFromText(cleanUser, projectVotes)
			cur = &Turn{
				Index:      len(res.Turns) + 1,
				Timestamp:  tsStr,
				UserPrompt: cleanUser,
			}
			continue
		}
		if cur == nil {
			continue
		}
		// Trích xuất tệp chỉnh sửa và lệnh thực thi từ tool_calls của Antigravity.
		for _, tc := range ev.ToolCalls {
			extractToolCallActivity(tc, cur, fileSeen, cmdSeen, allFileSet, projectVotes)
		}
		if asstText := extractAssistantTurnText(ev); asstText != "" {
			cleanAsst := redact.ScrubText(asstText)
			cur.AssistantParts = append(cur.AssistantParts, cleanAsst)
			voteProjectFromText(cleanAsst, projectVotes)
		}
	}
	flushTurn()

	// Bước 3: Tổng hợp danh sách tệp đã chạm và suy đoán tên dự án từ các đường dẫn phổ biến nhất.
	for f := range allFileSet {
		res.AllFiles = append(res.AllFiles, f)
	}
	sort.Strings(res.AllFiles)
	res.Project = pickTopProject(projectVotes)
	if res.StartedAt.IsZero() {
		res.StartedAt = disc.ModTime.UTC()
	}
	return res, nil
}

// isSystemTranscriptEvent trả về true với các bản ghi hệ thống (hook/system message) không thuộc nội dung hội thoại.
func isSystemTranscriptEvent(ev rawTranscriptLine) bool {
	t := strings.ToUpper(strings.TrimSpace(ev.Type))
	s := strings.ToUpper(strings.TrimSpace(ev.Source))
	return t == "SYSTEM_MESSAGE" || s == "SYSTEM" || s == "SYSTEM_SDK"
}

// extractUserTurnText trích xuất nội dung lời nhắn người dùng (gỡ thẻ <USER_REQUEST> của Antigravity nếu có).
func extractUserTurnText(ev rawTranscriptLine) (string, bool) {
	isUser := strings.EqualFold(ev.Type, "USER_INPUT") ||
		strings.EqualFold(ev.Source, "USER_EXPLICIT") ||
		strings.EqualFold(ev.Role, "user") ||
		strings.EqualFold(ev.Type, "user") ||
		(ev.Message != nil && strings.EqualFold(ev.Message.Role, "user"))
	if !isUser {
		return "", false
	}
	raw := decodeContentField(ev.Content)
	if raw == "" && ev.Message != nil {
		raw = decodeContentField(ev.Message.Content)
	}
	if m := reUserRequestTag.FindStringSubmatch(raw); len(m) > 1 {
		raw = m[1]
	}
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.HasPrefix(raw, "The following is a <SYSTEM_MESSAGE>") {
		return "", false
	}
	return raw, true
}

// extractAssistantTurnText trích xuất văn bản phản hồi hiển thị cho người dùng từ bản ghi trợ lý.
func extractAssistantTurnText(ev rawTranscriptLine) string {
	isAsst := (strings.EqualFold(ev.Source, "MODEL") && strings.EqualFold(ev.Type, "GENERIC")) ||
		strings.EqualFold(ev.Role, "assistant") ||
		strings.EqualFold(ev.Type, "assistant") ||
		(ev.Message != nil && strings.EqualFold(ev.Message.Role, "assistant"))
	if !isAsst {
		return ""
	}
	raw := decodeContentField(ev.Content)
	if raw == "" && ev.Message != nil {
		raw = decodeContentField(ev.Message.Content)
	}
	return strings.TrimSpace(raw)
}

// extractToolCallActivity gom các tệp đã tạo/sửa và lệnh đã chạy trong một tool_call vào lượt hiện hành.
func extractToolCallActivity(tc rawToolCall, cur *Turn, fileSeen, cmdSeen, allFiles map[string]bool, projectVotes map[string]int) {
	// Phân tách công cụ ghi tệp (gom vào FilesTouched) và công cụ chạy shell (ẩn bí mật rồi gom vào CommandsRun).
	name := strings.ToLower(strings.TrimSpace(tc.Name))
	switch name {
	case "write_file", "edit_file", "replace_file_content", "multi_replace_file_content", "create_file", "delete_file", "write", "edit", "multiedit", "notebookedit":
		p := cleanArgString(tc.Args, "Path", "TargetFile", "file_path", "path", "notebook_path")
		if p != "" {
			voteProjectFromText(p, projectVotes)
			short := filepath.ToSlash(p)
			if !fileSeen[short] {
				fileSeen[short] = true
				cur.FilesTouched = append(cur.FilesTouched, short)
			}
			allFiles[short] = true
		}
	case "run_command", "bash", "shell", "execute_command", "powershell":
		summary := cleanArgString(tc.Args, "toolSummary")
		cmd := redact.ScrubText(cleanArgString(tc.Args, "CommandLine", "command", "cmd"))
		label := summary
		if label == "" {
			label = truncateLine(cmd, 110)
		} else if cmd != "" {
			label = summary + " (`" + truncateLine(cmd, 80) + "`)"
		}
		if label != "" && !cmdSeen[label] {
			cmdSeen[label] = true
			cur.CommandsRun = append(cur.CommandsRun, label)
		}
		voteProjectFromText(cmd, projectVotes)
	}
}

// decodeContentField giải mã trường content dạng chuỗi hoặc mảng khối text ({type:"text", text:"..."}).
func decodeContentField(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	// Thử giải mã dạng chuỗi phẳng trước; nếu thất bại thì giải mã dạng mảng khối nội dung của Claude/Codex.
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var blocks []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if json.Unmarshal(raw, &blocks) == nil {
		var parts []string
		for _, b := range blocks {
			if strings.TrimSpace(b.Text) != "" {
				parts = append(parts, b.Text)
			}
		}
		return strings.Join(parts, "\n")
	}
	return ""
}

// cleanArgString lấy giá trị chuỗi từ bản đồ tham số tool_call và gỡ lớp ngoặc kép thừa của bản ghi transcript.
func cleanArgString(args map[string]any, keys ...string) string {
	for _, k := range keys {
		v, ok := args[k]
		if !ok {
			continue
		}
		s, ok := v.(string)
		if !ok {
			continue
		}
		s = strings.TrimSpace(s)
		if unq, err := strconv.Unquote(s); err == nil {
			s = strings.TrimSpace(unq)
		}
		if s != "" {
			return s
		}
	}
	return ""
}

// buildAssistantSummary trích tóm tắt súc tích từ phản hồi cuối của AI trong vòng (giữ đủ ý chính, không cắt cụt từ).
func buildAssistantSummary(parts []string) string {
	if len(parts) == 0 {
		return ""
	}
	last := strings.TrimSpace(parts[len(parts)-1])
	// Gỡ 2 dòng tiền tố [c4] / [Sen-VN v...] để tóm tắt gọn mắt.
	var kept []string
	for _, line := range strings.Split(strings.ReplaceAll(last, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(line)
		if t == "[c4]" || strings.HasPrefix(t, "[Sen-VN v") {
			continue
		}
		if t != "" {
			kept = append(kept, t)
		}
		if len(kept) >= 4 {
			break
		}
	}
	return truncateLine(strings.Join(kept, " "), 360)
}

// voteProjectFromText tăng phiếu nhận diện tên dự án khi thấy đường dẫn Projects/<name> hoặc Platform/<name>.
func voteProjectFromText(s string, votes map[string]int) {
	for _, m := range reProjectPathWin.FindAllStringSubmatch(s, -1) {
		if len(m) > 1 {
			name := sanitizeSlug(m[1])
			if name != "" {
				votes[name]++
			}
		}
	}
}

// pickTopProject chọn tên dự án xuất hiện nhiều nhất trong cuộc trò chuyện (mặc định "general").
func pickTopProject(votes map[string]int) string {
	best, bestCount := "general", 0
	for name, cnt := range votes {
		if cnt > bestCount || (cnt == bestCount && name < best) {
			best, bestCount = name, cnt
		}
	}
	return best
}

// sanitizeSlug chuẩn hóa tên thư mục/tệp an toàn cho Windows, macOS và Linux.
func sanitizeSlug(s string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else if r == ' ' || r == '.' {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-_")
	if len(out) > 48 {
		out = out[:48]
	}
	return out
}

// parseFlexibleTime đọc dấu thời gian RFC3339/RFC3339Nano.
func parseFlexibleTime(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC()
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC()
	}
	return time.Time{}
}

// firstNonEmpty trả về chuỗi đầu tiên khác rỗng sau khi cắt khoảng trắng.
func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// truncateLine nén chuỗi về một dòng duy nhất và cắt gọn ở ngưỡng ký tự chỉ định.
func truncateLine(s string, maxLen int) string {
	single := strings.Join(strings.Fields(s), " ")
	runes := []rune(single)
	if len(runes) <= maxLen {
		return single
	}
	return string(runes[:maxLen]) + "…"
}
