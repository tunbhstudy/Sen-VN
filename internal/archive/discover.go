// Tệp discover.go quét tự động các tệp transcript cuộc trò chuyện của Antigravity, Claude Code và Codex trong thư mục home người dùng.
package archive

import (
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// DiscoveredConversation mô tả một tệp transcript tìm thấy trên đĩa trước khi phân tích nội dung.
type DiscoveredConversation struct {
	ConversationID string
	Harness        string
	TranscriptPath string
	ModTime        time.Time
	Size           int64
}

// Key trả về khóa định danh duy nhất (<harness>:<conversation_id>) dùng trong chỉ mục sao lưu.
func (d DiscoveredConversation) Key() string {
	return d.Harness + ":" + d.ConversationID
}

// DiscoverConversations quét toàn bộ transcript của Antigravity, Claude Code và Codex rồi sắp theo thời gian sửa mới nhất.
func DiscoverConversations() ([]DiscoveredConversation, error) {
	home, err := resolveHomeDir()
	if err != nil {
		return nil, err
	}
	var out []DiscoveredConversation
	// Bước 1: Quét Antigravity (~/.gemini/antigravity/brain/<id>/.system_generated/logs/transcript.jsonl).
	for _, brainDir := range []string{
		filepath.Join(home, ".gemini", "antigravity", "brain"),
		filepath.Join(home, ".gemini", "antigravity-cli", "brain"),
	} {
		out = append(out, discoverAntigravityBrain(brainDir)...)
	}
	// Bước 2: Quét Claude Code (~/.claude/projects/*/*.jsonl) và Codex (~/.codex/sessions/**/*.jsonl).
	out = append(out, discoverJSONLTree(filepath.Join(home, ".claude", "projects"), "claude")...)
	out = append(out, discoverJSONLTree(filepath.Join(home, ".codex", "sessions"), "codex")...)

	sort.Slice(out, func(i, j int) bool {
		return out[i].ModTime.After(out[j].ModTime)
	})
	return out, nil
}

// discoverAntigravityBrain tìm tất cả transcript.jsonl trong từng thư mục cuộc trò chuyện của Antigravity.
func discoverAntigravityBrain(brainDir string) []DiscoveredConversation {
	entries, err := os.ReadDir(brainDir)
	if err != nil {
		return nil
	}
	// Duyệt từng thư mục hội thoại con và kiểm tra tệp transcript.jsonl không rỗng.
	var out []DiscoveredConversation
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		convID := strings.TrimSpace(e.Name())
		if convID == "" || strings.HasPrefix(convID, ".") {
			continue
		}
		tp := filepath.Join(brainDir, convID, ".system_generated", "logs", "transcript.jsonl")
		info, sErr := os.Stat(tp)
		if sErr != nil || info.IsDir() || info.Size() == 0 {
			continue
		}
		out = append(out, DiscoveredConversation{
			ConversationID: convID,
			Harness:        "antigravity",
			TranscriptPath: tp,
			ModTime:        info.ModTime(),
			Size:           info.Size(),
		})
	}
	return out
}

// discoverJSONLTree tìm các tệp .jsonl không rỗng dưới thư mục session của Claude Code hoặc Codex.
func discoverJSONLTree(rootDir, harness string) []DiscoveredConversation {
	if _, err := os.Stat(rootDir); err != nil {
		return nil
	}
	// Đệ quy quét cây thư mục session để gom mọi tệp .jsonl hợp lệ.
	var out []DiscoveredConversation
	_ = filepath.WalkDir(rootDir, func(p string, d fs.DirEntry, wErr error) error {
		if wErr != nil || d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(strings.ToLower(d.Name()), ".jsonl") {
			return nil
		}
		info, sErr := d.Info()
		if sErr != nil || info.Size() == 0 {
			return nil
		}
		id := strings.TrimSuffix(d.Name(), filepath.Ext(d.Name()))
		out = append(out, DiscoveredConversation{
			ConversationID: id,
			Harness:        harness,
			TranscriptPath: p,
			ModTime:        info.ModTime(),
			Size:           info.Size(),
		})
		return nil
	})
	return out
}
