// Package archive cài đặt cơ chế tự động tóm tắt và sao lưu từng cuộc trò chuyện AI (Antigravity, Claude Code, Codex) thành một tệp .senchat.md duy nhất sau khoảng thời gian không tương tác (mặc định 4 giờ) để đồng bộ cloud và tái hiện toàn bộ lịch sử khi đổi máy/cài lại hệ điều hành.
package archive

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// DefaultIdleHours là ngưỡng thời gian không tương tác mặc định (4 giờ) trước khi Sen tự động sao lưu cuộc trò chuyện.
const DefaultIdleHours = 4.0

// ArchiveSchemaVersion định danh phiên bản khuôn dạng tệp .senchat.md để tương thích khôi phục lâu dài.
const ArchiveSchemaVersion = "sen-chat-archive/v1"

// Config lưu cấu hình sao lưu lịch sử hội thoại cấp người dùng tại <ConfigDir>/sen-vn/archive_config.json.
type Config struct {
	Dir          string  `json:"dir"`
	IdleHours    float64 `json:"idle_hours"`
	RcloneRemote string  `json:"rclone_remote,omitempty"`
	Enabled      bool    `json:"enabled"`
}

// IndexEntry ghi nhận dấu vết phiên bản transcript gần nhất đã được sao lưu thành công (chống ghi lặp/đẩy lặp).
type IndexEntry struct {
	ConversationID string `json:"conversation_id"`
	Harness        string `json:"harness"`
	Project        string `json:"project"`
	SourcePath     string `json:"source_path"`
	ModTimeUnix    int64  `json:"mod_time_unix"`
	Size           int64  `json:"size"`
	OutputPath     string `json:"output_path"`
	SourceSHA256   string `json:"source_sha256"`
	SyncedRemote   string `json:"synced_remote,omitempty"`
	ArchivedAt     string `json:"archived_at"`
}

// Index ánh xạ khóa cuộc trò chuyện (<harness>:<id>) tới bản ghi sao lưu mới nhất.
type Index struct {
	Entries map[string]IndexEntry `json:"entries"`
}

// configDirOverride cho phép bộ test đơn vị cô lập thư mục cấu hình và chỉ mục sao lưu vào thư mục tạm.
var configDirOverride string

// homeDirOverride cho phép bộ test đơn vị cô lập thư mục home khi quét transcript giả lập.
var homeDirOverride string

// SetDirsForTesting ghi đè thư mục cấu hình và thư mục home cho kiểm thử đơn vị và trả về hàm khôi phục.
func SetDirsForTesting(cfgDir, homeDir string) func() {
	prevCfg, prevHome := configDirOverride, homeDirOverride
	configDirOverride, homeDirOverride = cfgDir, homeDir
	return func() {
		configDirOverride, homeDirOverride = prevCfg, prevHome
	}
}

// resolveConfigBaseDir trả về thư mục gốc chứa cấu hình Sen cấp người dùng (<OSConfigDir>/sen-vn).
func resolveConfigBaseDir() (string, error) {
	if strings.TrimSpace(configDirOverride) != "" {
		return filepath.Join(configDirOverride, "sen-vn"), nil
	}
	base, err := workspace.TrustedUserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "sen-vn"), nil
}

// resolveHomeDir trả về thư mục home thật của người dùng qua API hồ sơ hệ điều hành.
func resolveHomeDir() (string, error) {
	if strings.TrimSpace(homeDirOverride) != "" {
		return homeDirOverride, nil
	}
	return workspace.TrustedUserHomeDir()
}

// DefaultArchiveDir trả về thư mục sao lưu mặc định (%USERPROFILE%\Sen-VN-Archives hoặc ~/Sen-VN-Archives).
func DefaultArchiveDir() string {
	if home, err := resolveHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		return filepath.Join(home, "Sen-VN-Archives")
	}
	return "Sen-VN-Archives"
}

// DefaultConfig trả về cấu hình sao lưu mặc định (bật, ngưỡng 4 giờ, thư mục mặc định).
func DefaultConfig() Config {
	return Config{
		Dir:       DefaultArchiveDir(),
		IdleHours: DefaultIdleHours,
		Enabled:   true,
	}
}

// IdleDuration chuyển ngưỡng giờ cấu hình thành time.Duration hợp lệ (tối thiểu 1 phút).
func (c Config) IdleDuration() time.Duration {
	h := c.IdleHours
	if h <= 0 {
		h = DefaultIdleHours
	}
	d := time.Duration(h * float64(time.Hour))
	if d < time.Minute {
		return time.Minute
	}
	return d
}

// LoadConfig đọc cấu hình sao lưu từ đĩa; nếu chưa tồn tại thì trả về cấu hình mặc định.
func LoadConfig() (Config, error) {
	cfg := DefaultConfig()
	base, err := resolveConfigBaseDir()
	if err != nil {
		return cfg, err
	}
	raw, err := os.ReadFile(filepath.Join(base, "archive_config.json"))
	if os.IsNotExist(err) {
		return cfg, nil
	}
	if err != nil {
		return cfg, err
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return DefaultConfig(), fmt.Errorf("invalid archive_config.json: %w", err)
	}
	if strings.TrimSpace(cfg.Dir) == "" {
		cfg.Dir = DefaultArchiveDir()
	}
	if cfg.IdleHours <= 0 {
		cfg.IdleHours = DefaultIdleHours
	}
	return cfg, nil
}

// SaveConfig lưu cấu hình sao lưu nguyên tử (ghi tệp tạm rồi đổi tên) với quyền 0600.
func SaveConfig(cfg Config) error {
	base, err := resolveConfigBaseDir()
	if err != nil {
		return err
	}
	if strings.TrimSpace(cfg.Dir) == "" {
		cfg.Dir = DefaultArchiveDir()
	}
	if cfg.IdleHours <= 0 {
		cfg.IdleHours = DefaultIdleHours
	}
	if err := os.MkdirAll(base, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	dst := filepath.Join(base, "archive_config.json")
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

// LoadIndex đọc chỉ mục các cuộc trò chuyện đã sao lưu từ archive_index.json.
func LoadIndex() (*Index, error) {
	idx := &Index{Entries: map[string]IndexEntry{}}
	base, err := resolveConfigBaseDir()
	if err != nil {
		return idx, err
	}
	raw, err := os.ReadFile(filepath.Join(base, "archive_index.json"))
	if os.IsNotExist(err) {
		return idx, nil
	}
	if err != nil {
		return idx, err
	}
	if err := json.Unmarshal(raw, idx); err != nil {
		return &Index{Entries: map[string]IndexEntry{}}, nil
	}
	if idx.Entries == nil {
		idx.Entries = map[string]IndexEntry{}
	}
	return idx, nil
}

// Save ghi chỉ mục sao lưu nguyên tử ra đĩa để lần quét sau bỏ qua các cuộc trò chuyện không đổi.
func (idx *Index) Save() error {
	base, err := resolveConfigBaseDir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(base, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		return err
	}
	dst := filepath.Join(base, "archive_index.json")
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}
