// Tệp sweep.go điều phối quét cuộc trò chuyện im lặng >= 4 giờ, xuất tệp .senchat.md nguyên tử, đồng bộ rclone lên cloud và giới hạn tần suất khi chạy thụ động qua hook.
package archive

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// SweepOptions điều chỉnh hành vi quét sao lưu (ngưỡng thời gian rảnh, ép sao lưu ngay, lọc theo mã hội thoại).
type SweepOptions struct {
	IdleOverride time.Duration
	Force        bool
	ConvIDFilter string
	Now          time.Time
}

// SweepResult tổng hợp số lượng cuộc trò chuyện đã sao lưu, bỏ qua và lỗi (nếu có) trong một lượt quét.
type SweepResult struct {
	Archived   []IndexEntry
	Skipped    int
	SyncErrors []string
}

// runRcloneSync đẩy một tệp sao lưu lên remote rclone (biến gói để kiểm thử đơn vị thay thế).
var runRcloneSync = defaultRunRcloneSync

// defaultRunRcloneSync gọi trực tiếp tệp thực thi rclone (không qua shell) để sao chép tệp lên thư mục đích trên cloud.
func defaultRunRcloneSync(ctx context.Context, localFile, remoteDest string) error {
	rcloneBin, err := exec.LookPath("rclone")
	if err != nil {
		return fmt.Errorf("rclone not found on PATH: %w", err)
	}
	tctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(tctx, rcloneBin, "copy", localFile, remoteDest)
	hideWindow(cmd)
	if out, rErr := cmd.CombinedOutput(); rErr != nil {
		return fmt.Errorf("rclone copy failed: %v (%s)", rErr, strings.TrimSpace(string(out)))
	}
	return nil
}

// Sweep quét các cuộc trò chuyện đạt ngưỡng rảnh (>= 4h mặc định) và có thay đổi kể từ lần sao lưu trước, xuất .senchat.md và đẩy rclone nếu cấu hình.
func Sweep(ctx context.Context, cfg Config, opts SweepOptions) (*SweepResult, error) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	idle := cfg.IdleDuration()
	if opts.IdleOverride > 0 {
		idle = opts.IdleOverride
	}
	discovered, err := DiscoverConversations()
	if err != nil {
		return nil, err
	}
	idx, err := LoadIndex()
	if err != nil {
		return nil, err
	}
	res := &SweepResult{}
	filter := strings.ToLower(strings.TrimSpace(opts.ConvIDFilter))

	// Bước 1: Duyệt từng transcript, lọc theo mã hội thoại (nếu có), ngưỡng rảnh và kiểm tra thay đổi mtime/size.
	for _, disc := range discovered {
		if filter != "" && !strings.Contains(strings.ToLower(disc.ConversationID), filter) {
			continue
		}
		if !opts.Force && now.Sub(disc.ModTime) < idle {
			res.Skipped++
			continue
		}
		if prev, ok := idx.Entries[disc.Key()]; ok && !opts.Force {
			if prev.ModTimeUnix == disc.ModTime.Unix() && prev.Size == disc.Size {
				res.Skipped++
				continue
			}
		}
		// Bước 2: Phân tích nội dung (ẩn bí mật), bỏ qua cuộc trò chuyện không có lượt người dùng nào.
		parsed, pErr := ParseTranscript(disc)
		if pErr != nil || len(parsed.Turns) == 0 {
			res.Skipped++
			continue
		}
		if !opts.Force && now.Sub(parsed.LastActivityAt) < idle {
			res.Skipped++
			continue
		}
		// Bước 3: Ghi nguyên tử tệp .senchat.md vào <Dir>/<project>/YYYY-MM-DD_<project>_<conv8>.senchat.md.
		projDir := filepath.Join(cfg.Dir, sanitizeSlug(parsed.Project))
		if err := os.MkdirAll(projDir, 0o755); err != nil {
			return res, err
		}
		outPath := filepath.Join(projDir, ArchiveFilename(parsed))
		md := RenderSenChatMarkdown(parsed, now)
		tmp := outPath + ".tmp"
		if err := os.WriteFile(tmp, []byte(md), 0o600); err != nil {
			return res, err
		}
		if err := os.Rename(tmp, outPath); err != nil {
			return res, err
		}

		// Bước 4: Đẩy lên cloud bằng rclone nếu người dùng đã cấu hình rclone_remote (lỗi mạng không làm mất bản cục bộ).
		syncedRemote := ""
		if remote := strings.TrimRight(strings.TrimSpace(cfg.RcloneRemote), "/"); remote != "" {
			dest := remote + "/" + sanitizeSlug(parsed.Project)
			if sErr := runRcloneSync(ctx, outPath, dest); sErr != nil {
				res.SyncErrors = append(res.SyncErrors, fmt.Sprintf("%s: %v", filepath.Base(outPath), sErr))
			} else {
				syncedRemote = dest
			}
		}
		entry := IndexEntry{
			ConversationID: parsed.ConversationID,
			Harness:        parsed.Harness,
			Project:        parsed.Project,
			SourcePath:     parsed.SourcePath,
			ModTimeUnix:    disc.ModTime.Unix(),
			Size:           disc.Size,
			OutputPath:     outPath,
			SourceSHA256:   parsed.SourceSHA256,
			SyncedRemote:   syncedRemote,
			ArchivedAt:     now.UTC().Format(time.RFC3339),
		}
		idx.Entries[disc.Key()] = entry
		res.Archived = append(res.Archived, entry)
	}
	if len(res.Archived) > 0 {
		_ = idx.Save()
	}
	return res, nil
}

// hookSweepMinInterval giới hạn chu kỳ quét thụ động từ hook tối đa 1 lần mỗi 15 phút để không làm chậm phiên IDE.
const hookSweepMinInterval = 15 * time.Minute

// MaybeBackgroundSweep chạy quét sao lưu thụ động từ hook (chỉ thực thi khi bật và đã quá 15 phút kể từ lượt quét gần nhất).
func MaybeBackgroundSweep() {
	cfg, err := LoadConfig()
	if err != nil || !cfg.Enabled {
		return
	}
	base, err := resolveConfigBaseDir()
	if err != nil {
		return
	}
	stampPath := filepath.Join(base, "archive_last_sweep.txt")
	if info, sErr := os.Stat(stampPath); sErr == nil && time.Since(info.ModTime()) < hookSweepMinInterval {
		return
	}
	_ = os.MkdirAll(base, 0o700)
	_ = os.WriteFile(stampPath, []byte(time.Now().UTC().Format(time.RFC3339)+"\n"), 0o600)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, _ = Sweep(ctx, cfg, SweepOptions{})
}
