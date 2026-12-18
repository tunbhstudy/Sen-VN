// Tệp commands_archive.go cài đặt lệnh `sen archive` để cấu hình, quét tự động sau 4h, sao lưu tức thì, cài lịch nền và khôi phục lịch sử hội thoại từ tệp .senchat.md.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/developerfs0110/Sen-VN/internal/archive"
)

// cmdArchive điều phối các lệnh con của `sen archive`: sweep, now, list, config, schedule và restore.
func cmdArchive(cwd string, args []string, stdout io.Writer) error {
	_ = cwd
	if len(args) == 0 {
		printArchiveUsage(stdout)
		return nil
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]
	switch sub {
	case "sweep":
		return cmdArchiveSweep(rest, stdout)
	case "now":
		return cmdArchiveNow(rest, stdout)
	case "list":
		return cmdArchiveList(stdout)
	case "config":
		return cmdArchiveConfig(rest, stdout)
	case "schedule":
		return cmdArchiveSchedule(rest, stdout)
	case "restore":
		return cmdArchiveRestore(rest, stdout)
	default:
		printArchiveUsage(stdout)
		return fmt.Errorf("unknown archive subcommand %q", sub)
	}
}

// printArchiveUsage in hướng dẫn các lệnh con của `sen archive`.
func printArchiveUsage(w io.Writer) {
	fmt.Fprint(w, `Usage:
  sen archive sweep [--idle 4h] [--force]
  sen archive now [conversation_id_prefix]
  sen archive list
  sen archive config [--dir <path>] [--idle 4h] [--rclone-remote <remote:path>] [--enable|--disable]
  sen archive schedule --install [--every 30] | --uninstall | --status
  sen archive restore <file.senchat.md>
`)
}

// cmdArchiveSweep quét các cuộc trò chuyện đã im lặng đủ ngưỡng (mặc định 4h) và xuất tệp .senchat.md (+ đồng bộ rclone nếu bật).
func cmdArchiveSweep(args []string, stdout io.Writer) error {
	// Phân tích cờ --idle/--force, chạy Sweep và in tóm tắt từng cuộc trò chuyện đã sao lưu.
	fs := flag.NewFlagSet("archive sweep", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	idleStr := fs.String("idle", "", "override idle duration (e.g. 4h, 30m)")
	force := fs.Bool("force", false, "archive even if idle threshold not reached or unchanged")
	if err := fs.Parse(args); err != nil {
		return err
	}
	// Ép sao lưu tức thì cho bộ lọc mã hội thoại chỉ định (hoặc toàn bộ nếu không truyền bộ lọc).
	cfg, err := archive.LoadConfig()
	if err != nil {
		return err
	}
	var opts archive.SweepOptions
	opts.Force = *force
	if strings.TrimSpace(*idleStr) != "" {
		d, pErr := time.ParseDuration(strings.TrimSpace(*idleStr))
		if pErr != nil || d <= 0 {
			return fmt.Errorf("invalid --idle %q (example: 4h, 90m)", *idleStr)
		}
		opts.IdleOverride = d
	}
	res, err := archive.Sweep(context.Background(), cfg, opts)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Archive sweep complete: archived=%d skipped=%d dir=%s\n", len(res.Archived), res.Skipped, cfg.Dir)
	for _, e := range res.Archived {
		syncTag := "local"
		if e.SyncedRemote != "" {
			syncTag = "synced->" + e.SyncedRemote
		}
		fmt.Fprintf(stdout, "  [+] %s (%s) -> %s [%s]\n", e.ConversationID, e.Harness, e.OutputPath, syncTag)
	}
	for _, se := range res.SyncErrors {
		fmt.Fprintf(stdout, "  [!] sync warning: %s\n", se)
	}
	return nil
}

// cmdArchiveNow sao lưu tức thì một cuộc trò chuyện cụ thể (hoặc tất cả nếu bỏ trống bộ lọc) mà không cần chờ đủ 4 giờ.
func cmdArchiveNow(args []string, stdout io.Writer) error {
	// Ép sao lưu tức thì cho bộ lọc mã hội thoại chỉ định (hoặc toàn bộ nếu không truyền bộ lọc).
	cfg, err := archive.LoadConfig()
	if err != nil {
		return err
	}
	filter := ""
	if len(args) > 0 {
		filter = strings.TrimSpace(args[0])
	}
	res, err := archive.Sweep(context.Background(), cfg, archive.SweepOptions{
		Force:        true,
		ConvIDFilter: filter,
	})
	if err != nil {
		return err
	}
	if len(res.Archived) == 0 {
		fmt.Fprintf(stdout, "No matching conversations with user turns found (filter=%q).\n", filter)
		return nil
	}
	for _, e := range res.Archived {
		syncTag := "local"
		if e.SyncedRemote != "" {
			syncTag = "synced->" + e.SyncedRemote
		}
		fmt.Fprintf(stdout, "Archived %s (%s) -> %s [%s]\n", e.ConversationID, e.Harness, e.OutputPath, syncTag)
	}
	for _, se := range res.SyncErrors {
		fmt.Fprintf(stdout, "Sync warning: %s\n", se)
	}
	return nil
}

// cmdArchiveList liệt kê toàn bộ các cuộc trò chuyện đã sao lưu trong chỉ mục archive_index.json.
func cmdArchiveList(stdout io.Writer) error {
	idx, err := archive.LoadIndex()
	if err != nil {
		return err
	}
	if len(idx.Entries) == 0 {
		fmt.Fprintln(stdout, "No archived conversations yet. Run `sen archive sweep` or `sen archive now`.")
		return nil
	}
	entries := make([]archive.IndexEntry, 0, len(idx.Entries))
	for _, e := range idx.Entries {
		entries = append(entries, e)
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].ArchivedAt > entries[j].ArchivedAt
	})
	fmt.Fprintf(stdout, "Archived conversations (%d):\n", len(entries))
	for _, e := range entries {
		syncTag := "local"
		if e.SyncedRemote != "" {
			syncTag = e.SyncedRemote
		}
		fmt.Fprintf(stdout, "  - %s | %s | %s | %s | cloud=%s\n", e.ArchivedAt, e.Project, e.Harness, e.OutputPath, syncTag)
	}
	return nil
}

// cmdArchiveConfig xem hoặc cập nhật cấu hình sao lưu (thư mục lưu, ngưỡng giờ, remote rclone, bật/tắt).
func cmdArchiveConfig(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("archive config", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dirFlag := fs.String("dir", "", "local or cloud-synced archive output directory")
	idleFlag := fs.String("idle", "", "idle threshold before auto-archiving (e.g. 4h)")
	rcloneFlag := fs.String("rclone-remote", "", "rclone remote destination (e.g. gdrive:Sen-VN-Archives, pass 'none' to clear)")
	enableFlag := fs.Bool("enable", false, "enable automatic archiving")
	disableFlag := fs.Bool("disable", false, "disable automatic archiving")
	if err := fs.Parse(args); err != nil {
		return err
	}
	// Ép sao lưu tức thì cho bộ lọc mã hội thoại chỉ định (hoặc toàn bộ nếu không truyền bộ lọc).
	cfg, err := archive.LoadConfig()
	if err != nil {
		return err
	}
	// Bước 1: Áp các tùy chọn người dùng truyền vào cấu hình hiện tại.
	changed := false
	if flagVisited(fs, "dir") && strings.TrimSpace(*dirFlag) != "" {
		cfg.Dir = strings.TrimSpace(*dirFlag)
		changed = true
	}
	if flagVisited(fs, "idle") && strings.TrimSpace(*idleFlag) != "" {
		d, pErr := time.ParseDuration(strings.TrimSpace(*idleFlag))
		if pErr != nil || d < time.Minute {
			return fmt.Errorf("invalid --idle %q (minimum 1m, e.g. 4h)", *idleFlag)
		}
		cfg.IdleHours = d.Hours()
		changed = true
	}
	if flagVisited(fs, "rclone-remote") {
		v := strings.TrimSpace(*rcloneFlag)
		if strings.EqualFold(v, "none") || v == "" {
			cfg.RcloneRemote = ""
		} else {
			cfg.RcloneRemote = v
		}
		changed = true
	}
	if *enableFlag {
		cfg.Enabled = true
		changed = true
	}
	if *disableFlag {
		cfg.Enabled = false
		changed = true
	}
	// Bước 2: Lưu cấu hình nếu có thay đổi và in trạng thái hiện hành.
	if changed {
		if err := archive.SaveConfig(cfg); err != nil {
			return err
		}
	}
	remoteLabel := cfg.RcloneRemote
	if remoteLabel == "" {
		remoteLabel = "(none)"
	}
	fmt.Fprintf(stdout, "Archive config: enabled=%t idle=%.2fh dir=%s rclone_remote=%s\n",
		cfg.Enabled, cfg.IdleHours, cfg.Dir, remoteLabel)
	return nil
}

// cmdArchiveSchedule cài đặt, gỡ bỏ hoặc kiểm tra lịch chạy nền `sen archive sweep` trên Windows Task Scheduler / cron.
func cmdArchiveSchedule(args []string, stdout io.Writer) error {
	// Điều phối cài đặt, gỡ bỏ hoặc kiểm tra trạng thái tác vụ định kỳ trên Windows Task Scheduler / cron.
	fs := flag.NewFlagSet("archive schedule", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	install := fs.Bool("install", false, "install background sweep schedule")
	uninstall := fs.Bool("uninstall", false, "uninstall background sweep schedule")
	status := fs.Bool("status", false, "check background sweep schedule status")
	every := fs.Int("every", 30, "sweep interval in minutes (default 30)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	switch {
	case *install:
		exe, _ := os.Executable()
		msg, err := archive.InstallScheduler(exe, *every)
		if err != nil {
			return err
		}
		fmt.Fprintln(stdout, msg)
		return nil
	case *uninstall:
		msg, err := archive.UninstallScheduler()
		if err != nil {
			return err
		}
		fmt.Fprintln(stdout, msg)
		return nil
	case *status:
		msg, err := archive.SchedulerStatus()
		if err != nil {
			return err
		}
		fmt.Fprintln(stdout, msg)
		return nil
	default:
		return fmt.Errorf("pass one of --install, --uninstall, or --status")
	}
}

// cmdArchiveRestore đọc tệp .senchat.md và xuất khối ngữ cảnh khôi phục chuẩn để nạp lại vào Antigravity/Sen.
func cmdArchiveRestore(args []string, stdout io.Writer) error {
	if len(args) == 0 || strings.TrimSpace(args[0]) == "" {
		return fmt.Errorf("missing <file.senchat.md> path")
	}
	out, err := archive.FormatRestoreBrief(strings.TrimSpace(args[0]))
	if err != nil {
		return err
	}
	fmt.Fprint(stdout, out)
	return nil
}
