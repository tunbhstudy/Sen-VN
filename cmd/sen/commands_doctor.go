// Tệp commands_doctor.go cài đặt 2 lệnh vận hành `sen doctor` (chẩn đoán sức khỏe cài đặt/hook) và `sen uninstall` (gỡ hook an toàn).
package main

import (
	"flag"
	"fmt"
	"io"

	"github.com/developerfs0110/Sen-VN/internal/bridge"
)

// cmdDoctor chạy kiểm tra toàn diện tệp nhị phân, PATH, khóa HMAC, chữ ký cấu hình, hook Harness và rclone/archive.
func cmdDoctor(cwd string, args []string, stdout io.Writer) error {
	_ = args
	root := resolveProjectRoot(cwd)
	rep := bridge.RunDoctor(root)
	fmt.Fprint(stdout, bridge.FormatDoctorReport(rep))
	if rep.HasFailure() {
		return fmt.Errorf("doctor found failing health check(s)")
	}
	return nil
}

// cmdUninstall gỡ sạch hook Sen khỏi dự án (và toàn cục nếu --global); mặc định chỉ xem trước (dry-run) cho tới khi truyền --confirm.
func cmdUninstall(cwd string, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	global := fs.Bool("global", false, "also remove global Antigravity hooks and archive scheduler")
	purgeLedger := fs.Bool("purge-ledger", false, "also delete project .sen/ ledger directory")
	confirm := fs.Bool("confirm", false, "apply uninstall changes (default is dry-run preview)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	root := resolveProjectRoot(cwd)
	actions, err := bridge.UninstallSen(root, bridge.UninstallOptions{
		Global:      *global,
		PurgeLedger: *purgeLedger,
		Apply:       *confirm,
	})
	if err != nil {
		return err
	}
	// In danh sách thao tác sẽ chạy (dry-run) hoặc đã chạy (--confirm) cùng hướng dẫn xóa tệp nhị phân.
	if len(actions) == 0 {
		fmt.Fprintln(stdout, "Nothing to uninstall in this project.")
		return nil
	}
	mode := "DRY-RUN (pass --confirm to apply)"
	if *confirm {
		mode = "APPLIED"
	}
	fmt.Fprintf(stdout, "Sen uninstall [%s]:\n", mode)
	for _, a := range actions {
		fmt.Fprintf(stdout, "  - %s\n", a)
	}
	if *global {
		fmt.Fprintln(stdout, "To remove the binary itself: delete %LOCALAPPDATA%\\Programs\\sen (Windows) or ~/.local/bin/sen (Unix/macOS).")
	}
	return nil
}
