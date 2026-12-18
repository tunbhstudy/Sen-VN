// Tệp scheduler.go cài đặt/gỡ lịch chạy nền `sen archive sweep` ẩn hoàn toàn cửa sổ trên Windows Task Scheduler (qua wscript.exe) hoặc cron Unix.
package archive

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// WindowsTaskName định danh tác vụ định kỳ trong Windows Task Scheduler cho sao lưu lịch sử hội thoại Sen-VN.
const WindowsTaskName = "SenVN-ChatArchive-Sweep"

// windowsLauncherPath trả về đường dẫn tệp VBScript chạy ngầm không bật cửa sổ console cho Task Scheduler.
func windowsLauncherPath() (string, error) {
	base, err := resolveConfigBaseDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "run-archive-sweep.vbs"), nil
}

// buildHiddenSweepVBS tạo nội dung VBScript khởi chạy `sen archive sweep` ở chế độ ẩn cửa sổ (windowStyle = 0).
func buildHiddenSweepVBS(senBin string) string {
	escaped := strings.ReplaceAll(strings.TrimSpace(senBin), `"`, `""`)
	return fmt.Sprintf("CreateObject(\"WScript.Shell\").Run \"\"\"%s\"\" archive sweep\", 0, False\r\n", escaped)
}

// InstallScheduler đăng ký tác vụ nền chạy `sen archive sweep` định kỳ mỗi intervalMin phút (ẩn cửa sổ trên Windows, mặc định 30 phút).
func InstallScheduler(senBin string, intervalMin int) (string, error) {
	if intervalMin < 5 {
		intervalMin = 30
	}
	bin := strings.TrimSpace(senBin)
	if bin == "" {
		bin = "sen"
	}
	if runtime.GOOS == "windows" {
		// Bước 1: Ghi tệp launcher VBScript ẩn cửa sổ console vào thư mục cấu hình cấp người dùng.
		vbsPath, err := windowsLauncherPath()
		if err != nil {
			return "", err
		}
		if err := os.MkdirAll(filepath.Dir(vbsPath), 0o700); err != nil {
			return "", err
		}
		if err := os.WriteFile(vbsPath, []byte(buildHiddenSweepVBS(bin)), 0o600); err != nil {
			return "", err
		}
		// Bước 2: Đăng ký Task Scheduler gọi wscript.exe (GUI subsystem -> không bao giờ bật cửa sổ đen).
		tr := fmt.Sprintf(`wscript.exe //B //Nologo "%s"`, vbsPath)
		cmd := exec.Command("schtasks", "/Create", "/SC", "MINUTE", "/MO", strconv.Itoa(intervalMin), "/TN", WindowsTaskName, "/TR", tr, "/F")
		out, err := cmd.CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("schtasks /Create failed: %v (%s)", err, strings.TrimSpace(string(out)))
		}
		return fmt.Sprintf("Installed hidden Windows Task Scheduler job %q (every %d min via %s)", WindowsTaskName, intervalMin, vbsPath), nil
	}
	return fmt.Sprintf("Unix/macOS: add this line to your crontab (`crontab -e`):\n*/%d * * * * %s archive sweep >/dev/null 2>&1", intervalMin, bin), nil
}

// UninstallScheduler gỡ bỏ tác vụ nền khỏi Windows Task Scheduler và dọn tệp launcher VBScript.
func UninstallScheduler() (string, error) {
	if runtime.GOOS == "windows" {
		cmd := exec.Command("schtasks", "/Delete", "/TN", WindowsTaskName, "/F")
		out, err := cmd.CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("schtasks /Delete failed: %v (%s)", err, strings.TrimSpace(string(out)))
		}
		if vbsPath, pErr := windowsLauncherPath(); pErr == nil {
			_ = os.Remove(vbsPath)
		}
		return fmt.Sprintf("Removed Windows Task Scheduler job %q", WindowsTaskName), nil
	}
	return "Unix/macOS: remove the `sen archive sweep` line from `crontab -e`.", nil
}

// SchedulerStatus kiểm tra trạng thái tác vụ nền hiện tại trên Windows Task Scheduler.
func SchedulerStatus() (string, error) {
	if runtime.GOOS == "windows" {
		cmd := exec.Command("schtasks", "/Query", "/TN", WindowsTaskName, "/FO", "LIST")
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Sprintf("Windows Task Scheduler job %q is NOT installed.", WindowsTaskName), nil
		}
		return strings.TrimSpace(string(out)), nil
	}
	return "Unix/macOS: inspect `crontab -l | grep 'sen archive sweep'`.", nil
}
