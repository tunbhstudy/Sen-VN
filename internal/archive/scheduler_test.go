// Tệp scheduler_test.go kiểm thử trình sinh VBScript ẩn cửa sổ cho tác vụ chạy nền Windows Task Scheduler.
package archive

import (
	"os/exec"
	"strings"
	"testing"
)

// TestBuildHiddenSweepVBSAndHideWindow xác minh cú pháp VBScript chạy ẩn (windowStyle=0) và thiết lập hideWindow an toàn.
func TestBuildHiddenSweepVBSAndHideWindow(t *testing.T) {
	vbs := buildHiddenSweepVBS(`C:\Users\MyWill\AppData\Local\Programs\sen\bin\sen.exe`)
	if !strings.Contains(vbs, `WScript.Shell`) || !strings.Contains(vbs, `archive sweep", 0, False`) {
		t.Fatalf("unexpected VBS launcher content: %q", vbs)
	}
	cmd := exec.Command("rclone", "version")
	hideWindow(cmd)
}
