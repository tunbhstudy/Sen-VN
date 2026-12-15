// Tệp followups_test.go kiểm thử cổng quản trị cho cờ `--set-timeout` ở lớp hook và bộ phân loại tự hành (kể cả dạng che giấu trong chuỗi lệnh).
package bridge

import (
	"testing"

	"github.com/developerfs0110/Sen-VN/internal/autonomy"
)

// TestSetTimeoutIsGovernanceGated xác minh --set-timeout là cờ quản trị (không phải loại tự duyệt) ở mọi dạng viết và không bị cờ thường che.
func TestSetTimeoutIsGovernanceGated(t *testing.T) {
	cases := [][]string{
		{"status", "--set-timeout", "1200"},
		{"status", "--set-timeout=1200"},
		{"status", "-set-timeout=7200"},
		{"status", "--gc", "--set-timeout", "60"},
		{"begin", "T", "--allow-delete", "--set-timeout=60"},
	}
	for _, args := range cases {
		r := SenArgsGateReason(args)
		if r == "" || IsRoutineGateReason(r) || IsHumanOnlyGateReason(r) {
			t.Fatalf("expected governance (non-routine) reason for %v, got %q", args, r)
		}
	}
	// Giá trị của cờ văn bản tự do không bị nhận nhầm thành cờ quản trị.
	if r := SenArgsGateReason([]string{"intake", "--quote", "--set-timeout", "--req", "x"}); r != "" {
		t.Fatalf("free-text value must not trigger the gate, got %q", r)
	}
	for _, line := range []string{
		"sen status --set-timeout 1200",
		`powershell -c "sen status --set-timeout=7200"`,
		"./bin/sen status '--set-timeout' 60",
	} {
		if got := autonomy.ClassifyCommand(line); got != autonomy.CatGovernance {
			t.Fatalf("expected %q classified as governance, got %q", line, got)
		}
	}
}

// TestConfigTrustBrokenIgnoresPlainDirectories xác minh thư mục không có .sen/config.json không bị coi là cấu hình hỏng (không chặn nhầm dự án chưa init).
func TestConfigTrustBrokenIgnoresPlainDirectories(t *testing.T) {
	if AutonomyStateUnverifiable(t.TempDir()) {
		t.Fatalf("a directory without Sen config must not be treated as unverifiable")
	}
	if AutonomyStateUnverifiable("") {
		t.Fatalf("empty root must not be treated as unverifiable")
	}
}
