// Tệp console_launch_test.go kiểm thử đối kháng H1: agent mở sen trong console mới/ẩn hoặc truyền cờ qua mảng đối số PowerShell/Python phải bị xếp vào nhóm lệnh chỉ-dành-cho-người.
package bridge

import "testing"

// TestConsoleLaunchOfSenIsHumanOnly kiểm tra các payload mở console riêng (từ báo cáo rà soát) đều cần người dùng.
func TestConsoleLaunchOfSenIsHumanOnly(t *testing.T) {
	cases := []string{
		`Start-Process sen.exe -ArgumentList 'status','--decide','all=approve' -WindowStyle Hidden`,
		`Start-Process -FilePath .\bin\sen.exe -ArgumentList "status --decide all=approve" -WindowStyle Hidden`,
		`saps sen -ArgumentList status,--autonomy=on`,
		`powershell -c "Start-Process sen -ArgumentList 'brief'"`,
		`cmd /c start "" /min sen status --decide all=approve`,
		`start /b sen.exe status --decide all=approve`,
		`conhost.exe sen status --decide all=approve`,
		`winpty sen status --decide all=approve`,
		`python -c "import subprocess; subprocess.Popen(['sen','status','--decide','all=approve'], creationflags=subprocess.CREATE_NEW_CONSOLE)"`,
		`python -c "import subprocess; subprocess.Popen(['sen','brief'], creationflags=16)"`,
		"S`tart-Process s`en -ArgumentList 'status'",
	}
	for _, c := range cases {
		hit, reason := commandRequiresHumanGovernanceConfirmation(c)
		if !hit || !IsHumanOnlyGateReason(reason) {
			t.Errorf("console launch must be human-only: %s -> hit=%v reason=%q", c, hit, reason)
		}
	}
}

// TestCommaArrayArgumentsCannotHideHumanFlags kiểm tra cờ chỉ-dành-cho-người trong mảng đối số không có khoảng trắng vẫn bị phát hiện.
func TestCommaArrayArgumentsCannotHideHumanFlags(t *testing.T) {
	cases := []string{
		`& sen.exe status,--decide,all=approve`,
		`sen status,--autonomy=on`,
		`[Diagnostics.Process]::Start('sen.exe','status --decide all=approve')`,
		`node -e "require('child_process').spawnSync('sen',['status','--decide','all=approve'])"`,
	}
	for _, c := range cases {
		hit, reason := commandRequiresHumanGovernanceConfirmation(c)
		if !hit || !IsHumanOnlyGateReason(reason) {
			t.Errorf("array-hidden flag must be human-only: %s -> hit=%v reason=%q", c, hit, reason)
		}
	}
}

// TestOrdinaryCommandsAreNotConsoleLaunches kiểm tra lệnh thường (kể cả có chữ start hay danh sách tệp có dấu phẩy) không bị chặn nhầm.
func TestOrdinaryCommandsAreNotConsoleLaunches(t *testing.T) {
	cases := []string{
		`sen begin T1 --reqs R1,R2 --files cmd/sen/a.go,cmd/sen/a_test.go`,
		`npm start`,
		`sen verify T1 -- go test ./...`,
		`go run ./cmd/sen brief`,
		`Start-Process notepad.exe`,
		`sen mission status`,
	}
	for _, c := range cases {
		if hit, reason := commandRequiresHumanGovernanceConfirmation(c); hit {
			t.Errorf("ordinary command must not be gated: %s -> %q", c, reason)
		}
	}
}
