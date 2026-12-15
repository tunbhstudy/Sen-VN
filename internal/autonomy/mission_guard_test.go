// Tệp mission_guard_test.go kiểm thử việc khởi chạy `sen mission` bị xếp vào nhóm dành riêng cho người, để agent đang chạy tự hành không thể tự sinh mission lồng nhau.
package autonomy

import "testing"

// TestMissionLaunchIsHumanControl kiểm tra start/run (kể cả bọc shell) là CatHumanControl, còn status/report/stop vẫn tự do.
func TestMissionLaunchIsHumanControl(t *testing.T) {
	human := []string{
		`sen mission start --goal "build everything"`,
		`./bin/sen --project . mission run 261214-230000`,
		`powershell -c "sen.exe mission start --detach --goal x"`,
		`go run ./cmd/sen mission start --spec plan.md`,
	}
	for _, c := range human {
		if got := ClassifyCommand(c); got != CatHumanControl {
			t.Errorf("%q => %q, want %q", c, got, CatHumanControl)
		}
	}
	free := []string{
		`sen mission status`,
		`sen mission report 261214-230000`,
		`sen mission stop`,
		`echo "mission start" > notes.txt`,
	}
	for _, c := range free {
		if got := ClassifyCommand(c); got != CatNone {
			t.Errorf("%q => %q, want none", c, got)
		}
	}
}
