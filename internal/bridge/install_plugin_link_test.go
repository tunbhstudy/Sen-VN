// Kiểm thử đối kháng chạy scripts/install-sen.sh thật (cần sh, chạy trên Linux/macOS/CI): không có --from-clone thì không build
// và không liên kết plugin dù thư mục cha hay symlink tên scripts/ chứa bản clone giả; --from-clone hợp lệ thì build, cài và liên kết;
// thư mục ai cũng ghi được, plugin.json là symlink, thiếu Go hay trộn nguồn thì bị từ chối.
package bridge

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestInstallShFromCloneOnlyAndRefusesPlantedClones chạy install-sen.sh theo từng tình huống và kiểm build, cài đặt và liên kết plugin.
func TestInstallShFromCloneOnlyAndRefusesPlantedClones(t *testing.T) {
	shPath, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh is not available on this machine")
	}
	script, err := os.ReadFile(filepath.Join("..", "..", "scripts", "install-sen.sh"))
	if err != nil {
		t.Fatal(err)
	}

	// Bước 1: công cụ giả: go ghi dấu, ghi tệp đầu ra và trả mã thoát theo biến môi trường; curl luôn lỗi; sen giả để cài qua --source.
	tmp := t.TempDir()
	fakeBin := filepath.Join(tmp, "fakebin")
	mustWrite(t, filepath.Join(fakeBin, "go"), "#!/bin/sh\n"+
		"if [ -n \"${FAKE_GO_MARKER:-}\" ]; then touch \"$FAKE_GO_MARKER\"; fi\n"+
		"if [ -n \"${FAKE_GO_OUT:-}\" ]; then printf '#!/bin/sh\\necho built\\n' > \"$FAKE_GO_OUT\"; chmod +x \"$FAKE_GO_OUT\"; fi\n"+
		"exit \"${FAKE_GO_EXIT:-0}\"\n", 0o755)
	mustWrite(t, filepath.Join(fakeBin, "curl"), "#!/bin/sh\nexit 22\n", 0o755)
	fakeSen := filepath.Join(tmp, "fake-sen")
	mustWrite(t, fakeSen, "#!/bin/sh\nexit 0\n", 0o755)
	withGo := fakeBin + string(os.PathListSeparator) + os.Getenv("PATH")
	noGoBin := filepath.Join(tmp, "nogo-bin")
	mustWrite(t, filepath.Join(noGoBin, "curl"), "#!/bin/sh\nexit 22\n", 0o755)
	withoutGo := noGoBin + string(os.PathListSeparator) + pathWithoutGoBinary()

	// run chạy script trong dir với HOME riêng; trả về thư mục HOME, đầu ra và lỗi.
	run := func(name, dir string, stdin []byte, path string, env []string, args ...string) (string, string, error) {
		home := filepath.Join(tmp, "home-"+name)
		cmd := exec.Command(shPath, args...)
		cmd.Dir = dir
		if stdin != nil {
			cmd.Stdin = strings.NewReader(string(stdin))
		}
		cmd.Env = append(append(os.Environ(), "PATH="+path, "HOME="+home, "FAKE_GO_MARKER="+filepath.Join(tmp, name+"-go-called")), env...)
		out, runErr := cmd.CombinedOutput()
		return home, string(out), runErr
	}
	linkOf := func(home string) string { return filepath.Join(home, ".gemini", "config", "plugins", "sen-vn") }
	goCalled := func(name string) bool { _, err := os.Stat(filepath.Join(tmp, name+"-go-called")); return err == nil }
	common := []string{"--no-hooks", "--skip-companions"}

	// Bước 2: curl|sh trong thư mục con của một bản clone giả: không build, không liên kết.
	victim := filepath.Join(tmp, "victim")
	plantFakeClone(t, victim, "install-sen.sh", script, 0o755, "planted-parent")
	work := filepath.Join(victim, "work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	home, out, runErr := run("piped", work, script, withGo, nil,
		append([]string{"-s", "--", "--source", fakeSen, "--install-dir", filepath.Join(tmp, "inst-piped")}, common...)...)
	if runErr != nil {
		t.Fatalf("piped install with --source failed:\n%s", out)
	}
	if goCalled("piped") || pluginLabel(linkOf(home)) != "" {
		t.Fatalf("curl|sh built or linked a planted parent clone:\n%s", out)
	}

	// Bước 3: symlink shared/scripts -> shared/dl, script lưu ở shared/dl: không build, không liên kết.
	shared := filepath.Join(tmp, "shared")
	plantFakeClone(t, shared, "install-sen.sh", script, 0o755, "planted-shared")
	if err := os.RemoveAll(filepath.Join(shared, "scripts")); err != nil {
		t.Fatal(err)
	}
	dl := filepath.Join(shared, "dl")
	mustWrite(t, filepath.Join(dl, "install-sen.sh"), string(script), 0o755)
	if err := os.Symlink(dl, filepath.Join(shared, "scripts")); err != nil {
		t.Fatal(err)
	}
	home, out, runErr = run("symlinked", dl, nil, withGo, nil,
		append([]string{filepath.Join(shared, "scripts", "install-sen.sh"), "--source", fakeSen, "--install-dir", filepath.Join(tmp, "inst-symlinked")}, common...)...)
	if runErr != nil {
		t.Fatalf("install with --source failed:\n%s", out)
	}
	if goCalled("symlinked") || pluginLabel(linkOf(home)) != "" {
		t.Fatalf("a symlinked scripts/ folder made the installer build or link a planted clone:\n%s", out)
	}

	// Bước 4: --from-clone hợp lệ: cài đúng bản vừa build và thay liên kết plugin cũ trỏ sai chỗ.
	clone := filepath.Join(tmp, "clone")
	plantFakeClone(t, clone, "install-sen.sh", script, 0o755, "good-clone")
	other := filepath.Join(tmp, "other")
	plantFakeClone(t, other, "install-sen.sh", script, 0o755, "stale-target")
	goodHome := filepath.Join(tmp, "home-good")
	if err := os.MkdirAll(filepath.Dir(linkOf(goodHome)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, linkOf(goodHome)); err != nil {
		t.Fatal(err)
	}
	built := filepath.Join(clone, ".cache", "bin", "sen")
	_, out, runErr = run("good", clone, nil, withGo, []string{"FAKE_GO_OUT=" + built},
		append([]string{filepath.Join(clone, "scripts", "install-sen.sh"), "--from-clone", clone, "--install-dir", filepath.Join(tmp, "inst-good")}, common...)...)
	if runErr != nil {
		t.Fatalf("--from-clone install failed:\n%s", out)
	}
	if raw, _ := os.ReadFile(filepath.Join(tmp, "inst-good", "sen")); !strings.Contains(string(raw), "built") {
		t.Fatalf("expected the freshly built sen to be installed, got %q:\n%s", raw, out)
	}
	if label := pluginLabel(linkOf(goodHome)); !strings.Contains(label, "good-clone") {
		t.Fatalf("expected the stale plugin link to be replaced with the --from-clone folder, got %q:\n%s", label, out)
	}

	// Bước 5: các đầu vào phải bị từ chối, không build và không cài tệp .cache/bin/sen có sẵn.
	worldWritable := filepath.Join(tmp, "world-writable")
	plantFakeClone(t, worldWritable, "install-sen.sh", script, 0o755, "ww")
	if err := os.Chmod(worldWritable, 0o777); err != nil {
		t.Fatal(err)
	}
	symlinkPlugin := filepath.Join(tmp, "symlink-plugin")
	plantFakeClone(t, symlinkPlugin, "install-sen.sh", script, 0o755, "sp")
	if err := os.Remove(filepath.Join(symlinkPlugin, "plugin.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(other, "plugin.json"), filepath.Join(symlinkPlugin, "plugin.json")); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(tmp, "stale")
	plantFakeClone(t, stale, "install-sen.sh", script, 0o755, "stale")
	mustWrite(t, filepath.Join(stale, ".cache", "bin", "sen"), "#!/bin/sh\necho planted\n", 0o755)
	cases := []struct {
		name, from, path, wantMsg string
		extra                     []string
		env                       []string
	}{
		{"world-writable", worldWritable, withGo, "writable by every user", nil, nil},
		{"symlinked-plugin", symlinkPlugin, withGo, "symbolic link", nil, nil},
		{"failed-build", stale, withGo, "go build failed", nil, []string{"FAKE_GO_EXIT=1"}},
		{"no-go", stale, withoutGo, "needs Go", nil, nil},
		{"mixed-sources", clone, withGo, "cannot be combined", []string{"--update"}, nil},
	}
	for _, tc := range cases {
		inst := filepath.Join(tmp, "inst-"+tc.name)
		args := append([]string{filepath.Join(tc.from, "scripts", "install-sen.sh"), "--from-clone", tc.from, "--install-dir", inst}, common...)
		_, out, runErr := run(tc.name, tc.from, nil, tc.path, tc.env, append(args, tc.extra...)...)
		if runErr == nil || !strings.Contains(out, tc.wantMsg) {
			t.Errorf("%s: expected failure mentioning %q, got err=%v:\n%s", tc.name, tc.wantMsg, runErr, out)
		}
		if raw, err := os.ReadFile(filepath.Join(inst, "sen")); err == nil {
			t.Errorf("%s: installer installed %q despite refusing:\n%s", tc.name, raw, out)
		}
		if tc.name != "failed-build" && goCalled(tc.name) {
			t.Errorf("%s: installer ran go build on refused input:\n%s", tc.name, out)
		}
	}
}
