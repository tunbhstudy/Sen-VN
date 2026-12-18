// Tệp prepush_target_test.go kiểm thử đối kháng cổng security-audit trước push: kiểm đúng sổ cái của dự án đích (git -C, cd) và mọi kiểu lách đều quay về kiểm thư mục hiện tại.
package bridge

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/developerfs0110/Sen-VN/internal/storage"
)

// prePushFixture là bộ dự án giả lập: dirty (chưa đạt audit), clean (đạt audit), plain (không phải dự án Sen) và gitfile (đạt audit nhưng .git là tệp chuyển hướng).
type prePushFixture struct {
	base, dirty, clean, plain, gitfile string
}

// newPrePushFixture dựng cây thư mục dự án giả lập; chỉ cần .sen/state.db tồn tại để được nhận là dự án Sen.
func newPrePushFixture(t *testing.T) prePushFixture {
	t.Helper()
	base := t.TempDir()
	f := prePushFixture{
		base:    base,
		dirty:   filepath.Join(base, "dirty"),
		clean:   filepath.Join(base, "clean"),
		plain:   filepath.Join(base, "plain"),
		gitfile: filepath.Join(base, "gitfile"),
	}
	mk := func(dir string, ledger bool, gitIsFile bool) {
		if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
		if gitIsFile {
			if err := os.WriteFile(filepath.Join(dir, ".git"), []byte("gitdir: ../dirty/.git\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		} else if err := os.MkdirAll(filepath.Join(dir, ".git"), 0o755); err != nil {
			t.Fatal(err)
		}
		if ledger {
			if err := os.MkdirAll(filepath.Join(dir, ".sen"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, ".sen", "state.db"), []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	mk(f.dirty, true, false)
	mk(f.clean, true, false)
	mk(f.plain, false, false)
	mk(f.gitfile, true, true)
	return f
}

// prePushProbe chạy cổng với stub sổ cái: dự án trong dirtySet và thư mục hiện tại (nếu cwdDirty) đều bị chặn; trả về quyết định, các dự án đích đã kiểm và việc có kiểm thư mục hiện tại hay không.
func prePushProbe(t *testing.T, f prePushFixture, cwd string, st *storage.Store, cmd string) (string, []string, bool) {
	t.Helper()
	var checked []string
	cwdChecked := false
	oldLedger, oldStore := prePushLedgerCheck, prePushStoreCheck
	t.Cleanup(func() { prePushLedgerCheck, prePushStoreCheck = oldLedger, oldStore })
	isDirty := func(p string) bool { return sameProjectRoot(p, f.dirty) }
	prePushLedgerCheck = func(projectRoot, target string) (string, string) {
		checked = append(checked, filepath.Base(projectRoot))
		if isDirty(projectRoot) {
			return "deny", "ledger " + projectRoot
		}
		return "", ""
	}
	prePushStoreCheck = func(_ *storage.Store, root, target string) (string, string) {
		cwdChecked = true
		if isDirty(root) {
			return "deny", "cwd " + root
		}
		return "", ""
	}
	dec, _ := enforcePrePushSecurityAuditGate(st, cwd, cwd, cmd)
	return dec, checked, cwdChecked
}

// TestPrePushGateChecksTargetProjectLedger kiểm tra lỗi gốc: đứng ở dự án chưa đạt audit mà push sang dự án đã đạt audit (git -C/cd) thì được phép, và chiều ngược lại vẫn bị chặn.
func TestPrePushGateChecksTargetProjectLedger(t *testing.T) {
	f := newPrePushFixture(t)
	st := &storage.Store{}
	for _, cmd := range []string{
		"git -C ../clean push origin main",
		"git -C " + f.clean + " push origin main",
		`git -C "` + filepath.ToSlash(f.clean) + `" push github abc:refs/heads/main`,
		"cd ../clean && git push origin main",
		"Set-Location -Path ../clean; git push origin main",
		"cd /d ..\\clean && git push origin main",
		"git -c user.name=x -C ../clean push origin main",
	} {
		dec, checked, cwdChecked := prePushProbe(t, f, f.dirty, st, cmd)
		if dec != "" || cwdChecked || len(checked) != 1 || checked[0] != "clean" {
			t.Errorf("%q from dirty project: want allow via clean ledger only, got dec=%q checked=%v cwdChecked=%v", cmd, dec, checked, cwdChecked)
		}
	}
	for _, cmd := range []string{
		"git -C ../dirty push origin main",
		"cd ../dirty && git push origin main",
		"git -C ../clean push origin main; git -C ../dirty push origin main",
	} {
		if dec, checked, _ := prePushProbe(t, f, f.clean, st, cmd); dec != "deny" {
			t.Errorf("%q from clean project must be denied by the dirty target ledger, got dec=%q checked=%v", cmd, dec, checked)
		}
	}
	if dec, _, cwdChecked := prePushProbe(t, f, f.dirty, st, "git push origin main"); dec != "deny" || !cwdChecked {
		t.Errorf("plain push in dirty project must check the cwd ledger and deny, got dec=%q cwdChecked=%v", dec, cwdChecked)
	}
}

// TestPrePushGateAmbiguousTargetsFailClosed kiểm tra mọi kiểu lách (đổi kho git ngầm, -C lặp, quay lại thư mục, subshell, ống dẫn, chạy nền, lệnh bọc, đích không phải dự án Sen, tệp gitdir, push thứ hai tại chỗ) đều vẫn kiểm sổ cái thư mục hiện tại.
func TestPrePushGateAmbiguousTargetsFailClosed(t *testing.T) {
	f := newPrePushFixture(t)
	st := &storage.Store{}
	for _, cmd := range []string{
		"git -C ../clean --git-dir=.git push origin main",
		"git --git-dir ../dirty/.git -C ../clean push origin main",
		"git -C ../clean --work-tree=. push origin main",
		"$env:GIT_DIR='" + filepath.Join(f.dirty, ".git") + "'; git -C ../clean push origin main",
		"GIT_DIR=.git git -C ../clean push origin main",
		"set GIT_WORK_TREE=. && git -C ../clean push origin main",
		"git -C ../clean -C ../dirty push origin main",
		"git -C ../clean push origin main -C ../dirty",
		"cd ../clean; popd; git push origin main",
		"cd ../clean; Pop-Location; git push origin main",
		"cd ../clean; cd -; git push origin main",
		"cd ../clean; cd; git push origin main",
		"(cd ../clean); git push origin main",
		"cd ../clean | git push origin main",
		"cd ../clean & git push origin main",
		"cd $HOME/clean && git push origin main",
		"cd ~/clean && git push origin main",
		"cd ../clean && powershell -c \"git push origin main\"",
		"git -C ../clean push origin main && git push origin main",
		"git -C ../plain push origin main",
		"git -C ../gitfile push origin main",
		"git -C ./sub push origin main",
		"git -C . push origin main",
		"$(git -C ../clean push origin main)",
		"git -C ../clean push origin `echo main`",
	} {
		dec, checked, cwdChecked := prePushProbe(t, f, f.dirty, st, cmd)
		if dec != "deny" {
			t.Errorf("ambiguous push %q from dirty project must be denied, got dec=%q checked=%v cwdChecked=%v", cmd, dec, checked, cwdChecked)
		}
	}
}

// TestPrePushGateUmbrellaChecksEveryTarget kiểm tra khi đứng ở thư mục mẹ (không có sổ cái), mọi dự án đích đều phải đạt cổng chứ không chỉ dự án đầu tiên tìm thấy.
func TestPrePushGateUmbrellaChecksEveryTarget(t *testing.T) {
	f := newPrePushFixture(t)
	cases := map[string]string{
		"git -C ./clean push origin main":                                  "",
		"git -C ./dirty push origin main":                                  "deny",
		"cd ./dirty && git push origin main":                               "deny",
		"git -C ./clean push origin main; git -C ./dirty push origin main": "deny",
		"cd clean && git push origin main && cd ../dirty && git push":      "deny",
	}
	for cmd, want := range cases {
		dec, checked, _ := prePushProbe(t, f, f.base, nil, cmd)
		if dec != want {
			t.Errorf("umbrella %q: want %q, got %q (checked=%v)", cmd, want, dec, checked)
		}
	}
}

// TestResolvePushTargetDirsTracksCdChain kiểm tra chuỗi cd tương đối được cộng dồn đúng và lệnh không phải push không bị gán đích.
func TestResolvePushTargetDirsTracksCdChain(t *testing.T) {
	base := t.TempDir()
	dirs, unresolved := resolvePushTargetDirs("cd a; cd b && git status && git push origin main", base)
	want := filepath.Join(base, "a", "b")
	if unresolved || len(dirs) != 1 || !strings.EqualFold(dirs[0], want) {
		t.Fatalf("want [%s] resolved, got %v unresolved=%v", want, dirs, unresolved)
	}
	if dirs, unresolved := resolvePushTargetDirs(`git -C C:\Users\RUNNER~1\app push origin main`, base); unresolved || len(dirs) != 1 {
		t.Fatalf("8.3 short name with ~ inside the path must stay resolvable, got %v unresolved=%v", dirs, unresolved)
	}
	if dirs, unresolved := resolvePushTargetDirs("git -C x status", base); len(dirs) != 0 || unresolved {
		t.Fatalf("non-push command must not yield targets, got %v unresolved=%v", dirs, unresolved)
	}
}
