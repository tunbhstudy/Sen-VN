// Tệp antifake_gates_test.go kiểm thử đối kháng toàn diện Đợt 2: G5 (`go test -json`/JUnit XML + đối chiếu tên test), G6 (chặn thêm t.Skip/.only & giảm số test), G2 (Red-before-green cho bugfix), G4 (Diff coverage), cổng server CI evidence (H2) và sửa lỗi lật ngôn ngữ trên đường dẫn.
package verify

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/developerfs0110/Sen-VN/internal/bridge"
	"github.com/developerfs0110/Sen-VN/internal/storage"
)

// TestG5_StructuredGoJSONAndJUnitAndNameVerification xác minh G5 phân tích đúng `go test -json`, JUnit XML, chặn toàn bộ skip và đối chiếu tên test thật.
func TestG5_StructuredGoJSONAndJUnitAndNameVerification(t *testing.T) {
	// 1. Luồng go test -json có 2 test pass thật sự.
	jsonOut := strings.Join([]string{
		`{"Action":"run","Package":"demo","Test":"TestAdd"}`,
		`{"Action":"pass","Package":"demo","Test":"TestAdd"}`,
		`{"Action":"run","Package":"demo","Test":"TestSub"}`,
		`{"Action":"pass","Package":"demo","Test":"TestSub"}`,
		`{"Action":"pass","Package":"demo"}`,
	}, "\n")
	strength, count, err := ParseTestRun("go", []string{"test", "-json", "./..."}, jsonOut, 0)
	if err != nil || strength != "TEST" || count != 2 {
		t.Fatalf("expected TEST count=2, got strength=%s count=%d err=%v", strength, count, err)
	}

	// 2. Luồng go test -json mà toàn bộ test đều bị skip -> phải báo lỗi zero tests passed.
	allSkipped := strings.Join([]string{
		`{"Action":"run","Package":"demo","Test":"TestFake"}`,
		`{"Action":"skip","Package":"demo","Test":"TestFake"}`,
		`{"Action":"pass","Package":"demo"}`,
	}, "\n")
	if _, _, err := ParseTestRun("go", []string{"test", "-json", "./..."}, allSkipped, 0); err == nil || !strings.Contains(err.Error(), "skipped") {
		t.Fatalf("expected all-skipped go test -json rejected, got err=%v", err)
	}

	// 3. Phân tích JUnit XML chuẩn (pytest/vitest/jest).
	junit := `<testsuites><testsuite name="s1"><testcase name="test_login"/><testcase name="test_old"><skipped/></testcase></testsuite></testsuites>`
	jrep, ok := ParseJUnitXML([]byte(junit))
	if !ok || jrep.Passed != 1 || jrep.Skipped != 1 || len(jrep.TestNames) != 1 {
		t.Fatalf("unexpected JUnit report: %+v ok=%v", jrep, ok)
	}

	// 4. Đối chiếu tên test với tệp test có thật trong kho (chặn tên test bịa).
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "math_test.go"), []byte("package m\nfunc TestAdd(t *testing.T) {}\n"), 0o644)
	matched, total := VerifyTestNamesExist(dir, []string{"TestAdd", "TestFabricatedGhost"})
	if matched != 1 || total != 2 {
		t.Fatalf("expected matched=1 total=2, got matched=%d total=%d", matched, total)
	}
}

// TestG6_AntiRegressionSkipAndCountDetector xác minh G6 phát hiện t.Skip/.only/.skip mới thêm và chặn giảm số test khi không có --allow-edit-tests.
func TestG6_AntiRegressionSkipAndCountDetector(t *testing.T) {
	dir := t.TempDir()
	rel := "calc_test.go"
	_ = os.WriteFile(filepath.Join(dir, rel), []byte("package c\nfunc TestA(t *testing.T){ t."+"Skip(\"lazy\") }\n"), 0o644)
	findings := DetectNewSkipOrOnly(dir, []string{rel}, map[string][]byte{rel: []byte("package c\nfunc TestA(t *testing.T){}\n")})
	if len(findings) == 0 || !strings.Contains(findings[0], "t.Skip") {
		t.Fatalf("G6 must detect newly added t.Skip, got %v", findings)
	}
	if err := CheckTestCountRegression(10, 8, false); err == nil {
		t.Fatalf("G6 must block test count drop 10 -> 8 without --allow-edit-tests")
	}
	if err := CheckTestCountRegression(10, 8, true); err != nil {
		t.Fatalf("G6 must allow human-approved refactor with --allow-edit-tests, got %v", err)
	}
}

// TestG2_BugfixRedBeforeGreenGate xác minh G2 chặn bugfix nếu test mới đã pass sẵn trên mã cũ và cho qua nếu test fail trên mã cũ.
func TestG2_BugfixRedBeforeGreenGate(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module g2demo\n\ngo 1.22\n"), 0o644)
	// Mã sau khi sửa (đúng): Add trả về a + b.
	_ = os.WriteFile(filepath.Join(dir, "calc.go"), []byte("package g2demo\nfunc Add(a, b int) int { return a + b }\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "calc_test.go"), []byte("package g2demo\nimport \"testing\"\nfunc TestAdd(t *testing.T){ if Add(2,3)!=5 { t.Fatal(\"bad\") } }\n"), 0o644)

	// Trường hợp 1: mã cũ bị lỗi (trả về a - b) -> test mới phải FAIL trên mã cũ -> G2 PASS.
	buggyOld := map[string][]byte{"calc.go": []byte("package g2demo\nfunc Add(a, b int) int { return a - b }\n")}
	if err := RunBugfixRedBeforeGreen(context.Background(), dir, []string{"go"}, buggyOld, []string{"go", "test", "-count=1", "./..."}, 30*time.Second); err != nil {
		t.Fatalf("G2 should pass when regression test fails on buggy pre-fix code, got %v", err)
	}

	// Trường hợp 2: test tầm thường đã pass sẵn trên cả mã cũ -> G2 phải FAIL.
	sameOld := map[string][]byte{"calc.go": []byte("package g2demo\nfunc Add(a, b int) int { return a + b }\n")}
	if err := RunBugfixRedBeforeGreen(context.Background(), dir, []string{"go"}, sameOld, []string{"go", "test", "-count=1", "./..."}, 30*time.Second); err == nil {
		t.Fatalf("G2 must fail when bugfix test already passed on pre-fix code")
	}
}

// TestG4_DiffCoverageAdvisoryAndHardGate xác minh G4 tính đúng tỷ lệ phủ dòng trên diff và phân tách ADVISORY (WF_FAST) với FAIL (WF_CRITICAL).
func TestG4_DiffCoverageAdvisoryAndHardGate(t *testing.T) {
	prof := filepath.Join(t.TempDir(), "cover.out")
	content := "mode: set\nexample.com/app/calc.go:10.1,12.1 2 1\nexample.com/app/calc.go:13.1,15.1 2 0\n"
	_ = os.WriteFile(prof, []byte(content), 0o644)

	cov, err := ParseGoCoverProfile(prof)
	if err != nil {
		t.Fatal(err)
	}
	covered, total, pct := ComputeDiffCoverage(map[string][]int{"calc.go": {10, 11, 13, 14}}, cov)
	if covered != 2 || total != 4 || pct != 50.0 {
		t.Fatalf("expected 2/4 (50%%), got %d/%d (%.1f%%)", covered, total, pct)
	}
	statusFast, errFast := EvaluateDiffCoverageGate("WF_FAST", covered, total, 75.0)
	if errFast != nil || !strings.HasPrefix(statusFast, "ADVISORY") {
		t.Fatalf("WF_FAST should be advisory, got status=%q err=%v", statusFast, errFast)
	}
	if _, errCrit := EvaluateDiffCoverageGate("WF_CRITICAL", covered, total, 75.0); errCrit == nil {
		t.Fatalf("WF_CRITICAL must hard-fail below 75%% diff coverage")
	}
}

// TestServerCIEvidenceGateAndLangPathFix xác minh cổng server CI evidence (H2) và sửa lỗi lật ngôn ngữ trên đường dẫn tệp.
func TestServerCIEvidenceGateAndLangPathFix(t *testing.T) {
	// 1. Đường dẫn tệp đơn lẻ không được lật ngôn ngữ phiên sang "en".
	if lang := bridge.DetectPromptLanguage("docs/sen-v1.9.0-phan-bien-lan-3.html"); lang != "" {
		t.Fatalf("expected empty lang for bare file path so prior session language persists, got %q", lang)
	}
	if lang := bridge.DetectPromptLanguage("please fix the bug"); lang != "en" {
		t.Fatalf("expected English sentence detected as en, got %q", lang)
	}

	// 2. Cổng server CI evidence phải từ chối khi thiếu P6 security-audit PASS và cho qua khi đầy đủ.
	dir := t.TempDir()
	st, err := storage.Open(filepath.Join(dir, ".sen", "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := VerifyServerCIEvidence(st, dir); err == nil {
		t.Fatalf("empty ledger must fail CI evidence gate")
	}
}
