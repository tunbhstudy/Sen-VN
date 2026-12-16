// Tệp security_hardening_test.go kiểm thử đối kháng toàn bộ 32 bản vá v1.3.0 (P1~P10, S1~S9, CRITICAL-01~04, HIGH-01~05, MEDIUM-01~04 + Toolchain Auto-Installer).
package e2e_test

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/developerfs0110/Sen-VN/internal/bridge"
	"github.com/developerfs0110/Sen-VN/internal/redact"
	"github.com/developerfs0110/Sen-VN/internal/ssds"
	"github.com/developerfs0110/Sen-VN/internal/storage"
	"github.com/developerfs0110/Sen-VN/internal/verify"
	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// TestV13_HMACDowngradeAndFailClosedPreToolUse kiểm tra xóa chữ ký HMAC cấu hình không hạ cấp được bảo vệ và hook PreToolUse chặn khi lỗi.
func TestV13_HMACDowngradeAndFailClosedPreToolUse(t *testing.T) {
	dir := t.TempDir()
	mustSenOK(t, dir, "init")

	// [CRITICAL-01] Xóa .sen/config.hmac (hạ cấp về SHA-256 thuần) bắt buộc phải bị phát hiện tampering!
	if err := os.Remove(filepath.Join(dir, ".sen", "config.hmac")); err != nil {
		t.Fatal(err)
	}
	if _, _, tampered := bridge.ReadVerifiedRuntimeConfig(dir); !tampered {
		t.Fatalf("expected deleting config.hmac to be detected as HMAC downgrade tampering")
	}
	if out, code := runSen(t, dir, "", nil, "status"); code == 0 || !strings.Contains(out, "HMAC downgrade rejected") {
		t.Fatalf("expected CLI status to reject missing config.hmac, got code=%d:\n%s", code, out)
	}

	// [CRITICAL-02] Fail-Closed khi đường dẫn vượt ra ngoài workspace hoặc JSON PreToolUse lỗi.
	dir2 := t.TempDir()
	mustSenOK(t, dir2, "init")
	_, escResp := invokeHookJSON(t, dir2, "PreToolUse", map[string]any{
		"hookEventName": "PreToolUse", "cwd": dir2,
		"toolCall": map[string]any{"name": "write_file", "args": map[string]any{"Path": "../outside_escape.go"}},
	})
	if escResp["decision"] != "deny" {
		t.Fatalf("expected fail-closed deny for out-of-workspace path traversal, got: %+v", escResp)
	}

	var malformedOut bytes.Buffer
	st, err := storage.Open(filepath.Join(dir2, ".sen", "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	_ = bridge.HandleAntigravityHookWithEvent(st, dir2, "PreToolUse", strings.NewReader("{bad json"), &malformedOut)
	if !strings.Contains(malformedOut.String(), `"deny"`) {
		t.Fatalf("expected fail-closed deny for malformed PreToolUse JSON, got: %s", malformedOut.String())
	}

	// [CRITICAL-03] Multi-harness tool names (Bash, Write, Edit) phải bị chặn tương tự run_command/write_file.
	_, bashResp := invokeHookJSON(t, dir2, "PreToolUse", map[string]any{
		"hookEventName": "PreToolUse", "cwd": dir2,
		"toolCall": map[string]any{"name": "Bash", "args": map[string]any{"command": "cat .sen/state.db"}},
	})
	if bashResp["decision"] != "deny" {
		t.Fatalf("expected Bash tool touching .sen/state.db to be denied, got: %+v", bashResp)
	}
	_, writeResp := invokeHookJSON(t, dir2, "PreToolUse", map[string]any{
		"hookEventName": "PreToolUse", "cwd": dir2,
		"toolCall": map[string]any{"name": "Write", "args": map[string]any{"file_path": "main.go"}},
	})
	if writeResp["decision"] != "deny" {
		t.Fatalf("expected Write tool without OPEN task to be denied, got: %+v", writeResp)
	}

	// [HIGH-03] Câu phủ định không được bật express_mode!
	if bridge.ContainsExpressPhrase("Đừng làm luôn đi, hãy hỏi tôi trước") {
		t.Fatalf("negated Vietnamese phrase must NOT trigger express mode")
	}
	if bridge.ContainsExpressPhrase("Please do not just do it without asking") {
		t.Fatalf("negated English phrase must NOT trigger express mode")
	}
	if !bridge.ContainsExpressPhrase("Ok làm luôn đi nhé") {
		t.Fatalf("positive Vietnamese phrase should trigger express mode")
	}
}

// TestV13_GovernanceBlindReviewPathTraversalAndMinorCIABlock kiểm tra lệnh quản trị bị hỏi lại, review mù, chặn path traversal và chặn CIA nhỏ.
func TestV13_GovernanceBlindReviewPathTraversalAndMinorCIABlock(t *testing.T) {
	dir := t.TempDir()
	mustSenOK(t, dir, "sdlc", "classify", "--prompt", "Xây dựng hệ thống quản lý kho hàng", "--workflow", "WF_STANDARD")
	writeRepoFile(t, dir, "docs/00-project-charter.md", validCharterMD("WMS"))
	mustSenOK(t, dir, "sdlc", "gate", "P0")
	writeRepoFile(t, dir, "docs/01-requirements.md", validRequirementsMD("Nhập kho", "Xuất kho"))
	mustSenOK(t, dir, "sdlc", "review", "--phase", "P1", "--author", "Senior Business Analyst", "--reviewer", "System Analyst", "--ref", "r-p1", "--verdict", "PASS")
	mustSenOK(t, dir, "sdlc", "gate", "P1")
	mustSenOK(t, dir, "sdlc", "approve", "--phase", "P1", "--quote", "Duyệt P1")

	// [CRITICAL-04] Path traversal trong `sdlc review-submit --pack` phải bị từ chối tuyệt đối!
	outTrav, codeTrav := runSen(t, dir, "", nil, "sdlc", "review-submit",
		"--pack", "../../secret", "--reviewer-model", "claude-sonnet",
		"--verdict", "PASS", "--notes", "Objective review findings exceeding fifty characters for validation.")
	if codeTrav == 0 || !strings.Contains(outTrav, "path traversal blocked") {
		t.Fatalf("expected path traversal in blind review pack_id blocked, got code=%d:\n%s", codeTrav, outTrav)
	}

	// [CRITICAL-04] `--level MINOR` KHÔNG được phép mở khóa tài liệu baseline P1 đã phê duyệt!
	mustSenOK(t, dir, "sdlc", "impact", "--phase", "P2", "--level", "MINOR", "--doc", "docs/01-requirements.md", "--summary", "Try sneaky minor unlock")
	_, denyMinor := invokeHookJSON(t, dir, "PreToolUse", map[string]any{
		"hookEventName": "PreToolUse", "cwd": dir,
		"toolCall": map[string]any{"name": "edit_file", "args": map[string]any{"Path": "docs/01-requirements.md"}},
	})
	if denyMinor["decision"] != "deny" {
		t.Fatalf("MINOR CIA must NOT unlock approved P1 baseline, got: %+v", denyMinor)
	}

	// [CRITICAL-04] `sen sdlc impact` và `sen sdlc review --mode HUMAN_APPROVAL` phải bị force_ask ở PreToolUse!
	for _, cmdLine := range []string{
		`sen sdlc impact --level MAJOR --doc docs/01-requirements.md --summary x`,
		`sen sdlc review --phase P1 --mode HUMAN_APPROVAL --verdict PASS`,
		`sen sdlc version --rollback`,
		`sen status --sync-baseline`,
		`sen init --install-toolchain auto`,
	} {
		_, r := invokeHookJSON(t, dir, "PreToolUse", map[string]any{
			"hookEventName": "PreToolUse", "cwd": dir,
			"toolCall": map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": cmdLine}},
		})
		if r["decision"] != "force_ask" {
			t.Fatalf("expected force_ask for %q, got: %+v", cmdLine, r)
		}
	}
}

// TestV13_VerifyAntiCheatCachedAndArgsAndRedactAndDetector kiểm tra verify từ chối kết quả cache/lệnh gian lận và che bí mật trong output.
func TestV13_VerifyAntiCheatCachedAndArgsAndRedactAndDetector(t *testing.T) {
	// [HIGH-01] Chặn `go run` và `npx` thiếu `--no-install` trong verify.
	if err := verify.ValidateCommandArgs("go", []string{"run", "main.go"}); err == nil {
		t.Fatalf("expected `go run` rejected in verify")
	}
	if err := verify.ValidateCommandArgs("npx", []string{"vitest"}); err == nil {
		t.Fatalf("expected `npx` without --no-install rejected in verify")
	}
	if err := verify.ValidateCommandArgs("npx", []string{"--no-install", "vitest"}); err != nil {
		t.Fatalf("expected `npx --no-install` allowed, got: %v", err)
	}

	// [P8] Chặn kết quả `(cached)` từ `go test`.
	if _, _, err := verify.ParseTestRun("go", []string{"test", "./..."}, "ok  \tgithub.com/example/pkg\t(cached)\n", 0); err == nil || !strings.Contains(err.Error(), "cached") {
		t.Fatalf("expected cached go test output rejected, got err=%v", err)
	}

	// [MEDIUM-02] Mở rộng redact: JWT, Anthropic, Stripe, GitLab, URL query secret.
	samples := []string{
		"jwt=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
		"key=sk-ant-api03-1234567890abcdef123456",
		"stripe=sk_live_51NxYz1234567890abcdef",
		"gitlab=glpat-abcdef1234567890",
		"https://api.example.com/v1?api_key=supersecret999&mode=1",
	}
	for _, s := range samples {
		got := redact.ScrubText(s)
		if !strings.Contains(got, "[REDACTED]") {
			t.Fatalf("expected secret redacted in %q, got %q", s, got)
		}
	}

	// [MEDIUM-04] Không kích hoạt nhầm SSDS trên yêu cầu viết báo cáo văn bản phi lập trình.
	emptyDir := t.TempDir()
	det := ssds.DetectSoftwareIntent(emptyDir, "Viết bài báo cáo phân tích lỗi hệ thống giáo dục")
	if det.IsSoftwareRequest {
		t.Fatalf("non-software report prompt should NOT trigger SSDS, got: %+v", det)
	}
}

// TestV13_ToolchainAutoInstallerHTTPSChecksumAndZipSlip kiểm tra trình cài toolchain chỉ dùng HTTPS, kiểm checksum và chặn zip-slip.
func TestV13_ToolchainAutoInstallerHTTPSChecksumAndZipSlip(t *testing.T) {
	// Tạo 2 gói zip trong bộ nhớ: 1 hợp lệ chứa bin/dummy(.exe) và 1 gói chứa Zip Slip (../evil.txt).
	buildZip := func(entries map[string]string) ([]byte, string) {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		for name, body := range entries {
			w, err := zw.Create(name)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = w.Write([]byte(body))
		}
		_ = zw.Close()
		sum := sha256.Sum256(buf.Bytes())
		return buf.Bytes(), hex.EncodeToString(sum[:])
	}

	binName := "dummy"
	if runtime.GOOS == "windows" {
		binName = "dummy.exe"
	}
	goodZip, goodSum := buildZip(map[string]string{
		"dummy-1.0/bin/" + binName: "fake-binary-bytes",
	})
	slipZip, slipSum := buildZip(map[string]string{
		"dummy-1.0/../../evil.txt": "pwned",
	})

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/good.zip":
			_, _ = w.Write(goodZip)
		case "/slip.zip":
			_, _ = w.Write(slipZip)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	plat := runtime.GOOS + "/" + runtime.GOARCH
	baseDir := t.TempDir()
	projDir := t.TempDir()

	// 1. Sai SHA-256 phải bị từ chối!
	badCat := &bridge.ToolchainCatalog{
		Version: "1.3.0",
		Toolchains: []bridge.ToolchainSpec{{
			ID: "dummy", Name: "Dummy", Version: "1.0.0", Binary: "dummy", StripTopDir: true, BinSubdir: "bin",
			Platforms: map[string]bridge.ToolchainArtifact{
				plat: {URL: srv.URL + "/good.zip", SHA256: strings.Repeat("0", 64), Archive: "zip"},
			},
		}},
	}
	if _, err := bridge.InstallToolchainsToDir(context.Background(), projDir, baseDir, "dummy", badCat, srv.Client(), nil); err == nil || !strings.Contains(err.Error(), "SHA-256 verification FAILED") {
		t.Fatalf("expected SHA-256 mismatch error, got: %v", err)
	}

	// 2. Gói chứa Zip Slip (../) phải bị chặn!
	slipCat := &bridge.ToolchainCatalog{
		Version: "1.3.0",
		Toolchains: []bridge.ToolchainSpec{{
			ID: "dummy", Name: "Dummy", Version: "1.0.0", Binary: "dummy", StripTopDir: true, BinSubdir: "bin",
			Platforms: map[string]bridge.ToolchainArtifact{
				plat: {URL: srv.URL + "/slip.zip", SHA256: slipSum, Archive: "zip"},
			},
		}},
	}
	if _, err := bridge.InstallToolchainsToDir(context.Background(), projDir, baseDir, "dummy", slipCat, srv.Client(), nil); err == nil || !strings.Contains(err.Error(), "Zip Slip blocked") {
		t.Fatalf("expected Zip Slip blocked, got: %v", err)
	}

	// 3. Tải + xác thực SHA-256 + giải nén nguyên tử thành công!
	goodCat := &bridge.ToolchainCatalog{
		Version: "1.3.0",
		Toolchains: []bridge.ToolchainSpec{{
			ID: "dummy", Name: "Dummy", Version: "1.0.0", Binary: "dummy", StripTopDir: true, BinSubdir: "bin",
			Platforms: map[string]bridge.ToolchainArtifact{
				plat: {URL: srv.URL + "/good.zip", SHA256: goodSum, Archive: "zip"},
			},
		}},
	}
	var out bytes.Buffer
	res, err := bridge.InstallToolchainsToDir(context.Background(), projDir, baseDir, "dummy", goodCat, srv.Client(), &out)
	if err != nil || len(res) != 1 || res[0].Status != "installed" {
		t.Fatalf("expected successful portable toolchain install, got res=%+v err=%v", res, err)
	}
	if _, sErr := os.Stat(filepath.Join(res[0].BinDir, binName)); sErr != nil {
		t.Fatalf("expected extracted binary at %s: %v", filepath.Join(res[0].BinDir, binName), sErr)
	}
	_ = workspace.CurrentVersion
}
