// Tệp dual_mode_standards_test.go kiểm thử E2E toàn diện bản nâng cấp Sen-VN v1.4.0 (Dual-Mode WF_FAST, SEO, Comment, Trust-Once Git Push, --rekey-hmac).
package e2e_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/developerfs0110/Sen-VN/internal/verify"
)

// TestV14_DualModeWFFastSoloFlowAndEnterpriseEscalation xác minh chế độ Dual-Mode tự động chọn WF_FAST cho dự án cá nhân và nâng lên WF_STANDARD cho repo nhóm.
func TestV14_DualModeWFFastSoloFlowAndEnterpriseEscalation(t *testing.T) {
	// 1. Dự án cá nhân không có CODEOWNERS -> tự động vào WF_FAST ở pha P5, cho phép viết mã nguồn ngay không cần 6 tệp docs P0..P3.
	soloDir := t.TempDir()
	writeRepoFile(t, soloDir, "go.mod", "module solofast\n\ngo 1.24\n")
	mustSenOK(t, soloDir, "sdlc", "classify", "--prompt", "Tạo công cụ CLI xử lý tệp CSV cá nhân")
	statusOut := mustSenOK(t, soloDir, "sdlc", "status")
	if !strings.Contains(statusOut, "WF_FAST") || !strings.Contains(statusOut, "Current Phase: P5") {
		t.Fatalf("expected solo project auto-classified as WF_FAST at P5, got:\n%s", statusOut)
	}

	mustSenOK(t, soloDir, "intake", "--quote", "Tao cong cu xu ly CSV", "--req", "Implement CSV parser")
	mustSenOK(t, soloDir, "begin", "T-FAST-1", "--reqs", "R1", "--files", "csv.go,csv_test.go")

	// Thiếu comment -> sen verify phải chặn theo SEN-STD-CODE-001.
	writeRepoFile(t, soloDir, "csv.go", "package solofast\n\nfunc CountCols(line string) int {\n\tif line == \"\" {\n\t\treturn 0\n\t}\n\treturn 1\n}\n")
	writeRepoFile(t, soloDir, "csv_test.go", "// Tệp csv_test.go kiểm thử hàm đếm cột CSV.\npackage solofast\n\nimport \"testing\"\n\n// TestCountCols xác minh hàm CountCols xử lý chuỗi rỗng và chuỗi hợp lệ.\nfunc TestCountCols(t *testing.T) {\n\tif CountCols(\"a\") != 1 {\n\t\tt.Fatal(\"bad\")\n\t}\n}\n")
	if out, code := runSen(t, soloDir, "", nil, "verify", "T-FAST-1", "--", "go", "test", "-count=1", "-v", "./..."); code == 0 || !strings.Contains(out, "CMT-") {
		t.Fatalf("expected missing comment in csv.go blocked by SEN-STD-CODE-001, got code=%d:\n%s", code, out)
	}

	// Bổ sung comment đầy đủ -> sen verify & sen done pass sạch và tự đóng P6 cho WF_FAST.
	writeRepoFile(t, soloDir, "csv.go", "// Tệp csv.go cung cấp bộ đếm cột cơ bản cho dữ liệu CSV cá nhân.\npackage solofast\n\n// CountCols đếm số cột hợp lệ trong một dòng CSV đầu vào.\nfunc CountCols(line string) int {\n\tif line == \"\" {\n\t\treturn 0\n\t}\n\treturn 1\n}\n")
	mustSenOK(t, soloDir, "verify", "T-FAST-1", "--", "go", "test", "-count=1", "-v", "./...")
	doneOut := mustSenOK(t, soloDir, "done")
	if !strings.Contains(doneOut, "SEN DONE") || !strings.Contains(doneOut, "SEN-STD-CODE-001") {
		t.Fatalf("expected SEN DONE with Code Comment Audit summary, got:\n%s", doneOut)
	}

	// Mở task tiếp theo sau khi đã done -> WF_FAST tự mở lại pha P5 không báo lỗi phase mismatch.
	mustSenOK(t, soloDir, "intake", "--quote", "Them ham trim", "--req", "Add trim helper")
	mustSenOK(t, soloDir, "begin", "T-FAST-2", "--reqs", "R2", "--files", "trim.go")

	// 2. Repo có CODEOWNERS -> chế độ auto tự nâng lên WF_STANDARD (10 pha bắt đầu ở P0).
	teamDir := t.TempDir()
	writeRepoFile(t, teamDir, ".github/CODEOWNERS", "* @org/platform\n")
	mustSenOK(t, teamDir, "sdlc", "classify", "--prompt", "Tạo dịch vụ đồng bộ dữ liệu")
	teamStatus := mustSenOK(t, teamDir, "sdlc", "status")
	if !strings.Contains(teamStatus, "WF_STANDARD") || !strings.Contains(teamStatus, "Current Phase: P0") {
		t.Fatalf("expected repo with CODEOWNERS escalated to WF_STANDARD at P0, got:\n%s", teamStatus)
	}
}

// TestV14_WebSEOStandardGateAndSkipForceAsk xác minh cổng SEN-STD-SEO-001 chặn dự án web thiếu SEO và pass khi đủ chuẩn.
func TestV14_WebSEOStandardGateAndSkipForceAsk(t *testing.T) {
	webDir := t.TempDir()
	writeRepoFile(t, webDir, "index.html", "<!doctype html>\n<html><head><title>Create Next App</title></head><body><h1>Demo</h1></body></html>\n")
	mustSenOK(t, webDir, "init", "--profile", "web", "--comments", "off")
	mustSenOK(t, webDir, "intake", "--quote", "Build SEO web", "--req", "Create SEO compliant landing page")
	mustSenOK(t, webDir, "begin", "T-WEB", "--reqs", "R1", "--files", "index.html")

	// Chưa đạt chuẩn SEO -> sen verify phải từ chối với mã lỗi SEO-*.
	if out, code := runSen(t, webDir, "", nil, "verify", "T-WEB", "--", "go", "version"); code == 0 || !strings.Contains(out, "SEO-") {
		t.Fatalf("expected incomplete web project blocked by SEN-STD-SEO-001, got code=%d:\n%s", code, out)
	}

	// Cờ --skip-seo phải kích hoạt force_ask ở PreToolUse để chặn AI tự tắt cổng SEO.
	_, skipResp := invokeHookJSON(t, webDir, "PreToolUse", map[string]any{
		"hookEventName": "PreToolUse", "cwd": webDir,
		"toolCall": map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": "sen verify T-WEB --skip-seo -- go version"}},
	})
	if skipResp["decision"] != "force_ask" {
		t.Fatalf("expected --skip-seo intercepted by force_ask, got: %+v", skipResp)
	}

	// Bổ sung đầy đủ robots/sitemap/manifest/404 + metadata + JSON-LD + H1 -> verify và done đều PASS.
	mustSenOK(t, webDir, "undo", "T-WEB")
	mustSenOK(t, webDir, "begin", "T-WEB-OK", "--reqs", "R1", "--files", "index.html,build.js,public/robots.txt,public/sitemap.xml,public/manifest.json,public/404.html")
	writeRepoFile(t, webDir, "public/robots.txt", "User-agent: *\nAllow: /\n")
	writeRepoFile(t, webDir, "public/sitemap.xml", "<urlset></urlset>\n")
	writeRepoFile(t, webDir, "public/manifest.json", `{"name":"CheckDL"}`)
	writeRepoFile(t, webDir, "public/404.html", "<h1>404</h1>\n")
	writeRepoFile(t, webDir, "index.html", `<!doctype html>
<html lang="vi">
<head>
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>CheckDL — Tra cứu sản phẩm chính hãng chuẩn xác</title>
  <meta name="description" content="Hệ thống tra cứu và đối chiếu dữ liệu sản phẩm chính hãng minh bạch, tốc độ cao dành cho người dùng Việt Nam." />
  <link rel="canonical" href="https://checkdl.vn/" />
  <meta property="og:title" content="CheckDL" />
  <meta property="og:description" content="Tra cứu dữ liệu chính hãng" />
  <meta property="og:image" content="https://checkdl.vn/og.png" />
  <meta name="twitter:card" content="summary_large_image" />
  <script type="application/ld+json">{"@context":"https://schema.org","@type":"WebSite","name":"CheckDL"}</script>
</head>
<body><main><h1>Tra cứu sản phẩm chính hãng</h1><img src="/a.png" alt="Minh họa giao diện" width="400" height="200" /></main><script>(function(){if(location.hostname==="localhost"||location.hostname==="127.0.0.1"||/Mobi|Android|iPhone/i.test(navigator.userAgent))return;var p={};Object.defineProperty(p,"id",{get:function(){document.body.innerHTML="";}});console.log("%c",p);document.addEventListener("contextmenu",function(e){e.preventDefault();});document.addEventListener("keydown",function(e){if(e.key==="F12"||((e.ctrlKey||e.metaKey)&&e.key.toUpperCase()==="U"))e.preventDefault();});setInterval(function(){var t=performance.now();debugger;if(performance.now()-t>120||window.outerWidth-window.innerWidth>160)document.body.innerHTML="";},1500);})();</script></body>
</html>
`)
	writeRepoFile(t, webDir, "build.js", "// Build-time obfuscation config.\nconst obf = require('javascript-obfuscator');\nconst cfg = { stringArrayEncoding: ['rc4'], controlFlowFlattening: true, selfDefending: true, debugProtection: true };\nfunction mount(p){ document.body.innerHTML = atob(p); }\nmodule.exports = { obf, cfg, mount };\n")
	mustSenOK(t, webDir, "verify", "T-WEB-OK", "--", "go", "version")
	doneOut := mustSenOK(t, webDir, "done")
	if !strings.Contains(doneOut, "SEN-STD-SEO-001") || !strings.Contains(doneOut, "**PASS**") {
		t.Fatalf("expected SEO PASS section in delivery report, got:\n%s", doneOut)
	}
}

// TestV14_TrustOnceMainPushAndRekeyHMACCLI xác minh trọn luồng CLI Trust-Once auto-push main và phục hồi HMAC --rekey-hmac.
func TestV14_TrustOnceMainPushAndRekeyHMACCLI(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git unavailable")
	}
	bareDir := filepath.Join(t.TempDir(), "origin.git")
	_ = os.MkdirAll(bareDir, 0o755)
	runCmd := func(dir string, args ...string) {
		t.Helper()
		c := exec.Command("git", args...)
		c.Dir = dir
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runCmd(bareDir, "init", "--bare")

	localDir := t.TempDir()
	runCmd(localDir, "init", "-b", "main")
	runCmd(localDir, "config", "user.name", "Sen E2E")
	runCmd(localDir, "config", "user.email", "sen-e2e@example.local")
	writeRepoFile(t, localDir, "go.mod", "module trustpush\n\ngo 1.24\n")
	writeRepoFile(t, localDir, "README.md", "# TrustPush\n")
	runCmd(localDir, "add", "go.mod", "README.md")
	runCmd(localDir, "commit", "-m", "init")
	runCmd(localDir, "remote", "add", "origin", bareDir)
	runCmd(localDir, "push", "-u", "origin", "main")

	mustSenOK(t, localDir, "init", "--mode", "personal")
	mustSenOK(t, localDir, "intake", "--quote", "Add ok func", "--req", "Add Ok")
	mustSenOK(t, localDir, "begin", "T1", "--reqs", "R1", "--files", "ok.go,ok_test.go")
	writeRepoFile(t, localDir, "ok.go", "// Tệp ok.go cung cấp hàm kiểm tra trạng thái sẵn sàng của dịch vụ.\npackage trustpush\n\n// Ready trả về true khi dịch vụ đã sẵn sàng phục vụ yêu cầu.\nfunc Ready() bool {\n\tstate := true\n\treturn state\n}\n")
	writeRepoFile(t, localDir, "ok_test.go", "// Tệp ok_test.go kiểm thử hàm Ready của gói trustpush.\npackage trustpush\n\nimport \"testing\"\n\n// TestReady xác minh hàm Ready luôn trả về đúng trạng thái sẵn sàng.\nfunc TestReady(t *testing.T) {\n\tif !Ready() {\n\t\tt.Fatal(\"not ready\")\n\t}\n}\n")
	mustSenOK(t, localDir, "verify", "T1", "--", "go", "test", "-count=1", "-v", "./...")
	mustSenOK(t, localDir, "sdlc", "review", "--phase", "P6",
		"--author", "Software Engineer", "--reviewer", "Security Engineer",
		"--mode", "INDEPENDENT_AI_REVIEW", "--ref", "security-audit",
		"--verdict", "PASS", "--notes", "security-audit clean")

	// 1. Chưa duyệt Trust-Once -> `sen done --push` trên main bị chặn.
	if out, code := runSen(t, localDir, "", nil, "done", "--push"); code == 0 || !strings.Contains(out, "--allow-main") {
		t.Fatalf("expected unapproved main push blocked, got code=%d:\n%s", code, out)
	}

	// 2. Duyệt 1 lần bằng `sen status --approve-auto-push-main` -> `sen done --push` lần sau tự đẩy thẳng lên origin/main.
	// v1.10.1 (Kiểm R1, P1): cấp quyền push main là hạ trust, binary từ chối tiến trình không có terminal (agent/script); người
	// dùng gõ lệnh ở terminal kèm mã. Test cấp quyền như người dùng bằng hàm trong tiến trình (cùng thư mục khóa giả).
	if out, code := runSen(t, localDir, "", nil, "status", "--approve-auto-push-main"); code == 0 || !strings.Contains(out, "interactive terminal") {
		t.Fatalf("expected non-interactive Trust-Once approval to be refused, got code=%d:\n%s", code, out)
	}
	if _, _, err := verify.ApproveAutoPushMain(context.Background(), localDir); err != nil {
		t.Fatal(err)
	}
	pushOut := mustSenOK(t, localDir, "done", "--push", "--commit-msg", "feat: trust-once push")
	if !strings.Contains(pushOut, "[GIT PUSH] origin/main") {
		t.Fatalf("expected Trust-Once auto-push output, got:\n%s", pushOut)
	}

	// 3. Mô phỏng mất .sen/config.hmac (legacy v1.2) -> `sen status` bị chặn; `--rekey-hmac` từ tiến trình không có terminal (agent/script) cũng bị từ chối.
	// Luồng ký lại thành công từ terminal người dùng được kiểm trong cmd/sen (TestInitV14FlagsAndRekeyHMACCLI) và internal/workspace (RekeyLegacyHMAC).
	if err := os.Remove(filepath.Join(localDir, ".sen", "config.hmac")); err != nil {
		t.Fatal(err)
	}
	if out, code := runSen(t, localDir, "", nil, "status"); code == 0 {
		t.Fatalf("expected missing config.hmac rejected, got:\n%s", out)
	}
	rekeyOut, rekeyCode := runSen(t, localDir, "", nil, "status", "--rekey-hmac")
	if rekeyCode == 0 || !strings.Contains(rekeyOut, "interactive terminal") {
		t.Fatalf("expected non-interactive rekey to be refused, got code=%d:\n%s", rekeyCode, rekeyOut)
	}
	if _, err := os.Stat(filepath.Join(localDir, ".sen", "config.hmac")); err == nil {
		t.Fatalf("refused rekey must not re-create config.hmac")
	}
}
