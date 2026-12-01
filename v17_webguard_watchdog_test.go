// Tệp v17_webguard_watchdog_test.go kiểm thử chuẩn chống dò source SEC-WEB-GUARD-01 (miễn localhost) và cơ chế Watchdog chấm dứt cây tiến trình treo của Sen-VN v1.7.0.
package senmvp_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/developerfs0110/Sen-VN/internal/storage"
	"github.com/developerfs0110/Sen-VN/internal/verify"
)

// TestV170_WebSourceGuardDefaultOnWebAndCommentSpoofResistant xác minh SEC-WEB-GUARD-01 mặc định trên dự án web, chặn giả mạo bằng comment và cho qua khi cài đủ 4 lớp (miễn localhost).
func TestV170_WebSourceGuardDefaultOnWebAndCommentSpoofResistant(t *testing.T) {
	dir := t.TempDir()
	writeRepoFile(t, dir, "robots.txt", "User-agent: *\nAllow: /\nSitemap: https://example.com/sitemap.xml\n")
	writeRepoFile(t, dir, "sitemap.xml", `<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://example.com/</loc></url></urlset>`)
	writeRepoFile(t, dir, "404.html", "<!doctype html><html lang=\"vi\"><head><title>404</title></head><body><h1>Not Found</h1></body></html>")
	writeRepoFile(t, dir, "manifest.json", `{"name":"Demo","short_name":"Demo"}`)
	writeRepoFile(t, dir, "README.md", "# Demo Web\n")
	writeRepoFile(t, dir, "README.vi.md", "# Demo Web\n")
	writeRepoFile(t, dir, "index.html", `<!doctype html>
<html lang="vi">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Landing Page Demo Chuẩn SEO Và Bảo Vệ Mã Nguồn</title>
  <meta name="description" content="Trang demo kiểm thử tự động chuẩn SEO và lớp chống dò source mặc định trên mọi dự án web của Sen-VN v1.7.0.">
  <link rel="canonical" href="https://example.com/">
  <meta property="og:title" content="Landing Page Demo">
  <meta property="og:description" content="Mô tả OpenGraph chuẩn.">
  <meta property="og:image" content="https://example.com/og.png">
  <meta name="twitter:card" content="summary_large_image">
  <script type="application/ld+json">{"@context":"https://schema.org","@type":"WebSite","name":"Demo"}</script>
</head>
<body>
  <h1>Trang chủ Demo</h1>
  <img src="/hero.webp" alt="Ảnh bìa trang chủ" width="1200" height="630">
  <script src="/guard.js"></script>
</body>
</html>`)

	mustSenOK(t, dir, "init", "--profile", "web")
	mustSenOK(t, dir, "intake", "--quote", "Tao trang web", "--req", "Build web page with source guard")
	mustSenOK(t, dir, "begin", "T-WG", "--reqs", "R1", "--files", "guard.js,build.js")

	// Bước 1 (Ca đối kháng): Giả mạo bằng comment đa dòng /* ... */ và comment cuối dòng // -> PHẢI bị chặn SEC-WEB-GUARD-01.
	writeRepoFile(t, dir, "guard.js", "/*\ncontextmenu preventDefault F12 ctrlKey debugger outerWidth document.body Object.defineProperty Mobi javascript-obfuscator rc4 controlFlowFlattening: true selfDefending: true debugProtection: true atob(\n*/\nconsole.log('ready'); // localhost 127.0.0.1\n")
	if out, code := runSen(t, dir, "", nil, "verify", "T-WG", "--", "go", "version"); code == 0 || !strings.Contains(out, "SEC-WEB-GUARD-01") {
		t.Fatalf("expected multiline/inline comment spoof rejected by SEC-WEB-GUARD-01, got code=%d:\n%s", code, out)
	}

	// Bước 2 (Ca thiếu lớp mới): Chỉ có 4 lớp runtime cơ bản, thiếu Console getter trap / mobile / obfuscator -> PHẢI bị chặn SEC-WEB-GUARD-01.
	basicGuard := `// Lớp chống dò source cơ bản (thiếu Console getter trap và build-time obfuscation).
(function () {
  var h = window.location.hostname;
  if (h === "localhost" || h === "127.0.0.1") return;
  document.addEventListener("contextmenu", function (e) { e.preventDefault(); });
  document.addEventListener("keydown", function (e) {
    if (e.key === "F12" || ((e.ctrlKey || e.metaKey) && e.shiftKey && ["I", "J", "C"].indexOf(e.key.toUpperCase()) !== -1) || ((e.ctrlKey || e.metaKey) && e.key.toUpperCase() === "U")) {
      e.preventDefault();
    }
  });
  setInterval(function () {
    var t0 = performance.now();
    debugger;
    if (performance.now() - t0 > 120 || (window.outerWidth - window.innerWidth > 160)) {
      document.body.innerHTML = "<h1>Access Restricted</h1>";
    }
  }, 1500);
})();
`
	writeRepoFile(t, dir, "guard.js", basicGuard)
	if out, code := runSen(t, dir, "", nil, "verify", "T-WG", "--", "go", "version"); code == 0 || !strings.Contains(out, "SEC-WEB-GUARD-01") {
		t.Fatalf("expected basic guard without Console trap + obfuscator rejected by SEC-WEB-GUARD-01, got code=%d:\n%s", code, out)
	}

	// Bước 3: Cài đủ 2 lớp (Runtime Console getter trap + 4 lớp cơ bản miễn localhost/mobile, và Build-time javascript-obfuscator RC4 + encrypted body payload) -> PASS sạch.
	fullGuard := `// Lớp runtime chống dò source (miễn localhost/127.0.0.1 và thiết bị mobile).
(function () {
  var h = window.location.hostname;
  if (h === "localhost" || h === "127.0.0.1" || /Mobi|Android|iPhone|iPad/i.test(navigator.userAgent)) return;
  var probe = {};
  Object.defineProperty(probe, "id", {
    get: function () {
      document.body.innerHTML = "<h1>Access Restricted</h1>";
      return "blocked";
    }
  });
  console.log("%c", probe);
  document.addEventListener("contextmenu", function (e) { e.preventDefault(); });
  document.addEventListener("keydown", function (e) {
    if (e.key === "F12" || ((e.ctrlKey || e.metaKey) && e.shiftKey && ["I", "J", "C"].indexOf(e.key.toUpperCase()) !== -1) || ((e.ctrlKey || e.metaKey) && e.key.toUpperCase() === "U")) {
      e.preventDefault();
    }
  });
  setInterval(function () {
    var t0 = performance.now();
    debugger;
    if (performance.now() - t0 > 120 || (window.outerWidth - window.innerWidth > 160)) {
      document.body.innerHTML = "<h1>Access Restricted</h1>";
    }
  }, 1500);
})();
`
	buildScript := `// Kịch bản build src/ -> dist/ dùng javascript-obfuscator và mã hóa payload body.
const JavaScriptObfuscator = require("javascript-obfuscator");
const obfConfig = {
  stringArray: true,
  stringArrayEncoding: ["rc4"],
  controlFlowFlattening: true,
  selfDefending: true,
  debugProtection: true
};
function renderEncryptedBody(payload) {
  document.body.innerHTML = decodeURIComponent(escape(atob(payload)));
}
module.exports = { JavaScriptObfuscator, obfConfig, renderEncryptedBody };
`
	writeRepoFile(t, dir, "guard.js", fullGuard)
	writeRepoFile(t, dir, "build.js", buildScript)
	mustSenOK(t, dir, "verify", "T-WG", "--", "go", "version")
	mustSenOK(t, dir, "done")
}

// TestV170_WatchdogTimeoutKillsHungSubprocessAndLogsDiagnostic xác minh Watchdog chấm dứt tiến trình con bị treo và ghi rõ dấu hiệu [SEN WATCHDOG TIMEOUT].
func TestV170_WatchdogTimeoutKillsHungSubprocessAndLogsDiagnostic(t *testing.T) {
	dir := t.TempDir()
	writeRepoFile(t, dir, "go.mod", "module hangdemo\n\ngo 1.24\n")
	writeRepoFile(t, dir, "hang_test.go", "// Tệp hang_test.go mô phỏng bài test bị treo lâu hơn ngưỡng watchdog.\npackage hangdemo\n\nimport (\n\t\"testing\"\n\t\"time\"\n)\n\n// TestHang ngủ 15 giây để kích hoạt Watchdog timeout 1 giây.\nfunc TestHang(t *testing.T) { time.Sleep(15 * time.Second) }\n")

	mustSenOK(t, dir, "init", "--mode", "personal")
	mustSenOK(t, dir, "intake", "--quote", "Kiem thu watchdog", "--req", "Test watchdog timeout")
	mustSenOK(t, dir, "begin", "T-HANG", "--reqs", "R1", "--files", "hang_test.go", "--allow-edit-tests")

	st, err := storage.Open(filepath.Join(dir, ".sen", "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	ev, vErr := verify.RunTaskVerificationWithOpts(
		context.Background(), st, dir, "T-HANG", []string{"go"},
		[]string{"go", "test", "-count=1", "-v", "./..."}, 2*time.Second,
		verify.VerifyOptions{DomainProfile: "code", SEOStandard: "off", CommentStandard: "off", SecurityStandard: "off"},
	)
	if vErr == nil {
		t.Fatalf("expected watchdog timeout error on hung test, got nil")
	}
	if ev == nil || !strings.Contains(ev.RedactedOutput, "[SEN WATCHDOG TIMEOUT]") {
		t.Fatalf("expected [SEN WATCHDOG TIMEOUT] diagnostic in evidence, got ev=%+v err=%v", ev, vErr)
	}
}
