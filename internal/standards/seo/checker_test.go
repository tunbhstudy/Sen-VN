// Tệp checker_test.go kiểm thử bộ quét tĩnh chuẩn SEO Web SEN-STD-SEO-001 trên Next.js App Router và HTML tĩnh.
package seo_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/developerfs0110/Sen-VN/internal/standards/seo"
)

// writeWebFixture tạo nhanh tệp mẫu cho cây dự án web tạm trong kiểm thử SEO.
func writeWebFixture(t *testing.T, root, rel, body string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", rel, err)
	}
	if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
		t.Fatalf("write %s: %v", rel, err)
	}
}

// TestSEOAudit_NextJSAppRouterPassesCompleteFixture xác minh dự án Next.js App Router đạt chuẩn SEO (export const metadata + JSON-LD + robots/sitemap/manifest/not-found) vượt qua hoàn toàn.
func TestSEOAudit_NextJSAppRouterPassesCompleteFixture(t *testing.T) {
	root := t.TempDir()
	writeWebFixture(t, root, "next.config.ts", "export default {};\n")
	writeWebFixture(t, root, "src/app/robots.ts", "export default function robots() { return { rules: { userAgent: '*', allow: '/' } }; }\n")
	writeWebFixture(t, root, "src/app/sitemap.ts", "export default function sitemap() { return [{ url: 'https://example.vn' }]; }\n")
	writeWebFixture(t, root, "src/app/manifest.ts", "export default function manifest() { return { name: 'CheckDL' }; }\n")
	writeWebFixture(t, root, "src/app/not-found.tsx", "export default function NotFound() { return <main><h1>404 Không tìm thấy</h1></main>; }\n")
	writeWebFixture(t, root, "src/app/layout.tsx", `
import type { Metadata } from "next";
import { Inter } from "next/font/google";
const inter = Inter({ subsets: ["latin"] });
export const metadata: Metadata = {
  metadataBase: new URL("https://checkdl.vn"),
  title: "CheckDL — Tra cứu dữ liệu chính hãng nhanh chóng",
  description: "Hệ thống tra cứu và xác thực thông tin sản phẩm chính hãng, minh bạch, tốc độ cao dành cho người tiêu dùng Việt Nam.",
  alternates: { canonical: "/" },
  openGraph: { title: "CheckDL", description: "Tra cứu chính hãng", images: ["/og.png"] },
  twitter: { card: "summary_large_image" },
};
export default function RootLayout({ children }: { children: React.ReactNode }) {
  return <html lang="vi"><body><header><nav>Menu</nav></header><main>{children}</main><footer>Footer</footer></body></html>;
}
`)
	writeWebFixture(t, root, "src/app/page.tsx", `
import Image from "next/image";
export default function HomePage() {
  const schema = { "@context": "https://schema.org", "@type": "WebSite", "name": "CheckDL" };
  return (
    <section>
      <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(schema) }} />
      <h1>Tra cứu sản phẩm chính hãng</h1>
      <h2>Tính năng nổi bật</h2>
      <Image src="/hero.png" alt="Giao diện tra cứu CheckDL" width={800} height={450} />
      <img src="/decor.svg" alt="" aria-hidden="true" width={16} height={16} />
    </section>
  );
}
`)

	rep, err := seo.AuditProject(root, nil, true)
	if err != nil {
		t.Fatalf("AuditProject error: %v", err)
	}
	if !rep.Passed || len(rep.RequiredFails) != 0 {
		t.Fatalf("expected clean Next.js SEO fixture to pass, got fails=%+v", rep.RequiredFails)
	}
	md := seo.FormatReportMarkdown(rep)
	if !strings.Contains(md, "SEN-STD-SEO-001") || !strings.Contains(md, "PASS") {
		t.Fatalf("unexpected report markdown:\n%s", md)
	}
}

// TestSEOAudit_DetectsMissingRobotsSitemapCanonicalAndPlaceholderTitle xác minh phát hiện đầy đủ thiếu robots, sitemap, canonical, 404/manifest và title placeholder.
func TestSEOAudit_DetectsMissingRobotsSitemapCanonicalAndPlaceholderTitle(t *testing.T) {
	root := t.TempDir()
	writeWebFixture(t, root, "index.html", `<!doctype html>
<html>
<head>
  <title>Create Next App</title>
  <meta name="description" content="TBD" />
</head>
<body>
  <h1>Trang chủ</h1>
  <h1>Tiêu đề thứ hai vi phạm</h1>
  <img src="/logo.png" />
  <script type="application/ld+json">{ bad json here }</script>
</body>
</html>
`)
	rep, err := seo.AuditProject(root, nil, true)
	if err != nil {
		t.Fatalf("AuditProject error: %v", err)
	}
	if rep.Passed {
		t.Fatalf("expected broken HTML fixture to FAIL SEO audit")
	}
	found := make(map[string]bool)
	for _, f := range rep.RequiredFails {
		found[f.RuleID] = true
	}
	for _, want := range []string{
		"SEO-TECH-01", "SEO-TECH-02", "SEO-TECH-03", "SEO-TECH-04",
		"SEO-META-01", "SEO-META-02", "SEO-META-03", "SEO-META-04", "SEO-META-05",
		"SEO-SEM-01", "SEO-SEM-03", "SEO-SCHEMA-01",
	} {
		if !found[want] {
			t.Errorf("expected rule %s to fail, got fails=%+v", want, rep.RequiredFails)
		}
	}
}

// TestSEOAudit_RecommendedRulesWarnWithoutBlocking xác minh các điều khoản RECOMMENDED chỉ cảnh báo (Warnings) chứ không chặn Passed.
func TestSEOAudit_RecommendedRulesWarnWithoutBlocking(t *testing.T) {
	root := t.TempDir()
	writeWebFixture(t, root, "public/robots.txt", "User-agent: *\nAllow: /\n")
	writeWebFixture(t, root, "public/sitemap.xml", "<urlset></urlset>\n")
	writeWebFixture(t, root, "public/manifest.json", `{"name":"Demo"}`)
	writeWebFixture(t, root, "public/404.html", "<h1>404</h1>\n")
	writeWebFixture(t, root, "index.html", `<!doctype html>
<html lang="vi">
<head>
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Ứng dụng tra cứu thông tin hữu ích cho mọi người</title>
  <meta name="description" content="Trang web cung cấp thông tin tra cứu chính xác, cập nhật liên tục và tối ưu trải nghiệm người dùng trên mọi thiết bị." />
  <link rel="canonical" href="https://demo.vn/" />
  <meta property="og:title" content="Demo" />
  <meta property="og:description" content="Mô tả OpenGraph đầy đủ" />
  <meta property="og:image" content="https://demo.vn/og.png" />
  <meta name="twitter:card" content="summary_large_image" />
  <script src="https://cdn.example.com/analytics.js"></script>
  <script type="application/ld+json">{"@context":"https://schema.org","@type":"WebSite","name":"Demo"}</script>
</head>
<body>
  <h1>Tiêu đề chính</h1>
  <h3>Nhảy cóc từ h1 xuống h3</h3>
  <img src="/banner.jpg" alt="Ảnh minh họa sản phẩm chính" />
</body>
</html>
`)
	rep, err := seo.AuditProject(root, nil, true)
	if err != nil {
		t.Fatalf("AuditProject error: %v", err)
	}
	if !rep.Passed {
		t.Fatalf("expected only warnings (no REQUIRED failures), got fails=%+v", rep.RequiredFails)
	}
	if len(rep.Warnings) < 3 {
		t.Fatalf("expected >= 3 RECOMMENDED warnings (heading skip, landmarks, img dimensions/script defer), got %+v", rep.Warnings)
	}
}
