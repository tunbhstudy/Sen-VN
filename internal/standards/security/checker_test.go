// Tệp checker_test.go kiểm thử toàn bộ quy tắc chặn mã đi tắt tiện lợi và chống ngộ nhận Unit Test của SEN-STD-SEC-001.
package security_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/developerfs0110/Sen-VN/internal/standards/security"
)

// writeSecTestFile ghi tệp kiểm thử vào cây thư mục tạm và tự tạo thư mục cha nếu cần.
func writeSecTestFile(t *testing.T, root, rel, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestSecurityStandardCatchesShortcutsBoundariesAndUnitTestIllusions xác minh phát hiện đủ 7 mẫu lỗi thực tế và cho qua khi đã làm cứng.
func TestSecurityStandardCatchesShortcutsBoundariesAndUnitTestIllusions(t *testing.T) {
	dir := t.TempDir()
	writeSecTestFile(t, dir, "src/lib/seed.ts", `export async function ensureSuperAdmin() {
  const defaultPassword = "Admin@Caculator2026!";
  return defaultPassword;
}
`)
	writeSecTestFile(t, dir, "src/lib/auth.ts", `export const JWT_SECRET = process.env.JWT_SECRET || "insecure_fallback_secret";
`)
	writeSecTestFile(t, dir, "src/app/api/auth/login/route.ts", `import { checkRateLimit } from "@/lib/rate-limiter";
export async function POST(request: Request) {
  const forwardedFor = request.headers.get("x-forwarded-for");
  const ip = forwardedFor?.split(",")[0]?.trim() || "127.0.0.1";
  checkRateLimit(ip);
  await ensureSuperAdmin();
}
`)
	writeSecTestFile(t, dir, "src/lib/crawler/url-validator.ts", `export function isSafePublicUrl(u: string): boolean {
  return !u.includes("localhost");
}
`)
	writeSecTestFile(t, dir, "src/app/api/results/route.ts", `import axios from "axios";
export async function GET(srcUrl: string) {
  return axios.get(srcUrl, { timeout: 4000 });
}
`)
	// Chỉ có Unit Test kịch bản đẹp (1 IP đơn lẻ và localhost tĩnh) -> bắt buộc bị bắt lỗi ngộ nhận Unit Test!
	writeSecTestFile(t, dir, "tests/security/happy.test.ts", `import { expect, it } from "vitest";
it("happy unit test only", () => {
  expect("192.168.1.99").toBeTruthy();
  expect("http://localhost").toContain("localhost");
});
`)

	rep, err := security.AuditProjectFiles(dir)
	if err != nil {
		t.Fatalf("AuditProjectFiles error: %v", err)
	}
	if rep.Passed {
		t.Fatalf("expected AuditProjectFiles to FAIL on vulnerable patterns, got PASS")
	}
	md := security.FormatReportMarkdown(rep)
	for _, wantRule := range []string{
		"SEC-SHORTCUT-01",
		"SEC-SHORTCUT-02",
		"SEC-SHORTCUT-03",
		"SEC-BOUNDARY-01",
		"SEC-BOUNDARY-02",
		"SEC-ADV-01",
		"SEC-ADV-02",
	} {
		if !strings.Contains(md, wantRule) {
			t.Errorf("expected security report to catch %s, got:\n%s", wantRule, md)
		}
	}

	// Làm cứng toàn bộ mã nguồn + bổ sung ca kiểm thử đối kháng thực chất -> AuditProjectFiles phải PASS sạch!
	writeSecTestFile(t, dir, "src/lib/seed.ts", `export async function ensureSuperAdmin() {
  const adminPw = process.env.INITIAL_SUPERADMIN_PASSWORD;
  if (!adminPw) throw new Error("Missing INITIAL_SUPERADMIN_PASSWORD");
  return adminPw;
}
`)
	writeSecTestFile(t, dir, "src/lib/auth.ts", `export const JWT_SECRET = process.env.JWT_SECRET || (process.env.NODE_ENV === "test" ? "test_only_secret_key" : "");
`)
	writeSecTestFile(t, dir, "src/app/api/auth/login/route.ts", `import { checkRateLimit } from "@/lib/rate-limiter";
export async function POST(request: Request) {
  const forwardedFor = request.headers.get("x-forwarded-for");
  const ips = forwardedFor ? forwardedFor.split(",").map((s) => s.trim()).filter(Boolean) : [];
  const ip = ips.length > 0 ? ips[ips.length - 1] : "127.0.0.1";
  checkRateLimit(ip);
}
`)
	writeSecTestFile(t, dir, "src/lib/crawler/url-validator.ts", `const ALLOWED_LOTTERY_HOSTS = new Set(["xosodaiphat.com", "ketqua.vn"]);
export function isSafePublicUrl(u: string): boolean {
  const parsed = new URL(u);
  const hostname = parsed.hostname.toLowerCase();
  return parsed.protocol === "https:" && ALLOWED_LOTTERY_HOSTS.has(hostname);
}
`)
	writeSecTestFile(t, dir, "src/app/api/results/route.ts", `import axios from "axios";
export async function GET(srcUrl: string) {
  return axios.get(srcUrl, { timeout: 4000, maxRedirects: 0 });
}
`)
	writeSecTestFile(t, dir, "tests/security/adversarial.test.ts", `import { expect, it } from "vitest";
it("blocks X-Forwarded-For spoofing chain and nip.io DNS rebinding + 302 redirect", () => {
  const xff = "1.2.3.4, 203.0.113.50";
  expect(xff).toContain(",");
  expect("https://127.0.0.1.nip.io").toContain("nip.io");
});
`)

	cleanRep, err := security.AuditProjectFiles(dir)
	if err != nil {
		t.Fatalf("AuditProjectFiles clean error: %v", err)
	}
	if !cleanRep.Passed {
		t.Fatalf("expected hardened project to PASS SEN-STD-SEC-001, got:\n%s", security.FormatReportMarkdown(cleanRep))
	}
}

// TestDetectSecuritySurfaceFiles nhận diện đúng các đường dẫn bề mặt tấn công và bỏ qua tệp kiểm thử.
func TestDetectSecuritySurfaceFiles(t *testing.T) {
	got := security.DetectSecuritySurfaceFiles([]string{
		"src/components/Button.tsx",
		"src/app/api/orders/route.ts",
		"src/lib/crawler/xsmb.ts",
		"tests/security/auth.test.ts",
	})
	if len(got) != 2 {
		t.Fatalf("expected 2 security surface files, got %v", got)
	}
}
