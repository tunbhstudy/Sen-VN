// Tệp fetch_ssrf_test.go kiểm thử quy tắc SEC-BOUNDARY-02 chặn gọi fetch() động thiếu redirect:'manual'/'error' trong crawler/proxy.
package security_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/developerfs0110/Sen-VN/internal/standards/security"
)

// TestFetchDynamicURLSSRFCheck xác minh crawler gọi fetch(targetUrl) thiếu redirect:'manual' bị chặn, và qua cổng khi có redirect:'manual'.
func TestFetchDynamicURLSSRFCheck(t *testing.T) {
	badDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(badDir, "crawler.ts"), []byte("export async function crawl(targetUrl: string) { return fetch(targetUrl); }\n"), 0o644)
	badRep, err := security.AuditProjectFiles(badDir)
	if err != nil {
		t.Fatal(err)
	}
	if badRep.Passed {
		t.Fatalf("expected SEC-BOUNDARY-02 to reject dynamic fetch() without redirect:'manual'")
	}

	goodDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(goodDir, "crawler.ts"), []byte("export async function crawl(targetUrl: string) { return fetch(targetUrl, { redirect: 'manual' }); }\n"), 0o644)
	goodRep, err := security.AuditProjectFiles(goodDir)
	if err != nil {
		t.Fatal(err)
	}
	if !goodRep.Passed {
		t.Fatalf("expected dynamic fetch() with redirect:'manual' to pass, got findings: %+v", goodRep.Findings)
	}
}
