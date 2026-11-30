// Tệp checker_test.go kiểm thử các trường hợp thiếu tệp, lệch tính năng và khớp hoàn toàn cho chuẩn SEN-STD-DOC-001.
package docsync

import (
	"os"
	"path/filepath"
	"testing"
)

// TestDocSyncMissingFiles kiểm tra bộ kiểm định báo lỗi khi thiếu tệp README.md hoặc README.vi.md.
func TestDocSyncMissingFiles(t *testing.T) {
	tmp := t.TempDir()
	rep, err := AuditProject(tmp)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rep.Passed {
		t.Errorf("expected failure when README files missing, got passed")
	}
	if len(rep.Findings) != 2 {
		t.Errorf("expected 2 findings for missing files, got %d", len(rep.Findings))
	}
}

// TestDocSyncFeatureMismatch kiểm tra bộ kiểm định phát hiện tính năng trong CHANGELOG chưa có trong README.
func TestDocSyncFeatureMismatch(t *testing.T) {
	tmp := t.TempDir()
	cl := `## [v1.8.0] - 2026-12-01
### Features
- **WebGuard Auto-Shield**: Kích hoạt bộ lá chắn ` + "`webguard`" + ` chống lộ mã nguồn.
- **Watchdog Timeout**: Giám sát tiến trình treo quá 10 phút.
`
	readmeEn := `# Test Project
This is a test project.
`
	readmeVi := `# Dự Án Test
Dự án thử nghiệm.
`
	_ = os.WriteFile(filepath.Join(tmp, "CHANGELOG.md"), []byte(cl), 0o644)
	_ = os.WriteFile(filepath.Join(tmp, "README.md"), []byte(readmeEn), 0o644)
	_ = os.WriteFile(filepath.Join(tmp, "README.vi.md"), []byte(readmeVi), 0o644)

	rep, err := AuditProject(tmp)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rep.Passed {
		t.Errorf("expected failure when README missing features from CHANGELOG, got passed")
	}
	if len(rep.Findings) == 0 {
		t.Errorf("expected findings for missing topics in READMEs")
	}
}

// TestDocSyncAllMatched kiểm tra trường hợp tính năng trong CHANGELOG đã được đồng bộ đầy đủ vào cả hai bản README.
func TestDocSyncAllMatched(t *testing.T) {
	tmp := t.TempDir()
	cl := `## [v1.8.0] - 2026-12-01
### Features
- **WebGuard**: Bổ sung ` + "`webguard`" + ` bảo vệ web.
`
	readmeEn := `# Test Project
Features include WebGuard and webguard tooling.
`
	readmeVi := `# Dự Án Test
Các tính năng bao gồm WebGuard và công cụ webguard.
`
	_ = os.WriteFile(filepath.Join(tmp, "CHANGELOG.md"), []byte(cl), 0o644)
	_ = os.WriteFile(filepath.Join(tmp, "README.md"), []byte(readmeEn), 0o644)
	_ = os.WriteFile(filepath.Join(tmp, "README.vi.md"), []byte(readmeVi), 0o644)

	rep, err := AuditProject(tmp)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !rep.Passed {
		t.Errorf("expected pass when all features matched, got %v", rep.Findings)
	}
}
