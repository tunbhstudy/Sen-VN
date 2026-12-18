// Tệp multilang_test.go kiểm thử bộ quét comment SEN-STD-CODE-001 mở rộng cho Rust (.rs), C# (.cs), Java (.java) và Dart (.dart).
package comment_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/developerfs0110/Sen-VN/internal/standards/comment"
)

// TestRustAndCSharpCommentAudit xác minh tệp .rs và .cs thiếu header/doc-comment bị phát hiện, và đạt PASS khi có chú thích đầy đủ.
func TestRustAndCSharpCommentAudit(t *testing.T) {
	dir := t.TempDir()
	badRust := `pub fn calculate_total(a: i32, b: i32) -> i32 {
    let x = a + b;
    let y = x * 2;
    let z = y - 1;
    let w = z + 5;
    let q = w * 3;
    q
}
`
	if err := os.WriteFile(filepath.Join(dir, "calc.rs"), []byte(badRust), 0o644); err != nil {
		t.Fatal(err)
	}
	rep, err := comment.AuditScopeFiles(nil, dir, "", []string{"calc.rs"})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Passed || rep.CheckedFiles != 1 {
		t.Fatalf("expected bad calc.rs to fail comment audit, got passed=%t checked=%d", rep.Passed, rep.CheckedFiles)
	}

	goodCS := `// BillingService computes invoice totals and applies regional tax tiers safely.
public class BillingService {
    // ComputeFinalAmount calculates tax-adjusted amount for an order line item.
    public decimal ComputeFinalAmount(decimal basePrice, decimal taxRate) {
        var subtotal = basePrice;
        var tax = subtotal * taxRate;
        var total = subtotal + tax;
        var rounded = total;
        return rounded;
    }
}
`
	if err := os.WriteFile(filepath.Join(dir, "BillingService.cs"), []byte(goodCS), 0o644); err != nil {
		t.Fatal(err)
	}
	rep2, err := comment.AuditScopeFiles(nil, dir, "", []string{"BillingService.cs"})
	if err != nil {
		t.Fatal(err)
	}
	if !rep2.Passed {
		t.Fatalf("expected well-commented BillingService.cs to pass, got findings: %+v", rep2.Findings)
	}
}
