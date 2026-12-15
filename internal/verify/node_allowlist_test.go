// Tệp node_allowlist_test.go kiểm thử đối kháng vòng 5: `node --test` chỉ nhận cờ trong danh sách cho phép (chặn --run, --test-global-setup, lọc bỏ test lỗi...) và môi trường loại mọi biến NODE_* nguy hiểm.
package verify

import "testing"

// TestNodeAllowlistRejectsCodeAndFilterFlags kiểm tra các cờ người rà soát chứng minh lách được hoặc có thể đổi kết quả đều bị từ chối.
func TestNodeAllowlistRejectsCodeAndFilterFlags(t *testing.T) {
	for _, bad := range [][]string{
		{"--test", "--run", "test"},
		{"--test", "--test-global-setup=setup.mjs"},
		{"--test", "--test-skip-pattern=bad"},
		{"--test", "--test-only"},
		{"--test", "--test-update-snapshots"},
		{"--test", "-C", "fake"},
		{"--test", "--conditions=fake"},
		{"--test", "--experimental-test-isolation=none"},
		{"--test", "--watch"},
		{"--test", "--experimental-vm-modules"},
	} {
		if err := ValidateCommandArgs("node", bad); err == nil {
			t.Errorf("expected %v to be rejected", bad)
		}
	}
}

// TestNodeAllowlistKeepsCommonFlags kiểm tra cờ phổ biến hợp lệ (TypeScript strip-types, source maps, coverage) vẫn được phép.
func TestNodeAllowlistKeepsCommonFlags(t *testing.T) {
	for _, ok := range [][]string{
		{"--test", "--experimental-strip-types", "test/a.test.ts"},
		{"--enable-source-maps", "--test", "--test-force-exit"},
		{"--test", "--experimental-test-coverage", "--test-name-pattern", "login"},
	} {
		if err := ValidateCommandArgs("node", ok); err != nil {
			t.Errorf("expected %v to be allowed: %v", ok, err)
		}
	}
}

// TestStripNodeEnvRemovesModuleRedirects kiểm tra NODE_PATH và biến NODE_* khác bị loại, NODE_ENV/NODE_EXTRA_CA_CERTS được giữ.
func TestStripNodeEnvRemovesModuleRedirects(t *testing.T) {
	got := stripNodePreloadEnv([]string{"NODE_PATH=./fake", "NODE_TEST_CONTEXT=child", "NODE_ENV=test", "NODE_EXTRA_CA_CERTS=ca.pem", "HOME=/h"})
	want := map[string]bool{"NODE_ENV=test": true, "NODE_EXTRA_CA_CERTS=ca.pem": true, "HOME=/h": true}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for _, kv := range got {
		if !want[kv] {
			t.Fatalf("unexpected %q in %v", kv, got)
		}
	}
}
