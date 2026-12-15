// Tệp node_env_test.go kiểm thử đối kháng vòng 3 cho `node --test`: cấm tệp cấu hình node và loại NODE_OPTIONS khỏi môi trường kiểm chứng.
package verify

import "testing"

// TestNodeConfigFileFlagsForbidden kiểm tra --experimental-config-file / --experimental-default-config-file bị chặn.
func TestNodeConfigFileFlagsForbidden(t *testing.T) {
	for _, bad := range [][]string{
		{"--test", "--experimental-default-config-file"},
		{"--test", "--experimental-config-file=node.config.json"},
		{"--test", "--experimental-config-file", "node.config.json"},
	} {
		if err := ValidateCommandArgs("node", bad); err == nil {
			t.Errorf("expected %v to be rejected", bad)
		}
	}
}

// TestStripNodePreloadEnv kiểm tra NODE_OPTIONS (mọi kiểu chữ) bị loại, biến khác giữ nguyên.
func TestStripNodePreloadEnv(t *testing.T) {
	got := stripNodePreloadEnv([]string{"PATH=/bin", "NODE_OPTIONS=--import data:x", "node_options=--require x", "NODE_ENV=test", "WEIRD"})
	want := map[string]bool{"PATH=/bin": true, "NODE_ENV=test": true, "WEIRD": true}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for _, kv := range got {
		if !want[kv] {
			t.Fatalf("unexpected %q in %v", kv, got)
		}
	}
}
