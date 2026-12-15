// Tệp node_prefix_test.go kiểm thử đối kháng vòng 4: mọi biến thể cờ nạp env/cấu hình/preload của node (hậu tố, dấu gạch dưới) đều bị chặn, cờ test hợp lệ vẫn chạy.
package verify

import "testing"

// TestNodeForbiddenFlagVariantsRejected kiểm tra biến thể --env-file-if-exists, --env_file, --inspect-brk, cấu hình node và reporter-destination bị chặn.
func TestNodeForbiddenFlagVariantsRejected(t *testing.T) {
	for _, bad := range [][]string{
		{"--test", "--env-file-if-exists=x.env"},
		{"--test", "--env-file-if-exists", "x.env"},
		{"--test", "--env_file=.env"},
		{"--test", "--ENV-FILE=.env"},
		{"--test", "--experimental_config_file=node.config.json"},
		{"--test", "--experimental-config-file-x=node.config.json"},
		{"--test", "--inspect-brk"},
		{"--test", "--import_x=./fake.mjs"},
		{"--test", "--test-reporter-destination=stdout"},
	} {
		if err := ValidateCommandArgs("node", bad); err == nil {
			t.Errorf("expected %v to be rejected", bad)
		}
	}
}

// TestNodeLegitTestFlagsStillAllowed kiểm tra cờ chạy test thông thường không bị chặn nhầm.
func TestNodeLegitTestFlagsStillAllowed(t *testing.T) {
	for _, ok := range [][]string{
		{"--test"},
		{"--test", "--test-name-pattern=login"},
		{"--test", "--test-concurrency=1", "--test-timeout=60000", "tests/"},
	} {
		if err := ValidateCommandArgs("node", ok); err != nil {
			t.Errorf("expected %v to be allowed: %v", ok, err)
		}
	}
}
