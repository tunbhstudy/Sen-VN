// Tệp parsers_node_hardening_test.go kiểm thử đối kháng (C5): `node --test` không được nạp mã ngoài tệp test hay đổi bộ báo cáo để in kết quả đạt giả.
package verify

import "testing"

// TestNodeTestForbidsPreloadLoaderAndReporter kiểm tra các cờ preload/loader/reporter/isolation và data: URL đều bị chặn.
func TestNodeTestForbidsPreloadLoaderAndReporter(t *testing.T) {
	for _, bad := range [][]string{
		{"--test", "--test-isolation=none", "--import", "data:text/javascript;base64,Y29uc29sZS5sb2coJyMgcGFzcyA0MicpOw=="},
		{"--test", "--import=./fake.mjs"},
		{"--test", "--require", "./fake.cjs"},
		{"--test", "-r", "./fake.cjs"},
		{"--test", "--loader", "./l.mjs"},
		{"--test", "--experimental-loader=./l.mjs"},
		{"--test", "--test-reporter=data:text/javascript,export default async function*(){yield '# pass 9'}"},
		{"--test", "--test-reporter", "./r.mjs"},
		{"--test", "--env-file=.env"},
	} {
		if err := ValidateCommandArgs("node", bad); err == nil {
			t.Errorf("expected node args %v to be rejected", bad)
		}
	}
	for _, ok := range [][]string{{"--test"}, {"--test", "test/a.test.mjs"}, {"--test", "--test-concurrency=1", "test/"}} {
		if err := ValidateCommandArgs("node", ok); err != nil {
			t.Errorf("legit node test args %v rejected: %v", ok, err)
		}
	}
}
