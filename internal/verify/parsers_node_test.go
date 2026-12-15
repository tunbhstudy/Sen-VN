// Tệp parsers_node_test.go kiểm thử hỗ trợ node:test (v1.8.0): chỉ cho phép `node --test`, cấm chạy mã tùy ý và đếm đúng số test đạt.
package verify

import "testing"

// TestNodeTestRunnerArgsPolicy đảm bảo node chỉ chạy được ở chế độ --test và mọi biến thể eval đều bị chặn.
func TestNodeTestRunnerArgsPolicy(t *testing.T) {
	if _, err := ValidateAllowedBinary("node", DefaultAllowedBinaries()); err != nil {
		t.Fatalf("node should be allowed by default: %v", err)
	}
	if err := ValidateCommandArgs("node", []string{"--test", "worker/index.test.mjs"}); err != nil {
		t.Fatalf("node --test must be allowed: %v", err)
	}
	for _, bad := range [][]string{
		{"-e", "require('fs').rmSync('.sen',{recursive:true})"},
		{"--test", "--eval=process.exit(0)"},
		{"-p", "1"},
		{"worker/index.mjs"},
		{"--input-type=module", "--test"},
	} {
		if err := ValidateCommandArgs("node", bad); err == nil {
			t.Errorf("expected node args %v to be rejected", bad)
		}
	}
}

// TestParseNodeTestOutputSpecAndTap đếm test đạt từ reporter spec và TAP, kể cả khi gọi qua `npm test`; 0 test thì bị từ chối.
func TestParseNodeTestOutputSpecAndTap(t *testing.T) {
	spec := "✔ deposit notify (3ms)\nℹ tests 12\nℹ suites 0\nℹ pass 12\nℹ fail 0\n"
	if strength, n, err := ParseTestRun("node", []string{"--test"}, spec, 0); err != nil || strength != "TEST" || n != 12 {
		t.Fatalf("spec reporter: got strength=%s n=%d err=%v", strength, n, err)
	}
	tap := "TAP version 13\nok 1 - a\n1..1\n# tests 1\n# pass 1\n# fail 0\n"
	if _, n, err := ParseTestRun("npm", []string{"test"}, tap, 0); err != nil || n != 1 {
		t.Fatalf("npm test -> node --test TAP: got n=%d err=%v", n, err)
	}
	empty := "ℹ tests 0\nℹ pass 0\n"
	if _, _, err := ParseTestRun("node", []string{"--test"}, empty, 0); err == nil {
		t.Fatalf("zero node tests must be rejected")
	}
	if strength, _, _ := ParseTestRun("node", []string{"--version"}, "v22", 0); strength == "TEST" {
		t.Fatalf("node without --test must not count as TEST strength")
	}
}
