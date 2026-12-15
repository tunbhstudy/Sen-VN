// Tệp secret_shell_test.go kiểm thử đối kháng phân loại bí mật (C7) và lệnh sen ngụy trang (C1): ghi .env qua script inline, tệp token thường gặp, đường dẫn NTFS lách luật.
package autonomy

import "testing"

// TestSecretReferencesAnywhereInShell kiểm tra mọi tham chiếu tới tệp bí mật trong lệnh shell đều thuộc nhóm SECRET, còn tệp mẫu thì không.
func TestSecretReferencesAnywhereInShell(t *testing.T) {
	secret := []string{
		`python -c "open('.env','w').write('X=1')"`,
		`node -e "require('fs').writeFileSync('.env.production','')"`,
		`Get-Content .dev.vars`,
		`cat config/secrets.yml`,
		`copy C:\Users\me\.npmrc .`,
		`type .env::$DATA`,
	}
	for _, c := range secret {
		if got := ClassifyCommand(c); got != CatSecret {
			t.Errorf("%q => %q, want SECRET", c, got)
		}
	}
	for _, c := range []string{`Get-Content .env.example`, `go test ./...`, `git commit -m "add env docs"`} {
		if got := ClassifyCommand(c); got == CatSecret {
			t.Errorf("%q wrongly classified as SECRET", c)
		}
	}
}

// TestSecretPathNormalization kiểm tra các dạng đường dẫn lách (dấu chấm cuối, luồng NTFS, ./, ..) vẫn được nhận diện.
func TestSecretPathNormalization(t *testing.T) {
	for _, p := range []string{".env.", ".env::$DATA", "./sub/../.env", `cfg\.Dev.Vars`, ".npmrc", "deploy/secrets.json", "id_ecdsa"} {
		if got := ClassifyPath(p, false); got != CatSecret {
			t.Errorf("%q => %q, want SECRET", p, got)
		}
	}
	if got := ClassifyPath(".env.example", false); got != CatNone {
		t.Errorf(".env.example must stay non-secret, got %q", got)
	}
}

// TestDisguisedSenInvocationClassified kiểm tra lệnh sen bọc nháy/backtick/.ps1 vẫn bị nhận diện là điều khiển của người hoặc tự phê duyệt.
func TestDisguisedSenInvocationClassified(t *testing.T) {
	if got := ClassifyCommand(`"sen" status --decide all=approve`); got != CatHumanControl {
		t.Errorf("quoted sen --decide => %q", got)
	}
	if got := ClassifyCommand("sen status --app`rove"); got != CatGovernance {
		t.Errorf("backtick-split --approve => %q", got)
	}
	if got := ClassifyCommand(`./bin/sen.ps1 done --skip-security`); got != CatGovernance {
		t.Errorf("sen.ps1 skip-security => %q", got)
	}
}
