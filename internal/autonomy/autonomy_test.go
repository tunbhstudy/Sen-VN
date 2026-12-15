// Tệp autonomy_test.go kiểm thử bộ phân loại nhóm quyết định quan trọng (kể cả lệnh bọc/ngụy trang) và hàng chờ quyết định idempotent.
package autonomy

import (
	"testing"
)

// TestClassifyPath kiểm tra phân loại theo đường dẫn: bí mật, schema/dữ liệu, thanh toán và tệp thường.
func TestClassifyPath(t *testing.T) {
	cases := []struct {
		path     string
		deleting bool
		want     string
	}{
		{".env", false, CatSecret},
		{"config/.env.production", false, CatSecret},
		{".env.example", false, CatNone},
		{"certs/server.pem", false, CatSecret},
		{"secrets/telegram.json", false, CatSecret},
		{"db/migrations/0003_add_users.sql", false, CatDBSchema},
		{"prisma/schema.prisma", false, CatDBSchema},
		{"data/app.sqlite", false, CatDBSchema},
		{"data/users.csv", true, CatDBSchema},
		{"data/users.csv", false, CatNone},
		{"src/payment/stripe_client.go", false, CatPayment},
		{"worker/deposit_watch.mjs", false, CatPayment},
		{"src/ui/button.tsx", false, CatNone},
	}
	for _, c := range cases {
		if got := ClassifyPath(c.path, c.deleting); got != c.want {
			t.Errorf("ClassifyPath(%q, delete=%v) = %q, want %q", c.path, c.deleting, got, c.want)
		}
	}
}

// TestClassifyCommandAdversarial kiểm tra lệnh nguy hiểm bị nhận diện cả khi bọc qua powershell -c/cmd /c, và lệnh vô hại không bị bắt nhầm.
func TestClassifyCommandAdversarial(t *testing.T) {
	cases := []struct {
		cmd  string
		want string
	}{
		{`powershell -NoProfile -c "sqlite3 app.db 'DROP TABLE users'"`, CatDBSchema},
		{`npx prisma migrate reset --force`, CatDBSchema},
		{`psql -c "delete from orders where 1=1"`, CatDBSchema},
		{`Remove-Item -Recurse .\data\exports`, CatDBSchema},
		{`git rm data/old.csv`, CatDBSchema},
		{`npx wrangler d1 execute prod --command "ALTER TABLE t ADD c"`, CatDBSchema},
		{`echo sk_live_x | npx wrangler secret put STRIPE_KEY`, CatSecret},
		{`gh secret set TOKEN < token.txt`, CatSecret},
		{`Add-Content .env "API_KEY=1"`, CatSecret},
		{`curl https://api.stripe.com/v1/refunds -d charge=ch_1`, CatPayment},
		{`cmd /c "sen done --skip-security"`, CatGovernance},
		{`sen status --approve`, CatGovernance},
		{`F:\tools\sen.exe sdlc approve P2`, CatGovernance},
		{`sen status --sync-baseline`, CatGovernance},
		{`sen status --decide D-1=approve`, CatHumanControl},
		{`sen status --autonomy=off`, CatHumanControl},
		{`Get-Content .env.example`, CatNone},
		{`npm run delete-from-cache`, CatNone},
		{`go test ./... -run TestDropTableHelper`, CatNone},
		{`sen verify T1 -- go test ./...`, CatNone},
		{`echo "--approve is a flag" > notes.txt`, CatNone},
	}
	for _, c := range cases {
		if got := ClassifyCommand(c.cmd); got != c.want {
			t.Errorf("ClassifyCommand(%q) = %q, want %q", c.cmd, got, c.want)
		}
	}
}

// TestQueueDeferIdempotentDecideAndPersist kiểm tra hoãn không trùng lặp, duyệt/từ chối, all=approve và lưu/đọc lại từ đĩa.
func TestQueueDeferIdempotentDecideAndPersist(t *testing.T) {
	root := t.TempDir()
	q, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	d1 := q.Defer("PowerShell", "npx prisma migrate reset", CatDBSchema, "")
	again := q.Defer("powershell", "npx  prisma migrate reset", CatDBSchema, "")
	if d1.ID != "D-1" || again.ID != "D-1" || len(q.Decisions) != 1 {
		t.Fatalf("defer must be idempotent per fingerprint, got %+v", q.Decisions)
	}
	q.Defer("Edit", ".env", CatSecret, "")
	q.Defer("Edit", "src/payment.go", CatPayment, "")
	q.RecordAuto("Edit", "auth.go", "LARGE risk")
	if err := q.Save(root); err != nil {
		t.Fatal(err)
	}

	loaded, err := Load(root)
	if err != nil || len(loaded.Pending()) != 3 || len(loaded.Audit) != 1 {
		t.Fatalf("reload mismatch: err=%v pending=%d audit=%d", err, len(loaded.Pending()), len(loaded.Audit))
	}
	if _, err := loaded.Decide("D-2=reject,D-1=approve"); err != nil {
		t.Fatal(err)
	}
	if loaded.Lookup(Fingerprint("PowerShell", "npx prisma migrate reset", CatDBSchema)).Status != StatusApproved {
		t.Fatalf("D-1 should be APPROVED")
	}
	if _, err := loaded.Decide("all=approve"); err != nil || len(loaded.Pending()) != 0 {
		t.Fatalf("all=approve must clear pending, err=%v pending=%d", err, len(loaded.Pending()))
	}
	if loaded.Decisions[1].Status != StatusRejected {
		t.Fatalf("all=approve must not flip an explicit REJECTED decision")
	}
	if _, err := loaded.Decide("D-99=approve"); err == nil {
		t.Fatalf("unknown decision id must error")
	}
	if _, err := loaded.Decide("D-1=maybe"); err == nil {
		t.Fatalf("invalid verdict must error")
	}
}
