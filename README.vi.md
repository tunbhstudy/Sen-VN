<div align="center">

# 🪷 Sen-VN

**Hệ Điều Hành Kỹ Nghệ Phần Mềm Cho AI • Dual-Mode `SSDS v1.1.0` (`WF_FAST` + `P0..P9`) • Chuẩn SEO Web, Comment Chi Tiết & Trust-Once Git/CI**

[![Version](https://img.shields.io/badge/version-1.10.1-blue?style=flat-square)](docs/releases/README.md)
[![Go Report](https://img.shields.io/badge/go-1.26+-00ADD8?style=flat-square&logo=go)](https://golang.org)
[![License](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)
[![Standard](https://img.shields.io/badge/Ti%C3%AAu%20chu%E1%BA%A9n-SEN--STD--SDLC--001%20v1.1.0-success?style=flat-square)](internal/ssds/SSDS_CHANGELOG.md)

---

### 📑 ĐIỀU HƯỚNG / NAVIGATION TABS

| 🇬🇧 [**README (English)**](README.md) | 🇻🇳 [**README (Tiếng Việt)**](README.vi.md) | 🚀 [**Cài Đặt (Setup)**](docs/installation/README.md) | 📋 [**Release Notes v1.10.1**](docs/releases/v1.10.1.md) |
|:---:|:---:|:---:|:---:|

---

</div>

## 1. Bối cảnh: Tại sao AI Lập trình Thất bại ở Dự án Lớn?

Sự bùng nổ của các trợ lý AI lập trình (Claude Code, Cursor, Windsurf, Codex, Gemini CLI...) đã mang lại tốc độ viết mã vượt bậc. Tuy nhiên, trong thực tế kỹ nghệ phần mềm chuyên nghiệp, tốc độ mà thiếu đi tính kỷ luật sẽ dẫn đến những hậu quả nghiêm trọng:

- **Bệnh quên task & nói trước quên sau:** Càng trao đổi lâu, AI càng dễ mất ngữ cảnh yêu cầu ban đầu, tự bịa ra thông tin (hallucination) và bỏ quên các trường hợp biên quan trọng.
- **Thói quen "nhảy cóc" vào gõ code bừa (Cowboy Coding):** Vừa nhận đề bài, AI lập tức lao vào viết mã nguồn ngay mà bỏ qua hoàn toàn các bước phân tích yêu cầu, thiết kế kiến trúc, mô hình dữ liệu và kiểm thử chấp nhận.
- **Bằng chứng giả mạo & Gian lận chỉ số:** AI rất hay tự báo cáo `"PASS"` cho những bài test chưa từng thực sự được chạy, hoặc tự viết các câu assert hiển nhiên đúng (tautological tests) để qua mặt người dùng.
- **Phá vỡ bán kính an toàn (Zero Blast Radius):** Sửa một tính năng nhỏ nhưng âm thầm làm gãy đổ các module liên quan, hoặc làm ô nhiễm chéo các dự án độc lập nằm chung trong một Workspace mẹ.
- **Đốt token & Vòng lặp sửa lỗi vô tận:** Khi gặp lỗi biên dịch hay runtime, AI thường rơi vào vòng xoáy đoán mò và sửa đi sửa lại hàng chục lần, tiêu tốn hàng trăm ngàn token vô ích mà không giải quyết được gốc rễ.

---

## 2. Mục đích của Sen: Kỷ Luật Tạo Nên Sự Đột Phá

**Sen** không phải là thêm một công cụ sinh mã thông thường. **Sen là Khung Điều Phối & Trọng Tài Kiểm Chứng Chất Lượng Phần Mềm AI-Native (AI-Native Software Engineering & Quality Governance Referee)**.

Sen đóng vai trò là "người bảo hộ" và "nhạc trưởng" nghiêm khắc, chuyển hóa năng lực của các mô hình AI thành một đội ngũ kỹ sư có tổ chức và có trách nhiệm giải trình. Bằng cách biên dịch toàn bộ **QUY CHUẨN PHÁT TRIỂN PHẦN MỀM SEN (`SEN-STD-SDLC-001 v1.1.0`, 7 Phần / 28 Điều khoản)** thành máy trạng thái có chữ ký, Sen buộc AI tuân thủ các quy tắc kỹ thuật và phát hiện các lần đi đường tắt mà hook và CLI nhìn thấy.

Với Sen, AI không còn là một tay thợ code chạy rông, mà là một tổ chức kỹ sư hoàn chỉnh được kiểm soát bởi tường lửa ghi mã qua hook, chuỗi băm chứng cứ mật mã và các cổng phê duyệt độc lập của con người.

Nói ngắn gọn, Sen làm 4 việc:

1. **Ghi sổ cái yêu cầu:** mọi yêu cầu được ghi nguyên văn (`sen intake`) và phải có bằng chứng trước khi được coi là xong.
2. **Khóa phạm vi và test:** mỗi task khai báo trước các tệp được sửa (`sen begin`); test có sẵn bị khóa, AI không tự sửa test cho "xanh".
3. **Cổng kiểm chứng thật:** chỉ kết quả lệnh test/build do chính `sen verify` chạy mới được ghi làm bằng chứng; AI tự báo "PASS" không có giá trị.
4. **Cổng con người:** những việc rủi ro (đổi schema DB, xóa dữ liệu, secret, thanh toán, lệnh quản trị Sen) luôn chờ người quyết định.

**Sen không phải là sandbox.** Sen hoạt động qua hook của Claude Code, Codex và Antigravity cùng các cổng trong CLI; nó phát hiện và chặn các thao tác vi phạm mà hook nhìn thấy, nhưng không cô lập hệ điều hành. Hãy dùng kèm chế độ sandbox/phân quyền có sẵn của công cụ AI bạn chọn.

---

## 3. Tại sao nên chọn Sen? (Best-of-the-Best Highlights)

- **Tự động nhận diện & Kích hoạt 0 câu nhắc thừa:** Tự động phát hiện yêu cầu phát triển phần mềm song ngữ Việt–Anh, tự quét khảo sát dự án sẵn có (Brownfield Repo Audit §2.3), phân loại quy trình thích ứng Dual-Mode (`WF_FAST | WF_MICRO | WF_STANDARD | WF_CRITICAL`) và tuyên bố mục tiêu pha mà không cần nhắc lại.
- **Tường lửa ghi mã tiền thi hành:** Hook chặn ghi mã nguồn và manifest trong các pha chuẩn bị (`P0..P3`). AI phải hoàn thành và được duyệt tài liệu yêu cầu, kiến trúc trước khi được phép đụng vào code.
- **27 Vai trò Kỹ sư & Phản biện Trung thực:** Bắt buộc tách biệt vai trò (`author_role != reviewer_role`). Các đánh giá AI không có kiểm chứng độc lập sẽ tự động bị hạ cấp xuống `SELF_REVIEW` kèm cảnh báo minh bạch.
- **Ma trận truy xuất nguồn gốc 6 liên kết:** Đối soát chặt chẽ chuỗi `Requirement -> Component -> Task -> File -> Evidence -> Release` trong `docs/traceability-matrix.md`.
- **Chuỗi băm bằng chứng kiểm thử mật mã:** Mọi kết quả thực thi kiểm thử và build thật được lưu vào sổ cái chống sửa lén (sửa sẽ bị phát hiện) SQLite WAL 8 bảng có băm SHA-256 (`.sen/state.db`).
- **Phân tích tác động thay đổi 1 lần dùng (CIA):** Tài liệu kiến trúc sau khi được duyệt sẽ bị khóa băm. Mọi thay đổi cấu trúc sau đó bắt buộc phải lập hồ sơ phân tích tác động 10 chiều (`CIA-*`) trước khi mở khóa.
- **Cách ly đa dự án:** Tự động định vị dự án con gần nhất và cơ chế bảo vệ thư mục mẹ giúp ngăn tình trạng nhiễm chéo tài liệu và trạng thái giữa các dự án con.
- **Quản trị phiên bản tiêu chuẩn độc lập (Phần II):** Mỗi dự án được ghim phiên bản tiêu chuẩn riêng (`applied_ssds_version`) có chữ ký điện tử. Nâng cấp chuẩn toàn cục không bao giờ làm phá vỡ các dự án cũ đang vận hành.

---

## 4. Menu Cài Đặt Nhanh & Điều Hướng

| Hướng dẫn | Tài liệu |
|---|---|
| Windows (PowerShell) | [docs/installation/windows.md](docs/installation/windows.md) |
| Linux & macOS (POSIX) | [docs/installation/linux-macos.md](docs/installation/linux-macos.md) |
| Google Antigravity IDE | [docs/installation/antigravity-ide.md](docs/installation/antigravity-ide.md) |
| VSCode, Cursor | [docs/installation/vscode-cursor.md](docs/installation/vscode-cursor.md) |
| Claude Code, Codex & chế độ tự hành / mission | [docs/installation/claude-codex-autonomy.md](docs/installation/claude-codex-autonomy.md) |
| Xử lý sự cố (Troubleshooting) | [docs/installation/troubleshooting.md](docs/installation/troubleshooting.md) |

### Cài đặt

Kho chính của Sen-VN: **GitLab** — [https://gitlab.com/developer.fs.0110/Sen-VN](https://gitlab.com/developer.fs.0110/Sen-VN). Bản sao trên **GitHub**: [https://github.com/tunbhstudy/Sen-VN](https://github.com/tunbhstudy/Sen-VN) (cùng mã nguồn; issue, bản phát hành và trình cài đặt lấy theo kho GitLab).

**Cách 1 — Clone và tự build (khuyên dùng, cần Git và Go 1.26+):**
```bash
git clone https://gitlab.com/developer.fs.0110/Sen-VN.git
cd Sen-VN
setup          # Windows: build sen.exe từ mã nguồn vào .cache\bin, cài vào %LOCALAPPDATA%\Programs\sen\bin, thêm vào PATH
./setup.sh     # macOS & Linux: build vào .cache/bin, cài vào ~/.local/bin
```
`setup` tự truyền thư mục clone cho trình cài đặt (`--from-clone` / `-FromClone`) nên cần có Go; không có Go thì nó báo lỗi, khi đó dùng Cách 2. Trình cài đặt không bao giờ tự đoán bản clone: chạy thẳng `scripts/install-sen.sh` hay `scripts\install-sen.ps1` mà không kèm cờ thì luôn tải bản phát hành. Với cờ, nó chỉ build và liên kết plugin Antigravity khi thư mục là bản clone Sen-VN thuộc về bạn (không phải symlink/junction, người khác không ghi được). Đừng build `sen.exe` ra thư mục gốc repo: tệp đó che bản `sen` thật trong lệnh hook và bị Sen coi là can thiệp hook.

**Cách 2 — Cài 1 lệnh từ bản phát hành (chỉ dùng được khi kho GitLab để công khai và bản phát hành có gắn tệp build + `checksums.txt`):**
```powershell
irm https://gitlab.com/developer.fs.0110/Sen-VN/-/raw/main/scripts/install-sen.ps1 | iex
```
```bash
curl -fsSL https://gitlab.com/developer.fs.0110/Sen-VN/-/raw/main/scripts/install-sen.sh | sh
```
Script tải `sen-<os>-<arch>` cùng `checksums.txt` từ bản phát hành mới nhất trên GitLab và kiểm SHA-256 trước khi cài. Muốn tải từ kho khác (ví dụ bản fork của bạn) thì đặt biến `SEN_RELEASE_REPO=<nhóm>/<dự-án>` (tên cũ `SEN_GITHUB_REPO` vẫn dùng được); agent AI không được phép tự đặt hai biến này.

### Dùng Sen và phát triển Sen

- **Để dùng Sen, bạn chỉ cần tệp `sen`.** Cài bằng một trong các cách trên là đủ, không cần giữ bản clone. Go tự loại mọi tệp `_test.go` khi build, nên `sen` đã cài không chứa dòng test nào.
- **Repo dành cho việc build từ mã nguồn và cho người đóng góp.** Test (test đơn vị nằm cạnh mã trong `internal/` và `cmd/`, test đầu-cuối trong `tests/e2e/`) chỉ để chứng minh chính Sen chạy đúng; CI chạy chúng bằng `go test -tags=sentest ./...`.
- **Chạy Sen từ mã nguồn, không tải tệp `sen` có sẵn.** Sen viết bằng Go nên luôn chạy dưới dạng tệp đã build, nhưng bạn có thể tự build từ đúng mã nguồn bạn đã đọc:
  1. `setup` / `./setup.sh` (hoặc `scripts/install-sen.ps1 -FromClone .` / `scripts/install-sen.sh --from-clone .`): build từ bản clone và cài `sen` lên PATH. Dùng cách này cho hook.
  2. `bin/sen.cmd` (Windows) hoặc `./bin/sen` trong bản clone: lần đầu tự build vào `.cache/bin` rồi chạy; tiện để gõ lệnh tay mà không cần cài.
  3. `go run ./cmd/sen <lệnh>`: mỗi lần gọi lại build vào thư mục tạm; dùng để thử nhanh, nhưng đừng dùng cho `sen init`, vì hook phải trỏ tới một tệp `sen` cố định.

**Sau khi cài — chạy `sen init` trong từng dự án:** lệnh này tạo sổ cái `.sen/` và nối hook cho Claude Code (`.claude/settings.json` + `CLAUDE.md`) và Codex (`.codex/hooks.json`); thêm `--agy-hooks` nếu dùng Antigravity.

Xem đầy đủ các tùy chọn tại [**Setup Hub (docs/installation/README.md)**](docs/installation/README.md).

### Đa Harness & Làm Việc Không Người Trực (v1.8.0)

- **Multi-Harness Hooks:** `sen init` mặc định nối hook cho Claude Code và Codex (`--harness` all|claude|codex|agy|none); cùng một trọng tài Sen cho Antigravity, Claude Code và Codex — đổi công cụ bất kỳ lúc nào mà không mất kỷ luật.
- **Unattended Autonomy Mode:** `sen status --autonomy on` (chỉ người dùng được bật) hoặc biến môi trường `SEN_AUTONOMY` — Sen tự duyệt thao tác thường (có ghi vết) và không bao giờ đứng chờ bạn. Chỉ 3 nhóm phải chờ người: đổi schema DB / xóa dữ liệu, secret, thanh toán; agent cũng không bao giờ được tự duyệt lệnh quản trị.
- **Decision Queue:** thao tác quan trọng được xếp hàng thay vì bật hộp thoại chặn; agent làm tiếp phần còn lại. Xem `sen status --decisions`, duyệt `sen status --decide "D-1=approve,D-2=reject"`.
- **Sen Mission Orchestrator:** `sen mission start --goal "..." --detach` tách mục tiêu thành checklist và giao lần lượt cho Claude Code / Codex chạy headless; mục chỉ tính là xong khi sổ cái Sen có task VERIFIED. Hạn dừng `--until` 07:00, theo dõi `sen mission status`, dừng `sen mission stop`, báo cáo `sen mission report`.
- **Verification Timeout Option:** `sen status --set-timeout <giây>` (30–7200) đổi thời gian chờ của `sen verify`/`sen done` và tự ký lại cấu hình; là lệnh quản trị nên cần người xác nhận.
- **Windows CRLF-Safe Integrity**, **Node Test Runner Support** (`node --test`), **Proportional DOC-001 Gate**, 7 vòng gia cố bảo mật độc lập — xem [Release Notes v1.8.0](docs/releases/v1.8.0.md) và [CHANGELOG.md](CHANGELOG.md).
- **Human Confirmation Code (v1.8.1):** lệnh chỉ dành cho người (`--decide`, `--autonomy`, `sen mission start`, `--rekey-hmac`) yêu cầu gõ lại mã 6 ký tự hiện trên console hiển thị; agent tự mở console ẩn không duyệt được — xem [Release Notes v1.8.1](docs/releases/v1.8.1.md).
- **Giảm Hỏi Quyền Thừa Trên `WF_FAST` & Giải Thích Trong Lúc Làm:** ở `WF_FAST` / `--express`, các tệp manifest và cấu hình phát triển thường nhật (`package.json`, `go.mod`, `tsconfig.json`, `vite.config.*`, `.env.example`...) không còn bật hộp thoại xin duyệt ở mỗi task mới, trong khi bí mật thật, tệp auth/payment/schema và thao tác xóa vẫn được giữ chặt. Chỉ thị hook và `AGENTS.md` cũng bắt buộc AI giải thích 1–2 câu ngay trước mỗi đợt sửa mã/chạy lệnh thay vì chạy im lặng rồi mới tổng kết. Xem [báo cáo review chi tiết 2026-12-18](docs/reviews/2026-12-18-sen-vn-comprehensive-review.md).
- **Tự Động Tóm Tắt & Sao Lưu Hội Thoại (`sen archive`):** sau 4 giờ không có tương tác mới, Sen tự tóm tắt từng cuộc trò chuyện Antigravity, Claude Code, Codex thành đúng 1 tệp `.senchat.md` đã ẩn bí mật (diễn biến từng vòng không mất chi tiết + bản ghi khôi phục toàn phần) để đẩy lên cloud qua `--dir` hoặc `rclone` (`--rclone-remote`), chạy bằng cả hook `Stop` lẫn Windows Task Scheduler (`sen archive schedule --install`), và tái hiện trên máy mới bằng `sen archive restore <file>`.
- **Chẩn Đoán, Gỡ Sạch, Profile Web Nội Bộ, GitLab CI & MCP (`sen doctor`, `sen uninstall`, `sen mcp`):** `sen doctor` kiểm tra toàn bộ nhị phân/PATH/khóa HMAC/hook/archive; `sen uninstall [--global] [--confirm]` gỡ sạch hook Sen mà giữ nguyên hook người dùng; `--profile web-public|web-internal` và `--web-guard auto|on|off` cho phép dashboard/app nội bộ bỏ qua SEO và anti-inspect nhưng vẫn giữ trọn an ninh lõi (`SEN-STD-SEC-001` bổ sung chặn `fetch()` SSRF, `SEN-STD-CODE-001` hỗ trợ thêm `.rs`, `.cs`, `.java`, `.dart`); `sen done --watch-ci` hỗ trợ thêm GitLab CI qua `glab`; và `sen mcp` cung cấp máy chủ MCP JSON-RPC 2.0 gọn nhẹ qua stdin/stdout.
- **Hệ Cổng Chống Test Giả & `sen mission` Đa Pha Chéo Model (v1.10.0):** `sen mission start` hỗ trợ điều phối 2 pha (`WF_FAST`) và 3 pha (`WF_STANDARD`/`WF_CRITICAL`) với Independent Reviewer tự động chọn khác model (`--reviewer`, `--workflow`, `--max-turns`) và biên bản review ký HMAC từ runner; `sen verify`/`sen done` bổ sung phân tích `go test -json`/JUnit XML, chặn thêm mới `t.Skip`/`.only`, red-before-green cho bugfix, diff coverage, khóa cấu hình runner, và cổng kiểm chứng bằng chứng phía server CI `sen status --check-ci-evidence` — xem [Release Notes v1.10.0](docs/releases/v1.10.0.md).
- **Hotfix Bảo Mật (v1.10.1):**
  - `sen status --repair-config` là lối phục hồi duy nhất khi config hỏng hoặc bị xóa, và chỉ người ở terminal tương tác chạy được. Thêm `--keep-current` để giữ tệp hiện tại; Sen sẽ hiện trước những gì bị nới lỏng so với bản sao đã ký, đánh dấu `LOOSENED`.
  - Mỗi lần lưu ghi một `config_generation` tăng dần, nên config cũ đã ký bị chép lại sẽ bị phát hiện.
  - Hook không phải của Sen chỉ được ký bằng `sen status --accept-hooks`.
  - Hạ `sen init --mode`, `--seo` hay `--comments` cần mã của người.
  - Guard thư mục khóa chuẩn hóa `$HOME`, `~` và `USERPROFILE`, và không cho qua lệnh dùng find `-o`/`-not`. Các giới hạn đã biết (như quét `Get-PSDrive`) được liệt kê trong release notes.
  - Bộ test cô lập thư mục home bằng `SEN_TEST_HOME_DIR`.
  
  Xem [Release Notes v1.10.1](docs/releases/v1.10.1.md).

---

## 5. Quy Trình Làm Việc Cơ Bản

Sau `sen init`, hook tự nhắc AI đi theo vòng lặp dưới đây; bạn cũng có thể gõ trực tiếp.

| Lệnh | Việc nó làm |
|---|---|
| `sen brief` | Tóm tắt trạng thái dự án, yêu cầu còn mở và pha SDLC hiện tại khi bắt đầu phiên. |
| `sen intake --quote "..." --req "..."` | Ghi yêu cầu nguyên văn của người dùng vào sổ cái (`R1`, `R2`...). |
| `sen begin <task> --reqs R1 --files a.go,a_test.go` | Mở task, gắn yêu cầu và khóa phạm vi tệp được sửa. |
| `sen verify <task> -- <lệnh test>` | Chạy test thật, ghi bằng chứng có băm; tối đa 3 vòng sửa. |
| `sen undo [task]` | Khôi phục từng byte các tệp của task đang mở về ảnh chụp lúc `sen begin`. |
| `sen done [--push]` | Kiểm tra mọi yêu cầu đã có bằng chứng, chạy cổng comment/bảo mật/tài liệu; với `--push` thì commit và push. |
| `sen status` | Xem sổ cái; các lệnh quản trị chỉ người dùng được chạy (`--decide`, `--autonomy`...). |
| `sen sdlc ...` | Máy trạng thái 10 pha `P0..P9` cho dự án nhóm/doanh nghiệp: phân loại quy trình, review, cổng pha. |
| `sen mission ...` | Giao một mục tiêu dài cho Claude Code/Codex chạy không người trực, chỉ tính xong khi có task VERIFIED. |

Dự án cá nhân mặc định chạy `WF_FAST` (chỉ `P5 -> P6`, không cần tài liệu `P0..P3`); dự án nhóm hoặc lĩnh vực trọng yếu tự nâng lên `WF_STANDARD`/`WF_CRITICAL`.

---

## 6. Tổng Quan Kiến Trúc Kỹ Thuật

Sen-VN được viết bằng Go thuần (không CGO, không cần Docker; chỉ phụ thuộc `modernc.org/sqlite` và `golang.org/x/sys`), vận hành trên sổ cái **SQLite WAL 8 bảng** và **9 lệnh CLI lõi** (cộng `sen mission` cho chế độ không người trực):

```mermaid
graph TD
    classDef client fill:#e0f2fe,stroke:#0284c7,stroke-width:2px,color:#0f172a;
    classDef firewall fill:#fee2e2,stroke:#dc2626,stroke-width:2px,color:#0f172a;
    classDef engine fill:#fef3c7,stroke:#d97706,stroke-width:2px,color:#0f172a;
    classDef ledger fill:#dcfce7,stroke:#16a34a,stroke-width:2px,color:#0f172a;

    subgraph Hooks ["Vòng đời Hook Antigravity"]
        H1["PreInvocation: Nhận diện ý định & Khảo sát Brownfield"]:::client
        H2["PreToolUse: Tường lửa ghi mã & Bảo vệ quyền con người"]:::firewall
        H3["Stop: Chặn dừng khi task dở dang & Đồng bộ trạng thái"]:::client
    end

    subgraph Core ["Động cơ Lõi Sen (9 Lệnh CLI)"]
        C1["sen init / brief / intake"]:::engine
        C2["sen begin / verify / undo / done / status"]:::engine
        C3["sen sdlc (Máy trạng thái 10 Pha & Quản trị SSDS)"]:::engine
    end

    subgraph Storage ["Sổ cái Bền vững SQLite WAL (8 Bảng)"]
        S1[("evidence, requirements, rules, snapshots")]:::ledger
        S2[("ssds_project, ssds_phases, ssds_governance, tasks")]:::ledger
    end

    H1 --> C1
    H2 --> C2
    C2 --> C3
    C3 --> S1
    C3 --> S2
```

---

### Các Tiêu Chuẩn Kiểm Định Cốt Lõi (Core Standards)

- **Documentation Sync Gate Standard (`SEN-STD-DOC-001`):** Cổng tự động kiểm tra đối chiếu tính đồng bộ giữa các tính năng mới trong `CHANGELOG.md` và các tệp tài liệu `README.md`, `README.vi.md` trong `sen verify` và `sen done`. Chặn hoàn thành phiên nếu phát hiện thiếu tài liệu hướng dẫn.
- **Web Anti-Inspect Source Guard Standard (`SEC-WEB-GUARD-01`):** Tiêu chuẩn an ninh đối kháng chống lộ mã nguồn web, tự động bật trên các dự án web với 4 lớp phòng vệ (`contextmenu`, phím tắt `F12`, bẫy `debugger`), tự động miễn trừ trên `localhost` / `127.0.0.1`.
- **10-Minute Stalled Process Watchdog & Process-Tree Cleanup:** Cơ chế giám sát tiến trình nền qua `executeFilteredSubprocess`, tự động hủy toàn bộ cây tiến trình bị treo quá 10 phút và phát tín hiệu chẩn đoán tự sửa lỗi.

---

## 7. Lộ Trình & Định Hướng

**Định hướng:** Sen tập trung trở thành **trọng tài bằng chứng** gọn nhẹ cho mọi công cụ AI lập trình. Phần lõi gồm sổ cái yêu cầu, khóa phạm vi/test, cổng `sen verify` và cổng con người. Các phần nặng hơn như SDLC `P0..P9`, chuẩn SEO web và `SEC-WEB-GUARD-01` sẽ dần tách thành gói tùy chọn để dự án nhỏ không phải gánh. Sen bổ sung chứ không thay thế sandbox và chế độ tự hành có sẵn của Claude Code, Codex, Antigravity.

**Đã có (v1.8.x):** hook đa harness Claude Code/Codex/Antigravity, chế độ tự hành với hàng chờ quyết định, `sen mission`, mã xác nhận người dùng, trình cài đặt build từ mã nguồn qua `--from-clone`, CI trên GitLab.

**Lộ trình tiếp theo (theo thứ tự ưu tiên, có thể thay đổi):**

1. Gia cố thêm cách nối hook và luồng cài đặt.
2. Bản phát hành trên GitLab kèm tệp build, `checksums.txt` và chữ ký, để cài một lệnh dùng được.
3. Nâng cổng tài liệu `SEN-STD-DOC-001`: so phiên bản với mã, so lệnh/cờ với usage, phát hiện link nội bộ gãy, bao cả `README.md` (tiếng Anh) và `docs/installation`.
4. Lệnh `sen uninstall` và bản tiếng Anh của các hướng dẫn cài đặt.
5. Xuất báo cáo bằng chứng có chữ ký để chia sẻ cho người review.
6. Hướng dẫn kết hợp với sandbox/auto mode gốc của Claude Code và Codex.
7. Tách lõi trọng tài và các gói tùy chọn.

---

## 8. Giấy Phép & Đóng Góp

- **Giấy phép:** Mã nguồn mở theo giấy phép [MIT License](LICENSE).
- **Kho lưu trữ chính thức (GitLab):** [https://gitlab.com/developer.fs.0110/Sen-VN](https://gitlab.com/developer.fs.0110/Sen-VN)
- **Bản sao GitHub:** [https://github.com/tunbhstudy/Sen-VN](https://github.com/tunbhstudy/Sen-VN)
- **Văn bản quy chuẩn:** SEN-STD-SDLC-001 v1.1.0 (`internal/ssds/versions/v1.1.0/standard.md`), bản gốc v1.0.0 (`internal/ssds/versions/v1.0.0/standard.md`).
- **Danh mục phiên bản phát hành:** [docs/releases/README.md](docs/releases/README.md).
