<div align="center">

# 🪷 Sen-VN

**Hệ Điều Hành Kỹ Nghệ Phần Mềm Cho AI • Dual-Mode `SSDS v1.1.0` (`WF_FAST` + `P0..P9`) • Chuẩn SEO Web, Comment Chi Tiết & Trust-Once Git/CI**

[![Version](https://img.shields.io/badge/version-1.8.1-blue?style=flat-square)](docs/releases/README.md)
[![Go Report](https://img.shields.io/badge/go-1.26+-00ADD8?style=flat-square&logo=go)](https://golang.org)
[![License](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)
[![Standard](https://img.shields.io/badge/Ti%C3%AAu%20chu%E1%BA%A9n-SEN--STD--SDLC--001%20v1.1.0-success?style=flat-square)](internal/ssds/SSDS_CHANGELOG.md)

---

### 📑 ĐIỀU HƯỚNG / NAVIGATION TABS

| 🇻🇳 [**README (Tiếng Việt)**](README.md) | 🚀 [**Cài Đặt (Setup)**](docs/installation/README.md) | 🇬🇧 [**English Documentation**](README.en.md) | 📋 [**Release Notes v1.8.1**](docs/releases/v1.8.1.md) |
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

Sen đóng vai trò là "người bảo hộ" và "nhạc trưởng" nghiêm khắc, chuyển hóa năng lực của các mô hình AI thành một đội ngũ kỹ sư có tổ chức và có trách nhiệm giải trình. Bằng cách biên dịch toàn bộ **QUY CHUẨN PHÁT TRIỂN PHẦN MỀM SEN (`SEN-STD-SDLC-001 v1.1.0`, 7 Phần / 28 Điều khoản)** thành máy trạng thái vật lý, Sen đảm bảo AI phải tuân thủ nghiêm ngặt các quy tắc kỹ thuật mà không thể đi đường tắt.

Với Sen, AI không còn là một tay thợ code chạy rông, mà là một tổ chức kỹ sư hoàn chỉnh được kiểm soát bởi tường lửa ghi mã vật lý, chuỗi băm chứng cứ mật mã và các cổng phê duyệt độc lập của con người.

---

## 3. Tại sao nên chọn Sen? (Best-of-the-Best Highlights)

- **Tự động nhận diện & Kích hoạt 0 câu nhắc thừa:** Tự động phát hiện yêu cầu phát triển phần mềm song ngữ Việt–Anh, tự quét khảo sát dự án sẵn có (Brownfield Repo Audit §2.3), phân loại quy trình thích ứng Dual-Mode (`WF_FAST | WF_MICRO | WF_STANDARD | WF_CRITICAL`) và tuyên bố mục tiêu pha mà không cần nhắc lại.
- **Tường lửa ghi mã tiền thi hành:** Khóa cứng quyền ghi mã nguồn và manifest trong các pha chuẩn bị (`P0..P3`). AI bắt buộc phải hoàn thành và được duyệt tài liệu yêu cầu, kiến trúc trước khi được phép đụng vào code.
- **27 Vai trò Kỹ sư & Phản biện Trung thực:** Bắt buộc tách biệt vai trò (`author_role != reviewer_role`). Các đánh giá AI không có kiểm chứng độc lập sẽ tự động bị hạ cấp xuống `SELF_REVIEW` kèm cảnh báo minh bạch.
- **Ma trận truy xuất nguồn gốc 6 liên kết:** Đối soát chặt chẽ chuỗi `Requirement -> Component -> Task -> File -> Evidence -> Release` trong `docs/traceability-matrix.md`.
- **Chuỗi băm bằng chứng kiểm thử mật mã:** Mọi kết quả thực thi kiểm thử và build thật được lưu trữ bất biến vào sổ cái SQLite WAL 8 bảng có băm SHA-256 (`.sen/state.db`).
- **Phân tích tác động thay đổi 1 lần dùng (CIA):** Tài liệu kiến trúc sau khi được duyệt sẽ bị khóa băm. Mọi thay đổi cấu trúc sau đó bắt buộc phải lập hồ sơ phân tích tác động 10 chiều (`CIA-*`) trước khi mở khóa.
- **Cách ly tuyệt đối đa dự án:** Tự động định vị dự án con gần nhất và cơ chế bảo vệ thư mục mẹ giúp ngăn chặn 100% tình trạng nhiễm chéo tài liệu và trạng thái giữa các dự án con.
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

Kho chính của Sen-VN: **GitLab** — [https://gitlab.com/developer.fs.0110/Sen-VN](https://gitlab.com/developer.fs.0110/Sen-VN).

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

---

## 5. Tổng Quan Kiến Trúc Kỹ Thuật

Sen-VN được viết bằng Go thuần túy (không CGO, không phụ thuộc thư viện ngoài, không cần Docker), vận hành trên sổ cái **SQLite WAL 8 bảng** và bề mặt **9 lệnh CLI chuẩn mực**:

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

## 6. Giấy Phép & Đóng Góp

- **Giấy phép:** Mã nguồn mở theo giấy phép [MIT License](LICENSE).
- **Kho lưu trữ chính thức (GitLab):** [https://gitlab.com/developer.fs.0110/Sen-VN](https://gitlab.com/developer.fs.0110/Sen-VN)
- **Văn bản quy chuẩn gốc:** SEN-STD-SDLC-001 v1.0.0 (`internal/ssds/versions/v1.0.0/standard.md`).
- **Danh mục phiên bản phát hành:** [docs/releases/README.md](docs/releases/README.md).
