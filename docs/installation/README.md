# 🚀 Hướng Dẫn Cài Đặt Sen-VN (Setup Hub)

<div align="center">

| 🇻🇳 [**README (Tiếng Việt)**](../../README.md) | 🚀 [**Cài Đặt (Setup)**](README.md) | 🇬🇧 [**English Documentation**](../../README.en.md) | 📋 [**Release Notes v1.8.1**](../releases/v1.8.1.md) |
|:---:|:---:|:---:|:---:|

</div>

---

## 1. Cài đặt

Kho chính của Sen-VN là **GitLab**: [https://gitlab.com/developer.fs.0110/Sen-VN](https://gitlab.com/developer.fs.0110/Sen-VN).

### Cách 1 — Clone và tự build (khuyên dùng, cần Git và Go 1.26+):
```bash
git clone https://gitlab.com/developer.fs.0110/Sen-VN.git
cd Sen-VN
setup          # Windows: build vào .cache\bin rồi cài vào %LOCALAPPDATA%\Programs\sen\bin
./setup.sh     # macOS & Linux: build vào .cache/bin rồi cài vào ~/.local/bin
```
`setup` truyền thư mục clone cho trình cài đặt qua `--from-clone` / `-FromClone`; chỉ khi có cờ này trình cài đặt mới build từ mã nguồn và liên kết plugin Antigravity, sau khi kiểm thư mục là bản clone Sen-VN thuộc về bạn. Chạy thẳng `scripts/install-sen.*` không kèm cờ thì luôn tải bản phát hành kèm kiểm SHA-256.

### Cách 2 — Cài 1 lệnh từ bản phát hành
Chỉ dùng được khi kho GitLab để công khai và bản phát hành mới nhất có gắn tệp `sen-<os>-<arch>` cùng `checksums.txt`.
```powershell
irm https://gitlab.com/developer.fs.0110/Sen-VN/-/raw/main/scripts/install-sen.ps1 | iex
```
```bash
curl -fsSL https://gitlab.com/developer.fs.0110/Sen-VN/-/raw/main/scripts/install-sen.sh | sh
```

### Plugin Google Antigravity IDE bản địa:
```bash
git clone https://gitlab.com/developer.fs.0110/Sen-VN.git .agents/plugins/sen-vn
```

### Bước bắt buộc sau khi cài: `sen init` trong từng dự án
```bash
cd <thư-mục-dự-án>
sen init                 # tạo .sen/, nối hook Claude Code (.claude/settings.json + CLAUDE.md) và Codex (.codex/hooks.json)
sen init --agy-hooks     # thêm hook Antigravity (.agents/hooks.json) nếu dùng Antigravity
```
Chưa chạy `sen init` thì Claude Code/Codex chưa gọi Sen, còn `sen verify`/`sen done` sẽ báo workspace chưa khởi tạo.

---

## 2. Hướng Dẫn Chi Tiết Theo Từng Môi Trường

Chọn tài liệu tương ứng với môi trường làm việc của bạn để xem đầy đủ các tùy chọn nâng cao và cách cấu hình tối ưu:

| Môi trường | Mô tả tài liệu chi tiết | Liên kết |
|---|---|:---:|
| **Windows** | Cài đặt PowerShell, quản lý User PATH, kiểm tra băm SHA-256, chạy không cần quyền Quản trị viên. | [**Xem chi tiết**](windows.md) |
| **Linux & macOS** | Cài đặt POSIX bash/zsh, hỗ trợ Apple Silicon `arm64` (M1/M2/M3/M4) và Linux `x86_64`, cấu hình shell PATH. | [**Xem chi tiết**](linux-macos.md) |
| **Antigravity IDE** | Cài đặt plugin bản địa, giải thích chi tiết cơ chế vận hành của 4 hooks: `SessionStart`, `PreInvocation`, `PreToolUse`, `Stop`. | [**Xem chi tiết**](antigravity-ide.md) |
| **VSCode, Cursor & Claude** | Hướng dẫn sử dụng Smart Zero-Build Wrappers (`bin/sen.cmd`, `bin/sen`), tạo task `.vscode/tasks.json` và tích hợp vào Cursor, Windsurf, Claude Code. | [**Xem chi tiết**](vscode-cursor.md) |
| **Claude Code & Codex (tự hành, mission)** | Nối hook Sen cho Claude Code / Codex bằng `sen init`, bật chế độ tự hành không người trực, hàng đợi quyết định quan trọng và `sen mission` giao việc dài cho agent headless. | [**Xem chi tiết**](claude-codex-autonomy.md) |
| **Xử lý sự cố (Troubleshooting)** | Sổ tay giải quyết lỗi `ExecutionPolicy`, lỗi refresh biến môi trường `PATH`, sửa lỗi escape dấu ngoặc kép, và quy trình gỡ bỏ an toàn. | [**Xem chi tiết**](troubleshooting.md) |

---

## 3. Kiểm tra cài đặt thành công

Sau khi cài đặt, mở cửa sổ dòng lệnh mới và chạy:

```bash
sen sdlc version
```

Kết quả hiển thị:
```text
Sen-VN: v1.8.1 | Pinned SSDS Version: uninitialized | Bundled/Available: [1.0.0 1.1.0]
```

