# Hướng dẫn cài đặt Sen trên Linux & macOS

Tài liệu hướng dẫn chi tiết cách cài đặt `sen` trên hệ điều hành Linux và macOS mà **không cần quyền root (`sudo`)**.

---

## 1. Cài đặt

Kho chính của Sen-VN là **GitLab**: [https://gitlab.com/developer.fs.0110/Sen-VN](https://gitlab.com/developer.fs.0110/Sen-VN).

### Cách 1 — Clone và tự build (khuyên dùng, cần Git và Go 1.26+)
```bash
git clone https://gitlab.com/developer.fs.0110/Sen-VN.git
cd Sen-VN
./setup.sh
```

### Cách 2 — Cài 1 lệnh từ bản phát hành
Chỉ dùng được khi kho GitLab để công khai và bản phát hành mới nhất có gắn `sen-<os>-<arch>` cùng `checksums.txt`:
```bash
curl -fsSL https://gitlab.com/developer.fs.0110/Sen-VN/-/raw/main/scripts/install-sen.sh | sh
```

### Script `install-sen.sh` tự động thực hiện:
1. Với `--from-clone <thư mục>` (`setup.sh` tự truyền thư mục clone): phân giải đường dẫn thật, kiểm thư mục là bản clone Sen-VN (`go.mod` đúng module, có `cmd/sen`), thuộc về bạn, không phải symlink và không ai cũng ghi được, rồi biên dịch `sen` bằng Go vào `<clone>/.cache/bin/sen` (không bao giờ đặt ở gốc repo). Không có Go thì dừng và báo lỗi.
2. Không có `--from-clone` (ví dụ `curl | sh`, hoặc `--update`): nhận diện hệ điều hành (`Linux` / `Darwin`) và CPU (`x86_64` / `arm64`, gồm Apple Silicon), tải bản phát hành mới nhất từ GitLab qua HTTPS và đối chứng mã băm **SHA-256** với `checksums.txt`. Script không bao giờ tự đoán bản clone từ `$0` hay thư mục hiện tại.
3. Đặt tệp nhị phân vào `$HOME/.local/bin/sen` và cấp quyền thực thi (`chmod +x`).
4. Hướng dẫn cập nhật `PATH` vào `~/.bashrc` hoặc `~/.zshrc` nếu chưa có.
5. Tự động hợp nhất các vòng đời hook vào `~/.gemini/config/hooks.json` nếu có cài đặt Antigravity.
6. Chỉ khi dùng `--from-clone`: liên kết bản clone thành plugin Antigravity toàn cục (`~/.gemini/config/plugins/sen-vn`). Liên kết cũ trỏ sang thư mục khác sẽ được thay (có cảnh báo); một thư mục thật ở đó thì giữ nguyên.

---

## 2. Thiết lập PATH (Nếu cần)

Nếu lệnh `sen` chưa nhận diện ngay sau khi cài, hãy thêm dòng sau vào tệp cấu hình shell của bạn (`~/.bashrc` hoặc `~/.zshrc`):

```bash
export PATH="$HOME/.local/bin:$PATH"
```

Sau đó áp dụng ngay:
```bash
source ~/.bashrc  # hoặc source ~/.zshrc
sen sdlc version
```

### Bước bắt buộc sau khi cài
Chạy `sen init` trong **từng dự án** để tạo `.sen/` và nối hook cho Claude Code (`.claude/settings.json` + `CLAUDE.md`) và Codex (`.codex/hooks.json`). Thêm `--agy-hooks` nếu dùng Antigravity.

---

## 3. Các tùy chọn cài đặt nâng cao

Chạy trong thư mục clone; `--from-clone .` để build từ chính bản clone này, bỏ cờ đi thì script tải bản phát hành.
```bash
# Bỏ qua đăng ký Antigravity hooks
./scripts/install-sen.sh --from-clone . --no-hooks

# Cài đặt và khởi tạo ngay thư mục làm việc kèm gói mở rộng
./scripts/install-sen.sh --from-clone . --workspace /path/to/project --packs media-video,workflow-diagram

# Cập nhật lên bản mới nhất
./scripts/install-sen.sh --update
```

---

## 4. Biên dịch từ mã nguồn

Yêu cầu **Go 1.26+**. Build vào `.cache/bin` (đã được gitignore), **không** build ra gốc repo: tệp `sen` ở gốc repo che bản `sen` thật trong lệnh hook và bị Sen coi là can thiệp hook.
```bash
git clone https://gitlab.com/developer.fs.0110/Sen-VN.git
cd Sen-VN
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o .cache/bin/sen ./cmd/sen
./scripts/install-sen.sh --source .cache/bin/sen
```

