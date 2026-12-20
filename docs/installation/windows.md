# Hướng dẫn cài đặt Sen trên Windows (PowerShell)

Tài liệu hướng dẫn chi tiết cách cài đặt, cấu hình và nâng cấp `sen.exe` trên hệ điều hành Windows mà **không cần quyền Quản trị viên (No Administrator / UAC)**.

---

## 1. Cài đặt

Kho chính của Sen-VN là **GitLab**: [https://gitlab.com/developer.fs.0110/Sen-VN](https://gitlab.com/developer.fs.0110/Sen-VN).

### Cách 1 — Clone và tự build (khuyên dùng, cần Git và Go 1.26+)
```powershell
git clone https://gitlab.com/developer.fs.0110/Sen-VN.git
cd Sen-VN
setup
```

### Cách 2 — Cài 1 lệnh từ bản phát hành
Chỉ dùng được khi kho GitLab để công khai và bản phát hành mới nhất có gắn `sen-windows-<arch>.exe` cùng `checksums.txt`:
```powershell
irm https://gitlab.com/developer.fs.0110/Sen-VN/-/raw/main/scripts/install-sen.ps1 | iex
```

### Script `install-sen.ps1` tự động thực hiện:
1. Với `-FromClone <thư mục>` (`setup` tự truyền thư mục clone): kiểm thư mục là bản clone Sen-VN (`go.mod` đúng module, có `cmd\sen`), không phải junction/symlink và thuộc về bạn, rồi biên dịch `sen.exe` bằng Go vào `<clone>\.cache\bin\sen.exe` (không bao giờ đặt ở gốc repo). Không có Go thì dừng và báo lỗi.
2. Không có `-FromClone` (ví dụ `irm | iex`, hoặc `-Update`): nhận diện CPU (`amd64`/`arm64`), tải `sen-windows-<arch>.exe` và `checksums.txt` từ bản phát hành mới nhất trên GitLab qua HTTPS, và từ chối nếu mã băm **SHA-256** sai lệch. Script không bao giờ tự đoán bản clone từ vị trí của chính nó.
3. Lưu tệp thực thi vào `%LOCALAPPDATA%\Programs\sen\bin\sen.exe` và thêm thư mục đó vào **User PATH** (không đụng System PATH).
4. Hợp nhất Antigravity Lifecycle Hooks (`sen-vn`) vào `~/.gemini/config/hooks.json` (giữ nguyên hook khác của bạn; tắt bằng `-ConfigureHooks $false`).
5. Chỉ khi dùng `-FromClone`: liên kết bản clone thành plugin Antigravity toàn cục (`~/.gemini/config/plugins/sen-vn`). Liên kết cũ trỏ sang thư mục khác sẽ được thay (có cảnh báo); một thư mục thật ở đó thì giữ nguyên.

### Bước bắt buộc sau khi cài
Chạy `sen init` trong **từng dự án** để tạo `.sen/` và nối hook cho Claude Code (`.claude/settings.json` + `CLAUDE.md`) và Codex (`.codex/hooks.json`). Thêm `--agy-hooks` nếu dùng Antigravity.

Trên Windows, `sen init` ghi vào hook đường dẫn tuyệt đối của chính tệp `sen` bạn dùng để chạy lệnh (dùng `/` và tên ngắn 8.3 khi có khoảng trắng, để chạy được trong `cmd.exe`, PowerShell và Git Bash), chứ không ghi `sen` trần. Lý do: `cmd.exe` tìm trong thư mục hiện tại trước PATH, nên một `sen.exe`/`sen.cmd` lạ ở gốc repo có thể chạy thay `sen` thật. Hãy chạy `sen init` bằng `sen` đã cài, không dùng `go run` hay bản build tạm. Với các bản đó, `sen init` sẽ cảnh báo và ghi `sen` trần. Đường dẫn này được lưu trong trạng thái dự án kèm chữ ký HMAC. Chỉ khi `sen init` chạy trong console tương tác (không chuyển hướng stdin, không trong `sen mission`) thì nó mới được chọn hoặc đổi. Đây là cùng cách kiểm tra Sen dùng khi xóa nhật ký can thiệp hook: tín hiệu mạnh nhưng không tuyệt đối, vì agent tự mở được console ẩn vẫn có thể vượt qua. Với đường dẫn tuyệt đối, Sen chỉ coi hook là hợp lệ khi trỏ tới đúng đường dẫn đã lưu, hoặc nằm trong thư mục cần quyền quản trị như Program Files; `sen` trần vẫn được chấp nhận. Thư mục cài mặc định `%LOCALAPPDATA%\Programs\sen\bin` thì mọi tiến trình chạy dưới tài khoản của bạn đều ghi được, nên agent vẫn có thể thay chính tệp `sen.exe` ở đó. Nếu cần chặn cả trường hợp này, hãy cài `sen` vào Program Files. Nếu bạn chuyển `sen` sang thư mục khác hoặc cài lại ở chỗ khác, hãy tự chạy lại `sen init`. Nếu agent chạy `sen init` khi chưa có đường dẫn lưu, hook sẽ dùng `sen` trần kèm cảnh báo.

---

## 2. Kiểm tra cài đặt thành công

Đóng và mở lại một cửa sổ PowerShell mới (hoặc gõ `$env:Path = [System.Environment]::GetEnvironmentVariable("Path","User") + ";" + [System.Environment]::GetEnvironmentVariable("Path","Machine")`), sau đó kiểm tra:

```powershell
sen sdlc version
```

Kết quả hiển thị tương tự:
```text
Sen-VN: v1.10.0 | Pinned SSDS Version: uninitialized | Bundled/Available: [1.0.0 1.1.0]
```

---

## 3. Các tùy chọn cài đặt nâng cao

Nếu bạn tải mã nguồn repo về máy và muốn chạy cục bộ (chạy trong thư mục clone; `-FromClone .` để build từ chính bản clone này, bỏ cờ đi thì script tải bản phát hành):

### a. Bỏ qua cấu hình Antigravity Hooks
Nếu bạn chỉ muốn dùng `sen` CLI độc lập mà không dùng Antigravity IDE:
```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install-sen.ps1 -FromClone . -ConfigureHooks:$false
```

### b. Khởi tạo ngay Không gian làm việc kèm Gói kỹ năng
Khởi tạo ngay dự án hiện tại với các gói kỹ năng mở rộng (ví dụ dựng video, vẽ biểu đồ):
```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install-sen.ps1 -FromClone . -Workspace . -Packs media-video,workflow-diagram
```

### c. Cập nhật lên bản mới nhất
```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install-sen.ps1 -Update
```

---

## 4. Biên dịch từ mã nguồn (Dành cho nhà phát triển)

Yêu cầu máy có cài **Go 1.26+**. Build vào `.cache\bin` (thư mục này đã được gitignore), **không** build ra gốc repo: `sen.exe` ở gốc repo che bản `sen` thật trong lệnh hook và bị Sen coi là can thiệp hook.
```powershell
git clone https://gitlab.com/developer.fs.0110/Sen-VN.git
cd Sen-VN
$env:CGO_ENABLED = "0"
go build -trimpath -ldflags="-s -w" -o .cache\bin\sen.exe ./cmd/sen
powershell -ExecutionPolicy Bypass -File .\scripts\install-sen.ps1 -BinarySource .\.cache\bin\sen.exe
```

---

## 5. Lưu ý khi gọi `bin\sen.cmd` từ PowerShell

Wrapper `bin\sen.cmd` chạy qua `cmd.exe`. PowerShell không đặt dấu nháy quanh đối số không có khoảng trắng, nên `cmd.exe` coi các ký tự `|`, `&`, `<`, `>` trong đối số là toán tử. Ví dụ lệnh dưới đây hỏng trước khi `sen` kịp chạy:

```powershell
.\bin\sen.cmd done -- go test ./... -skip 'TestA|TestB'   # lỗi: 'TestB' is not recognized...
```

Wrapper không tự sửa được, vì `cmd.exe` tách lệnh trước khi script chạy. Dùng một trong các cách sau:

- Gọi thẳng tệp thực thi: `sen.exe` đã cài trên PATH, hoặc `.\.cache\bin\sen.exe` trong repo.
  ```powershell
  .\.cache\bin\sen.exe done -- go test ./... -skip 'TestA|TestB'
  ```
- Dùng ký hiệu dừng phân tích `--%` của PowerShell và tự đặt dấu nháy kép:
  ```powershell
  .\bin\sen.cmd --% done -- go test ./... -skip "TestA|TestB"
  ```
  Sau `--%`, PowerShell chuyển nguyên phần còn lại của dòng (kể cả `;`) cho lệnh, nên đừng nối thêm lệnh khác trên cùng dòng.

Repo cố ý không có `bin\sen.ps1`. Lý do: PowerShell ưu tiên `.ps1` hơn `.cmd`, nên trên máy đặt chính sách thực thi `Restricted`, lệnh `.\bin\sen` sẽ ngừng chạy.

