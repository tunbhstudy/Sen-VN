# Sổ tay Xử lý Sự cố Cài đặt & Vận hành Sen (Troubleshooting)

Tổng hợp các tình huống thường gặp và cách xử lý nhanh chóng, triệt để nhất.

---

## 1. Lỗi PowerShell: "running scripts is disabled on this system"

### Nguyên nhân:
Chính sách bảo mật `ExecutionPolicy` mặc định của Windows PowerShell chặn thực thi script chưa được cấp phép.

### Cách xử lý:
Chạy lệnh sau trong PowerShell để cho phép thực thi trong phiên làm việc hiện tại:
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
```
Sau đó chạy lại lệnh cài đặt (trong thư mục bản clone Sen-VN; `setup.cmd` tự truyền `-FromClone` để build từ chính bản clone):
```powershell
.\setup.cmd
```

---

## 2. Lỗi: Lệnh `sen` không được nhận diện sau khi cài

### Nguyên nhân:
Cửa sổ terminal hiện tại chưa kịp tải lại biến môi trường `PATH` mới cập nhật của người dùng.

### Cách xử lý:
1. **Cách nhanh nhất**: Đóng toàn bộ cửa sổ Terminal / PowerShell / IDE và mở lại.
2. **Cập nhật ngay trong phiên PowerShell hiện tại**:
   ```powershell
   $env:Path = [System.Environment]::GetEnvironmentVariable("Path","User") + ";" + [System.Environment]::GetEnvironmentVariable("Path","Machine")
   sen sdlc version
   ```

---

## 3. Lỗi Hook Antigravity: `is not recognized as an internal or external command`

### Nguyên nhân:
Trước bản `v1.2.0`, đường dẫn lệnh trong `hooks.json` bị bọc trong dấu ngoặc kép thừa khiến trình thực thi lệnh Windows `cmd.exe` escape thành `\"C:\...\"` và báo lỗi không tìm thấy tệp.

### Cách xử lý:
Chạy lại script cài đặt mới nhất của Sen (đã sửa triệt để cơ chế xử lý đường dẫn không có dấu quote thừa), trong thư mục bản clone:
```powershell
.\setup.cmd
```
Hoặc mở tệp `%USERPROFILE%\.gemini\config\hooks.json` và kiểm tra giá trị `command` phải có dạng sạch:
```json
"command": "C:\\Users\\<User>\\AppData\\Local\\Programs\\sen\\bin\\sen.exe brief --hook PreToolUse"
```

---

## 4. Cách gỡ bỏ hoặc tạm dừng Sen an toàn

Nếu bạn muốn gỡ cài đặt hoặc tạm dừng Sen:

### a. Gỡ bỏ Lifecycle Hooks:
- **Antigravity:** mở `%USERPROFILE%\.gemini\config\hooks.json` (và `.agents/hooks.json` trong workspace nếu có), xóa khối `"sen-vn": { ... }` rồi lưu lại.
- **Claude Code và Codex (trong từng dự án):** xóa các hook gọi `sen brief --hook` trong `.claude/settings.json` và `.codex/hooks.json`, xóa `CLAUDE.md` nếu do `sen init` tạo, rồi xóa `.sen/harness.json` cùng tệp `*.harness.json` tương ứng trong thư mục khóa (`%APPDATA%\sen-vn\keys` trên Windows, `~/.config/sen-vn/keys` trên Linux, `~/Library/Application Support/sen-vn/keys` trên macOS).
- Nếu chỉ gỡ hook mà vẫn giữ `.sen/`, Sen sẽ coi đó là hook bị can thiệp và chặn `sen verify`/`sen done`. Muốn dừng Sen hẳn ở một dự án thì xóa luôn thư mục `.sen/` của dự án đó. Muốn chỉ bỏ một harness, xem [claude-codex-autonomy.md §4](claude-codex-autonomy.md#4-lưu-ý-bảo-mật).

### b. Xóa tệp thực thi:
- **Windows**: Xóa thư mục `%LOCALAPPDATA%\Programs\sen`.
- **Linux/macOS**: Xóa tệp `~/.local/bin/sen`.

---

## 5. Lỗi: `sen verify`/`sen done` báo `exited with code 124`

### Nguyên nhân:
Mã 124 nghĩa là bộ test chạy quá thời gian chờ trong cấu hình đã ký (mặc định 120 giây), nên Sen dừng cả cây tiến trình (`[SEN WATCHDOG TIMEOUT]`).

### Cách xử lý:
Nếu bộ test của bạn vốn chạy lâu, hãy tự chạy lệnh sau trong terminal:
```powershell
sen status --set-timeout 1200
```
Đừng sửa tay `timeout_seconds` trong `.sen/config.json`. Làm vậy sẽ phá chữ ký cấu hình, và `sen status --rekey-hmac` không ký lại một cấu hình đã bị sửa tay.

---

## 6. Thư mục `%APPDATA%\sen-vn\keys` có rất nhiều tệp

### Nguyên nhân:
Mỗi dự án Sen có một tệp khóa `<mã>.key`, đi kèm các bản sao `.harness.json`, `.autonomy`, `.harness_tamper.log`. Trước v1.8.1, bộ test của chính Sen-VN tạo khóa cho từng dự án tạm và không dọn.

### Cách xử lý:
Từ v1.8.1, bộ test dùng thư mục khóa tạm riêng. Đừng xóa hàng loạt các tệp cũ: tên tệp chỉ là mã băm của đường dẫn dự án, xóa nhầm khóa của dự án thật thì dự án đó sẽ báo lỗi chữ ký. Khi đó bạn phải tự chạy `sen status --rekey-hmac` (nếu cấu hình còn nguyên) hoặc `sen init` lại.

---

## 7. Lỗi: `'...' is not recognized as an internal or external command` khi đối số chứa `|`

### Nguyên nhân:
Gọi `bin\sen.cmd` từ PowerShell với đối số như `-skip 'TestA|TestB'`: `cmd.exe` coi `|` là ống dẫn lệnh trước khi `sen` kịp chạy.

### Cách xử lý:
Gọi thẳng `sen.exe` (hoặc `.\.cache\bin\sen.exe` trong repo), hoặc dùng `--%`. Xem mục 5 của [windows.md](windows.md).

---

## 8. Sen hỏi "Type the code ... and press Enter" hoặc báo `the console window is hidden`

### Nguyên nhân:
Từ v1.8.1, lệnh chỉ dành cho người (`sen status --decide`, `--autonomy`, `sen mission start|run`), `--rekey-hmac` và lệnh quản trị khi đang tự hành đều yêu cầu gõ lại một mã ngẫu nhiên. Mục đích là chứng minh có người thật trước console. Lệnh bị từ chối nếu chạy trong cửa sổ console bị ẩn, bị thu nhỏ hoặc không ở foreground, hoặc nếu chạy qua `winpty`.

### Cách xử lý:
Tự gõ lệnh trong Windows Terminal, PowerShell, cmd hoặc terminal tích hợp của IDE. Nếu bạn dùng Git Bash: cửa sổ mintty không được tính là terminal, còn `winpty` chạy sen trong console ẩn nên bị từ chối. Hãy mở Git Bash bên trong Windows Terminal, hoặc gõ các lệnh này trong PowerShell/cmd. Gõ lại đúng mã 6 ký tự (không phân biệt hoa thường) trong vòng 120 giây. Nếu một agent bảo bạn "đã chạy giúp" mà Sen hiện mã trong một cửa sổ lạ, đừng gõ mã đó.

## 9. `sen verify` vẫn báo `Sen harness hooks were tampered with` sau khi đã chạy `sen init`

### Nguyên nhân:
Nhật ký can thiệp hook (`.sen/harness_tamper.log`) là nhật ký "dính": hook đã sạch nhưng còn sự kiện cũ thì `sen verify`/`sen done` vẫn chặn. `sen init` chỉ xóa nhật ký khi chạy trong thư mục dự án, từ console tương tác thật và không nằm trong mission. Lệnh con phải viết thường: `sen INIT` sẽ báo `unknown command`.

### Cách xử lý:
1. Sửa nguyên nhân gốc mà nhật ký ghi lại. Ví dụ: `project root contains sen.exe` nghĩa là bạn cần chuyển tệp `sen.exe` ở gốc dự án ra chỗ khác.
2. `cd` vào đúng thư mục dự án, rồi tự gõ `sen init` trong PowerShell, Windows Terminal, cmd hoặc terminal Unix (không dùng cửa sổ mintty của Git Bash).
3. Đọc dòng kết quả. `Harness tamper log cleared (...)` nghĩa là đã xóa xong. `Harness tamper log NOT cleared (...)` sẽ kèm lý do, ví dụ stdin không phải console, đang trong mission, hoặc không nối được harness nào. Hãy xử lý theo lý do đó rồi chạy lại.

---

## 10. Dự án Sen tự tạo vẫn bật hộp thoại xin quyền khi cập nhật?

### Nguyên nhân:
1. Chế độ tự hành không người trực (`sen status --autonomy on`) mặc định **TẮT**, nên các cờ rủi ro như `--allow-edit-tests` (sửa tệp test đã viết ở task trước), `--allow-delete` (xóa tệp) hoặc sửa các tệp trọng yếu (`auth`, `payment`, `schema`, `.github/*`) vẫn hiện hộp thoại `force_ask`.
2. Trên các bản cũ hơn, ngay cả các tệp thường nhật như `package.json`, `go.mod`, `vite.config.*`, `tsconfig.json`, `.env.example` cũng bị hỏi lại ở mỗi task mới.

### Cách xử lý:
1. Cập nhật lên bản mới nhất (đã miễn `force_ask` cho manifest/cấu hình phát triển thường nhật và `.env.example` trên `WF_FAST` / `--express`).
2. Với dự án cá nhân bạn muốn giao toàn quyền cập nhật không ngắt quãng, chạy **một lần** trong terminal của dự án:
   ```powershell
   sen status --autonomy on
   ```
   Khi đó Sen tự duyệt (kèm nhật ký) mọi thao tác thường, kể cả `--allow-edit-tests` và `--allow-delete`, chỉ hoãn 3 nhóm trọng yếu (schema DB/xóa dữ liệu, bí mật thật, thanh toán) vào hàng chờ `sen status --decisions`.

---

## 11. Tại sao AI chạy im lặng cả chuỗi rồi mới giải thích ở cuối?

### Nguyên nhân:
Trên các bản cũ, chỉ thị hook `BuildNarrationLanguageDirective` tuy gắn nhãn `GIẢI THÍCH=BẬT` nhưng thiếu câu lệnh tường minh buộc mô hình xuất văn bản **trước** mỗi lượt gọi tool. Khi mô hình gọi nhiều tool liên tiếp mà không kèm văn bản trợ lý, giao diện thu gọn các tool call khiến người dùng chỉ thấy giải thích ở tin nhắn cuối.

### Cách xử lý:
Cập nhật và build lại `sen`, sau đó chạy `sen init --overwrite-agents` trong dự án để đồng bộ quy tắc **In-Flight Execution Narration** mới vào `AGENTS.md` và hook.


