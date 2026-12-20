# Tích hợp Sen với Google Antigravity IDE

Sen được thiết kế dưới dạng **Native Antigravity Plugin**, kết nối trực tiếp với 4 sự kiện vòng đời chính của Antigravity để kiểm soát và bảo vệ chất lượng tự động.

---

## 1. Cài đặt dạng Plugin Native

**Cần cài `sen` trước** (xem [Windows](windows.md) hoặc [Linux & macOS](linux-macos.md)) để lệnh `sen` có trên PATH: hook của plugin gọi `sen` trên PATH chứ không gọi `./bin/sen` trong thư mục. Lý do: nếu Antigravity chạy hook trong thư mục workspace đang mở, một repo lạ có sẵn tệp `bin/sen` sẽ bị chạy ngay khi mở phiên. Wrapper `bin/sen` (`bin/sen.cmd` trên Windows) vẫn còn để bạn gọi tay trong bản clone; nó không bao giờ chạy tệp `sen`/`sen.exe` nằm ở gốc repo.

> **Trên Windows, đừng dùng plugin native; hãy dùng trình cài đặt hoặc `sen init --agy-hooks`.** Trên macOS/Linux, `sen` trần chỉ được tìm trên PATH nên plugin an toàn. Trên Windows, `cmd.exe` tìm trong thư mục hiện tại *trước* PATH, trừ khi biến `NoDefaultCurrentDirectoryInExePath` được đặt. Vì vậy nếu hook chạy trong workspace và repo đó có sẵn `sen.exe`, `sen.cmd`, `sen.bat` (hoặc `sen` với đuôi khác trong `PATHEXT`) ở gốc, tệp đó có thể chạy thay cho `sen` thật. `hooks.json` của plugin là tệp tĩnh, không biết `sen` được cài ở đâu, nên vẫn phải gọi `sen` trần.
>
> Hai cách nối hook đã an toàn trên Windows:
> - Trình cài đặt `install-sen.ps1` (mặc định `-ConfigureHooks`): ghi hook toàn cục gọi `sen.exe` bằng đường dẫn tuyệt đối.
> - `sen init --agy-hooks` trong từng dự án: từ bản này, trên Windows nó ghi đường dẫn tuyệt đối của chính tệp `sen` mà bạn dùng để chạy `sen init` (không lấy từ PATH), và không bao giờ ghi một `sen` nằm trong dự án. Bộ kiểm tra hook kiểm từng lệnh trong khóa `sen-vn` của `.agents/hooks.json`: phải đủ 4 sự kiện, đúng `brief --hook <sự kiện>`, và tệp chạy là `sen` trần hoặc đúng đường dẫn đó (không tin PATH, junction hay hardlink). Đường dẫn này được lưu kèm chữ ký HMAC và chỉ đổi được khi `sen init` chạy trong console tương tác (tín hiệu mạnh nhưng không tuyệt đối). Agent chạy lại `sen init` theo cách thông thường thì hook vẫn giữ đường dẫn bạn đã chọn. Xem giới hạn với thư mục cài mặc định trong [Windows](windows.md). Nếu không ghi được đường dẫn an toàn, `sen init` in cảnh báo và dùng `sen` trần. Các trường hợp đó gồm: chạy bằng `go run` hoặc bản build trong thư mục tạm, đường dẫn có ký tự đặc biệt của shell, hoặc có dấu cách trên ổ đĩa tắt tên ngắn 8.3. Hook Claude Code và Codex do `sen init` ghi cũng làm như vậy.
>
> Nếu đã nối hook bằng bản cũ, hãy chạy lại `sen init` để ghi lại hook. Sen cũng báo can thiệp hook khi gốc dự án có tệp `sen.*` lạ.

Sau khi đã có `sen`, nếu bạn đang mở một Workspace trong Antigravity IDE, chạy lệnh clone vào thư mục `.agents/plugins/`:

```bash
git clone https://gitlab.com/developer.fs.0110/Sen-VN.git .agents/plugins/sen-vn
```

Sau khi clone, Antigravity sẽ tự động nhận diện:
- `plugin.json`: Định danh plugin `sen-vn` (phiên bản ghi trong trường `version`, hiện là `1.10.0`).
- `rules/AGENTS.md`: Tự động áp dụng quy tắc vận hành Sen Core Rule.
- `skills/`: Cung cấp các kỹ năng tích hợp sẵn (`sen-setup`, `sen-dialectical`, `sen-skill-capture`).

---

## 2. Cơ chế 4 Vòng đời Hook (`hooks.json`)

Tệp `hooks.json` cấu hình 4 móc vòng đời mà Sen tham gia kiểm soát:

```json
{
  "sen-vn": {
    "SessionStart": [
      { "type": "command", "command": "sen brief --hook SessionStart" }
    ],
    "PreInvocation": [
      { "type": "command", "command": "sen brief --hook PreInvocation" }
    ],
    "PreToolUse": [
      {
        "matcher": "*",
        "hooks": [
          { "type": "command", "command": "sen brief --hook PreToolUse" }
        ]
      }
    ],
    "Stop": [
      { "type": "command", "command": "sen brief --hook Stop" }
    ]
  }
}
```

### Ý nghĩa vận hành của từng Hook:
1. **`SessionStart`**: Bơm bản tóm tắt ngắn gọn (`<250 tokens`) về trạng thái dự án, pha SSDS hiện tại và nhiệm vụ tiếp theo vào đầu phiên, giúp Agent không bị "ngáo" hay quên bối cảnh.
2. **`PreInvocation`**: Tự động nhận diện bài toán phát triển phần mềm ngay từ câu nhắc đầu tiên của người dùng, tự quét dự án và kích hoạt quy chuẩn SSDS 10 pha mà không cần người dùng nhắc nhở. Bảo vệ thư mục mẹ đa dự án không bị ô nhiễm.
3. **`PreToolUse` (Tường lửa tiền thi hành)**: Chặn vật lý (`decision: deny`) các hành vi sửa code mã nguồn bừa bãi khi chưa qua duyệt tài liệu yêu cầu (P0..P3); ép buộc người dùng xác nhận (`decision: force_ask`) khi Agent cố tình tự chạy các lệnh phê duyệt nhạy cảm.
4. **`Stop`**: Giám sát khi Agent muốn kết thúc lượt làm việc. Nếu task vẫn đang `OPEN` hoặc chưa có bằng chứng kiểm thử đạt chuẩn, hook sẽ yêu cầu Agent tiếp tục thực thi đến khi hoàn tất.

