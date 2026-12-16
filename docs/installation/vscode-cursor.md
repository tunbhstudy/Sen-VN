# Sử dụng Sen với VSCode, Cursor, Windsurf & Claude Code

Ngoài Google Antigravity IDE, Sen cung cấp các **Smart Zero-Build Wrappers** giúp bạn sử dụng Sen mượt mà trong bất kỳ IDE hoặc công cụ AI coding nào khác.

---

## 1. Smart Zero-Build Wrappers là gì?

Trong thư mục `bin/` của kho mã nguồn Sen có 2 tệp script thông minh:
- **`bin/sen.cmd`**: Dành cho môi trường Windows (cmd.exe / PowerShell).
- **`bin/sen`**: Dành cho môi trường Linux và macOS (POSIX shell).

### Cơ chế 3 tầng tự phục hồi:
1. **Tầng 1 (Siêu tốc <2ms)**: Nếu máy đã cài `sen.exe` hoặc có bản cache sẵn, wrapper chạy ngay lập tức.
2. **Tầng 2 (Tải tự động HTTPS)**: Nếu máy chưa có binary, wrapper tự động tải bản phát hành mới nhất từ kho chính GitLab (cần kho công khai và release có gắn tệp build), kiểm tra mã băm SHA-256 và lưu vào cache cục bộ.
3. **Tầng 3 (Biên dịch dự phòng)**: Nếu không có kết nối Internet nhưng có Go trên máy, wrapper tự động chạy `go build` để tạo binary.

---

## 2. Tích hợp vào VSCode & Cursor

### a. Mở Terminal tích hợp
Bạn có thể gọi trực tiếp `sen` từ Terminal tích hợp của VSCode hoặc Cursor:
```bash
./bin/sen status
./bin/sen sdlc status --report
```

### b. Tạo Task tự động trong `.vscode/tasks.json`
Thêm cấu hình sau vào thư mục `.vscode/tasks.json` của dự án để gọi Sen bằng 1 phím tắt (`Ctrl+Shift+B`). `sen verify` luôn cần mã task đang mở và lệnh test thật sau `--`; VS Code sẽ hỏi mã task mỗi lần chạy. Thay `go test ./...` bằng lệnh test của dự án bạn (ví dụ `npm test`, `pytest`):

```json
{
  "version": "2.0.0",
  "tasks": [
    {
      "label": "Sen: Kiểm tra trạng thái SDLC",
      "type": "process",
      "command": "sen",
      "args": ["sdlc", "status", "--report"],
      "problemMatcher": [],
      "group": "build"
    },
    {
      "label": "Sen: Xác minh task đang mở",
      "type": "process",
      "command": "sen",
      "args": ["verify", "${input:senTaskId}", "--", "go", "test", "./..."],
      "problemMatcher": []
    }
  ],
  "inputs": [
    {
      "id": "senTaskId",
      "type": "promptString",
      "description": "Mã task Sen đang mở (xem bằng `sen status`)"
    }
  ]
}
```

---

## 3. Sử dụng với Claude Code / Codex / Gemini CLI

Với Claude Code và Codex, bạn **không cần** tự sửa `CLAUDE.md` hay `AGENTS.md`:
1. Cài đặt `sen` toàn cục theo hướng dẫn Windows hoặc Linux/macOS.
2. Chạy `sen init` trong thư mục dự án. Lệnh này tự tạo `AGENTS.md` (quy tắc Sen), `CLAUDE.md` (nhập `@AGENTS.md`), nối hook Claude Code vào `.claude/settings.json` và hook Codex vào `.codex/hooks.json`. Chọn harness bằng `--harness all|claude|codex|agy|none` (mặc định `all`).
3. Từ đó mọi phiên Claude Code/Codex trong dự án đều đi qua Sen: hook chặn sửa tệp ngoài phạm vi task, chặn sửa test đã khóa và yêu cầu `sen verify` có bằng chứng trước khi hoàn thành.

Chi tiết về hook, chế độ tự hành và `sen mission`: xem [claude-codex-autonomy.md](claude-codex-autonomy.md). Với Gemini CLI và các công cụ chưa có hook, hãy thêm chỉ dẫn vào tệp quy tắc của công cụ: mọi thay đổi phải mở task qua `sen begin <id>` và kiểm chứng qua `sen verify <id> -- <lệnh test>`.

