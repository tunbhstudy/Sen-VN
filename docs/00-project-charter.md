# Project Charter: Sen-VN Security & Architecture Hardening

## 1. Project Overview
Dự án `sen-mvp` (Sen-VN v1.2.0 / SSDS v1.0.0) là công cụ CLI và bộ điều phối vòng đời phần mềm (SDLC) viết bằng Go thuần túy trên nền SQLite WAL. Đợt nâng cấp này tập trung khắc phục toàn diện các lỗ hổng bảo mật, điểm hình thức (security theatre) và khiếm khuyết kiến trúc được phát hiện qua quá trình kiểm toán đối kháng.

## 2. Problem Statement
Qua rà soát mã nguồn, phiên bản hiện tại tồn tại các lỗ hổng nghiêm trọng làm suy yếu tính xác thực của hệ thống trọng tài:
- **Sổ cái không thực sự bất biến:** `ApproveGovernanceRecord` thực hiện `UPDATE` và tính lại toàn bộ mã băm quá khứ.
- **Chữ ký cấu hình giả:** `.sen/config.sha256` chỉ là mã băm SHA-256 thuần, không có khóa bí mật (HMAC).
- **Lỗ hổng tường lửa qua Shell:** `PreToolUse` chỉ chặn các công cụ ghi tệp IDE, bỏ qua các lệnh ghi tệp qua `run_command` (PowerShell/Bash/Python) và dễ bị qua mặt bằng ghép chuỗi.
- **Giả mạo kiểm thử & Review:** Bộ phân tích kết quả test dựa vào regex lỏng lẻo (`\d+ passed`); `sdlc review` chỉ kiểm tra chuỗi `--author != --reviewer` mà không có giao thức phản biện mù (Blind Review) hay cô lập ngữ cảnh.
- **Khiếm khuyết lưu trữ & Snapshot:** Thiếu index trên các bảng truy vấn chính; tệp >10MB bị bỏ qua khi tính hash và không thể `undo`.

## 3. Business Objectives
- Biến `sen-mvp` thành công cụ trọng tài kỹ nghệ phần mềm trung thực, không thể bị qua mặt bằng các kỹ thuật cơ bản.
- Đảm bảo tính bất biến thực sự (strict append-only) cho sổ cái quản trị và bằng chứng kiểm thử.
- Áp dụng cơ chế phản biện mù (Blind Review Packet) và tách biệt mô hình (Cross-Model) thực chất.

## 4. Target Users
- Kỹ sư phần mềm sử dụng AI coding assistants (Antigravity, Claude Code, Cursor).
- Nhóm phát triển cần kiểm soát chất lượng, an toàn mã nguồn và truy vết quy trình SDLC.

## 5. Initial Scope
- Cứng hóa `internal/storage/` (append-only governance, indexes).
- Nâng cấp bảo mật `cmd/sen/main.go` và `internal/bridge/companions.go` (HMAC-SHA256 cho `config.json`).
- Cứng hóa `internal/bridge/agy_cmd_guard.go` và `agy_hooks.go` (chặn shell write bypass & obfuscation).
- Cải thiện `internal/workspace/snapshot.go` (streaming SHA-256 và nâng giới hạn sao lưu an toàn).
- Xây dựng giao thức Blind Review (`review-pack` / `review-submit`) trong `internal/ssds/` và `cmd/sen/commands_sdlc_gov.go`.

## 6. Constraints
- Giữ nguyên khả năng tương thích ngược với toàn bộ test suite hiện tại (`go test ./...`).
- Không sử dụng CGO, giữ kiến trúc Go thuần túy.
- Tuân thủ nghiêm ngặt quy trình SSDS v1.0.0 qua từng gate.

## 7. Initial Risks
- **Rủi ro hồi quy (Regression):** Thay đổi cấu trúc chữ ký config hoặc cách ghi governance có thể làm gãy các bài test E2E cũ nếu không xử lý chuyển tiếp khéo léo.
- **Rủi ro hiệu năng:** Quét shell command và tính hash tệp lớn cần tối ưu để không gây độ trễ cho IDE hook.

## 8. Success Metrics
- 100% các lỗ hổng P0/P1 đã chỉ ra được vá triệt để và có test đối kháng chứng minh.
- Toàn bộ `go test ./...` vượt qua 100% không lỗi.
