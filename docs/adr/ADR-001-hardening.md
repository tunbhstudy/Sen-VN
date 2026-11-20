# ADR-001: Hardening Immutable Ledger, HMAC Config & Blind Review

## Status
Accepted

## Context
Các lỗ hổng bảo mật trong `sen-mvp` cho phép AI agent sửa lịch sử `ssds_governance`, tự tính lại `config.sha256`, ghi mã nguồn qua `run_command` ở P0..P3, và tự đóng vai Reviewer bằng các chuỗi giả.

## Decision
1. Chuyển `ApproveGovernanceRecord` sang cơ chế append-only hoàn toàn bằng cách tạo bản ghi `DECISION` mới thay vì `UPDATE` lịch sử.
2. Sử dụng HMAC-SHA256 với khóa cục bộ `.sen/.secret_key` thay cho mã băm SHA-256 trần.
3. Bổ sung bộ lọc shell write redirection trong `PreToolUse` và giao thức `review-pack` / `review-submit` cô lập ngữ cảnh.

## Consequences
- Tăng cường độ tin cậy và tính xác thực của hệ thống trọng tài Sen-VN.
- Đảm bảo không làm gãy các test suite hiện tại.

