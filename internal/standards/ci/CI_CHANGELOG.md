# SEN TRUST-ONCE GIT PUSH & BOUNDED AUTO-FIX CI STANDARD — CHANGELOG (`SEN-STD-CI-001`)

## `[1.0.0]` — 2026-11-24 (`INITIAL BASELINE`)
- Ban hành 4 điều khoản tự động hóa Git & CI an toàn (`CI-GIT-01..03`, `CI-WATCH-01`): stage có phạm vi chống lộ bí mật, duyệt 1 lần (Trust-Once) cho `main`/`master` ghim chữ ký HMAC cấp OS + URL remote, và vòng Auto-Fix CI giới hạn tối đa 3 vòng Quarantine qua GitHub CLI (`gh`).
