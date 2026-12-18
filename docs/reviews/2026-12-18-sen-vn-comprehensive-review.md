# Báo Cáo Review Toàn Diện, Kiểm Tra Lỗ Hổng & Nâng Cấp Sen-VN (2026-12-18)

- **Phạm vi rà soát:** Toàn bộ mã nguồn (`cmd/sen/`, `internal/*`, `tests/e2e/`), cấu hình hook (`hooks.json`, `plugin.json`, `rules/AGENTS.md`) và hệ thống tài liệu (`README*.md`, `docs/*`, `CHANGELOG.md`) tại `F:\TuNBH\Workspace\Platform\Sen-VN` (nền `v1.8.1` + nhánh `[Unreleased]`).
- **Trạng thái kiểm chứng nền trước chỉnh sửa:** `go test -tags=sentest ./...` đạt **PASS 15/15 package** (bao gồm `tests/e2e`).

---

## 1. Đánh Giá Ưu Điểm & Nhược Điểm

### 1.1. Ưu điểm nổi bật
1. **Kiến trúc trọng tài độc lập, gọn nhẹ, không CGO:** Go thuần, chỉ phụ thuộc trực tiếp `modernc.org/sqlite` và `golang.org/x/sys`; sổ cái SQLite WAL 8 bảng có chuỗi băm `evidence` / `ssds_governance` neo bằng khóa HMAC-SHA256 cấp hệ điều hành ngoài workspace.
2. **Đa Harness đồng bộ (`v1.8.0+`):** Một lõi trọng tài duy nhất dịch sang 3 giao thức hook (Antigravity, Claude Code, Codex), kèm kiểm tra tính toàn vẹn hook (nhật ký dính `.sen/harness_tamper.log`, bản sao ngoài workspace, ghim đường dẫn `sen` có chữ ký HMAC trên Windows).
3. **Bảo vệ vòng đời thực thi thực chất:**
   - Khóa phạm vi tệp (`scope_files`), khóa tệp test có sẵn và tư liệu gốc (`raw/`, `master/`, `footage/`, `originals/`), hoàn tác từng byte (`sen undo`).
   - Chống "báo PASS giả" (`tests_ran > 0`, từ chối `go test (cached)`, allowlist cờ `node --test`, loại bỏ `NODE_*`).
   - Vòng lặp sửa lỗi có giới hạn (`<= 3` vòng -> Quarantine) + watchdog 10 phút diệt trọn cây tiến trình (`taskkill /T /F` trên Windows).
   - Cổng `security-audit` bắt buộc trước `git push`/deploy, nhận diện đúng dự án đích qua `git -C` / `cd` (`prepush_target.go`).
4. **Chế độ không người trực (`--autonomy on` + `sen mission`):** Không bao giờ treo chờ popup trong phiên chạy nền; chỉ hoãn 3 nhóm trọng yếu (schema DB/xóa dữ liệu, bí mật, thanh toán) vào hàng chờ `.sen/decisions.json` có chữ ký HMAC, kèm mã xác nhận 6 ký tự trên console hiển thị (`v1.8.1`).
5. **Độ phủ kiểm thử cao:** 15 package Go đều có test đơn vị và 24 bộ test đầu-cuối (`tests/e2e/`) bao gồm các ca đối kháng bảo mật vòng 1–7.

### 1.2. Nhược điểm & điểm nghẽn hiện hữu
1. **Ma sát phê duyệt quá cao trên dự án Greenfield/cá nhân (`WF_FAST`):** Trước bản vá này, `exactHighRiskFiles` và `highRiskTokens` (`"config"`, `package.json`, `go.mod`, `vite.config.*`, `tsconfig.json`, `.env.example`...) bị gom chung thành `isCrit`, khiến mỗi task cập nhật mới trên dự án do chính Sen tạo ra đều bật `force_ask`.
2. **Quá tải chuẩn mặc định cho dự án nhỏ:** `SEC-WEB-GUARD-01` (bắt buộc `javascript-obfuscator` RC4 + mã hóa `<body>` + bẫy DevTools) và `SEN-STD-SEO-001` bật mặc định trên mọi dự án nhận diện là `web` — đôi khi quá nặng với nội bộ/dashboard/admin tool không cần SEO hay obfuscate client.
3. **Cơ chế giải thích trong lúc làm bị "rỗng nội dung" ở hook:** `BuildNarrationLanguageDirective` gắn nhãn `GIẢI THÍCH=BẬT` nhưng thân chỉ thị lại bỏ sót câu lệnh yêu cầu AI xuất văn bản trước khi gọi tool (chi tiết tại Mục 6).
4. **Một số tài liệu lõi bị trôi phiên bản:** `docs/CONTEXT.md` vẫn ghi `v1.2.0` / `SSDS v1.0.0` (chậm hơn 6 phiên bản so với `v1.8.1`), `ROADMAP.md` vẫn giữ snapshot `sen-mvp` cũ.
5. **Thời gian chạy E2E trên Windows khá chậm (~3.3 phút cho `tests/e2e`):** Do mỗi test sinh nhiều tiến trình con `sen.exe` nối tiếp.

---

## 2. Các Điểm Còn Thiếu So Với Nhu Cầu Người Dùng Làm Phần Mềm Hiện Nay

1. **Tích hợp MCP Server (`sen mcp`):** Người dùng IDE hiện đại (Antigravity, Claude Code, Cursor, Codex, Windsurf) kỳ vọng công cụ quản trị có thể gọi trực tiếp qua MCP tool (`sen_brief`, `sen_intake`, `sen_begin`, `sen_verify`, `sen_status`, `sen_decisions`) thay vì luôn phải chạy qua shell.
2. **Hỗ trợ CI GitLab trong `--watch-ci`:** Kho chính đã chuyển sang GitLab nhưng `sen done --watch-ci` hiện chỉ theo dõi GitHub Actions qua `gh`; cần bổ sung hỗ trợ `glab` / GitLab CI Pipelines API.
3. **Hồ sơ Web phân tách (`web-public` vs `web-app` / `web-internal`):** Nhu cầu thực tế tách bạch landing page/SEO công khai (cần SEO + anti-inspect) với dashboard nội bộ/SaaS sau đăng nhập (không cần SEO, đôi khi không muốn `debugProtection` làm chậm trình duyệt).
4. **Kiểm tra đa ngôn ngữ sâu hơn cho Comment & Security:** `SEN-STD-CODE-001` dùng Go AST rất chuẩn, nhưng TS/JS/Python mới ở mức quét regex; chưa hỗ trợ Rust/C#/Java/PHP/Dart (Flutter) hay `fetch()` SSRF redirect check.
5. **Tách lõi Trọng tài (Core Referee) khỏi gói quy chuẩn mở rộng (Plugin/Packs):** Theo đúng định hướng `README.md §7`, người dùng nhỏ lẻ muốn bật/tắt gọn `seo`, `web-guard`, `ssds-full` bằng một tệp cấu hình dự án rõ ràng.
6. **Lệnh `sen uninstall` & `sen doctor`:** Thiếu lệnh một chạm để tự chẩn đoán sức khỏe cài đặt (`PATH`, quyền thư mục khóa, tình trạng hook, phiên bản `sen`, trạng thái `harness_tamper.log`) và gỡ sạch hook/nhị phân khi cần.
7. **Báo cáo trực quan & đo lường chi phí/vòng lặp (`sen report --html` / telemetry cục bộ):** Người dùng chạy `sen mission` qua đêm cần thống kê rõ tỷ lệ pass vòng 1, số lần Quarantine, thời gian từng task và xuất biên bản bằng chứng có chữ ký để gắn vào Merge Request / Pull Request.

---

## 3. Kiểm Tra Lỗ Hổng Bảo Mật & Các Bản Vá Đã Áp Dụng Ngay

Trong đợt rà soát tĩnh và kiểm thử đối kháng trên mã nguồn ngày 2026-12-18, đã phát hiện **4 lỗ hổng/khiếm khuyết bảo mật** và **đã vá triệt để kèm unit test hồi quy**:

| Mã | Mức độ | Vị trí | Mô tả lỗ hổng | Bản vá đã áp dụng |
|---|---|---|---|---|
| **SEC-F1** | **HIGH** | `internal/bridge/agy_media_guard.go:143`, `agy_ssds_activation.go:48,51,144` | **Lách toàn bộ tường lửa ghi tệp qua `NotebookEdit` (`notebook_path`):** `writeToolNames` có `notebookedit` và `autonomy_policy.go` đọc `notebook_path`, nhưng `evaluateWriteToolDecision` chỉ đọc `Path/TargetFile/file_path/path`. Payload `{"notebook_path": ".sen/state.db"}` trả `rawPath == ""` -> **trả về `allow`**, lách toàn bộ khóa `.sen/`, khóa `scope_files`, khóa test và ranh giới dự án con. | Bổ sung `"notebook_path"` vào `evaluateWriteToolDecision`, `extractPayloadTargetPath`, và `normalizeArgsForNestedProject`. Đã thêm test `TestNotebookEditPathCannotBypassWriteFirewall`. |
| **SEC-F2** | **MEDIUM** | `internal/bridge/agy_hooks.go:398-412, 524-547` | **Lách phanh xóa tệp qua `apply_patch` (`*** Delete File:`):** Khi Codex gửi patch chứa `*** Delete File: <path>`, `handlePreToolUse` gọi `evaluateSingleWrite` với `toolName = "apply_patch"` thay vì đánh dấu xóa, khiến `decideRiskOrExpressApproval` (`toolName == "delete_file"`) trả `false` và bỏ qua `Destructive edit brake`. | Thêm `extractApplyPatchTargets` mang cờ `Deleting`; truyền `effTool = "delete_file"` cho mọi mục `*** Delete File:`. Đã thêm test `TestApplyPatchDeleteTriggersDestructiveBrake`. |
| **SEC-F3** | **MEDIUM** | `internal/bridge/agy_media_guard.go:295-308` | **Hở nhóm tệp bí mật trong `isHardSecretOrRawFile` & báo nhầm `.env.example`:** Hàm chỉ kiểm `.env*`, `id_rsa`, `id_ed25519`, `.pem/.key/.p12/.pfx/.jks`, bỏ lọt `.npmrc`, `.pypirc`, `.netrc`, `.dev.vars`, `.pgpass`, `id_ecdsa`, `id_dsa`, `.htpasswd`, `master.key`, `credentials*`, `service-account*`, `/secrets/` (trong khi `autonomy.ClassifyPath` đã chặn); đồng thời báo nhầm `.env.example`/`.env.sample`. | Đồng nhất `isHardSecretOrRawFile` với `autonomy.ClassifyPath(rel, false) == autonomy.CatSecret` và miễn nhóm `.env.example/.sample/.template/.dist/.defaults` trong cả `risk.go`. Đã thêm test `TestWFFastAllowsRoutineDevManifestsAndEnvExampleWhileGuardingSecrets`. |
| **SEC-F4** | **MEDIUM** | `internal/standards/security/checker.go:224` | **Lách `SEC-SHORTCUT-02` bằng chú thích `// NODE_ENV`:** Kiểm tra `!strings.Contains(trimmed, "NODE_ENV")` chạy trên chuỗi thô chưa gỡ chú thích, nên `process.env.JWT_SECRET \|\| "dev123"; // NODE_ENV` lọt qua cổng bảo mật. | Gỡ chú thích bằng `stripNonCodeComments(trimmed)` trước khi kiểm tra `reEnvFallbackJS` / `NODE_ENV`. Đã thêm test `TestSecShortcut02CannotBeBypassedByNodeEnvComment`. |

> **Ghi chú các giới hạn thiết kế đã biết (không phải lỗi mới):** Như đã công bố tại `docs/installation/claude-codex-autonomy.md §4`, Sen không phải OS sandbox; cài đặt mặc định tại `%LOCALAPPDATA%` vẫn ghi được bởi tiến trình cùng tài khoản người dùng (khuyến nghị cài vào `Program Files` hoặc chạy agent dưới tài khoản OS/container riêng cho phiên không người trực).

---

## 4. Nghiên Cứu Gốc Rễ Vấn Đề #1: Tại Sao Dự Án Sen Tạo Từ Đầu Vẫn Liên Tục Xin Quyền Phê Duyệt Khi Cập Nhật?

### 4.1. 5 nguyên nhân cộng hưởng trong mã nguồn
1. **Nhóm `exactHighRiskFiles` và từ khóa `"config"` quá rộng trên `WF_FAST` (`internal/workspace/risk.go:17-38` + `agy_media_guard.go:259-266`):**
   - `package.json`, `go.mod`, `go.sum`, `package-lock.json`, `pyproject.toml`, `requirements.txt`, và mọi đường dẫn chứa `"config"` (`vite.config.ts`, `next.config.mjs`, `tailwind.config.js`, `tsconfig.json`, `eslint.config.js`...) đều bị gắn `isCrit = true`.
   - Trong `decideRiskOrExpressApproval`, cơ chế "hỏi 1 lần" (`hasFileModifiedSinceTaskSnapshot`) được gắn theo **`taskID`**. Do đó **mỗi khi mở task mới để cập nhật dự án Sen tự tạo**, chỉnh sửa `package.json`, `go.mod`, `vite.config.ts`, `tsconfig.json`... lại bật hộp thoại `force_ask` từ đầu!
2. **Tệp mẫu `.env.example` bị đánh đồng với `.env` thật:** `isHardSecretOrRawFile` dùng `strings.HasPrefix(base, ".env")` không miễn tệp mẫu, nên bật `force_ask` ở mọi lần sửa.
3. **Cụm từ ủy quyền `--express` quá hẹp (`agy_media_guard.go:20-26`):** Trước bản vá chỉ nhận đúng 5 cụm (`làm luôn đi`, `lam luon di`, `just do it`, `chạy thẳng`, `chay thang`). Các câu tự nhiên như *"đừng xin quyền"*, *"tôi cho bạn tất cả quyền"*, *"toàn quyền"*, *"tự làm hết"*, *"không cần hỏi"* không kích hoạt `--express`.
4. **Tệp test do chính Sen viết ở task trước bị khóa vĩnh viễn ở task sau (`checkLockedAssetReason`):** Sau khi `sen verify` chốt task 1, `AdvanceBaseline` khóa tệp test đó như test có sẵn. Khi cập nhật tính năng ở task 2 cần sửa test cũ, AI phải xin `--allow-edit-tests` (`force_ask` khi chưa bật `sen status --autonomy on`). Tương tự khi xóa tệp cũ qua `--allow-delete`.
5. **Nhầm lẫn giữa `--express` và `--autonomy on`:** `--express` chỉ là chế độ giảm phanh ở phiên có người trực (vẫn giữ `force_ask` cho nhiều cờ và tệp trọng yếu), còn chế độ **không bao giờ bật hộp thoại xin quyền** là `sen status --autonomy on` (mặc định đang TẮT và chỉ người dùng gõ một lần trong terminal thật).

### 4.2. Giải pháp đã triển khai ngay trong bản chỉnh sửa này
1. **Miễn `force_ask` cho manifest & cấu hình phát triển thường nhật trong `WF_FAST` / `--express`:** Thêm `isRoutineDevManifestOrConfig` (`package.json`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock*`, `go.mod`, `go.sum`, `pyproject.toml`, `requirements.txt`, `cargo.toml`, `tsconfig*.json`, `vite.config.*`, `next.config.*`, `nuxt.config.*`, `svelte.config.*`, `tailwind.config.*`, `postcss.config.*`, `eslint.config.*`, `prettier.config.*`, `jest.config.*`, `vitest.config.*`, `webpack.config.*`, `babel.config.*`, `playwright.config.*`, `drizzle.config.*`, `wrangler.toml/json*`). Các tệp trọng yếu thật sự (`auth*`, `payment*`, `schema*`, `migrations/*`, `*.sql`, `.github/*`, bí mật thật, thao tác xóa tệp) vẫn giữ nguyên lớp bảo vệ.
2. **Miễn `.env.example` / `.env.sample` / `.env.template` / `.env.dist` / `.env.defaults`** khỏi cả `isHardSecretOrRawFile` lẫn `fileHighRiskReason`.
3. **Mở rộng từ điển ủy quyền `--express` song ngữ Việt–Anh** (vẫn giữ chống phủ định qua `expressNegationTokens`): bổ sung `tự làm hết`, `toàn quyền`, `full quyền`, `tất cả quyền`, `đừng xin quyền`, `không cần hỏi`, `go ahead`, `full autonomy`.
4. **Cập nhật tài liệu hướng dẫn (`claude-codex-autonomy.md`, `troubleshooting.md`)** giải thích rõ cách bật `sen status --autonomy on` một lần duy nhất cho dự án cá nhân để Sen tự duyệt luôn cả `--allow-edit-tests` và `--allow-delete` (có ghi nhật ký kiểm toán), chỉ hoãn 3 nhóm trọng yếu vào hàng chờ `.sen/decisions.json`.

---

## 5. Nghiên Cứu Gốc Rễ Vấn Đề #2: Tại Sao Không Giải Thích Trong Lúc Làm Mà Làm Hết Rồi Mới Giải Thích (Mặc Dù Đã Có Cơ Chế)?

### 5.1. 3 nguyên nhân kỹ thuật trực tiếp trong mã nguồn
1. **Lỗi thiếu nội dung chỉ thị ngay trong `BuildNarrationLanguageDirective` (`internal/bridge/agy_lang.go:138-149`):**
   - Comment hàm ghi rõ: *"tạo chỉ thị ngắn ... và giải thích trong lúc thực thi"*, và nhãn hiển thị ghi `[SEN NGÔN NGỮ=vi | GIẢI THÍCH=BẬT]`.
   - **Tuy nhiên nội dung chuỗi trả về lại hoàn toàn KHÔNG có câu lệnh nào bảo AI phải giải thích trong lúc làm!** Nó chỉ viết: *"Mở đầu bằng `[Sen-VN v1.8.1]`, trả lời 100% tiếng Việt... Đọc hết các mục trước khi làm; lệnh nền đặt `NotificationTimeoutSeconds: 600`."*
   - Câu duy nhất nhắc *"Before major edits or commands, briefly explain..."* bị chôn giữa một đoạn dài trong `AGENTS.md` ở đầu prompt hệ thống nên nhanh chóng bị suy giảm chú ý (attention decay) trong chuỗi gọi tool dài.
2. **Bản chất vòng lặp tool-call của LLM trên IDE/CLI:**
   - Khi mô hình LLM gọi liên tiếp nhiều tool mà không xuất văn bản trợ lý (assistant text) trước lời gọi tool trong cùng lượt, giao diện chỉ gom các tool call vào thanh thu gọn — người dùng không thấy bất kỳ dòng giải thích nào cho tới phản hồi tổng kết cuối cùng.
3. **Tần suất bơm nhắc (`narrationRefreshInterval = 6`) và khác biệt giữa các Harness:**
   - Trên Antigravity, chỉ thị chỉ được bơm ở lượt 1 và sau đó mỗi 6 lượt `PreInvocation`; trên Claude Code / Codex, `UserPromptSubmit` chỉ bắn 1 lần mỗi câu hỏi của người dùng. Do đó nếu chỉ thị ngay ở lượt 1 không nêu **thật tường minh hành vi phải xuất 1–2 câu văn bản TRƯỚC khi gọi tool**, mô hình sẽ mặc định chạy im lặng cả chuỗi rồi mới giải thích ở cuối.

### 5.2. Giải pháp đã triển khai ngay trong bản chỉnh sửa này
1. **Sửa thẳng `BuildNarrationLanguageDirective` (`internal/bridge/agy_lang.go`) cho cả `vi`, `en` và `auto`:** Ghi rõ quy tắc hành vi cụ thể ngay trong chỉ thị bơm cuối ngữ cảnh (lượt 1, `SessionStart` và mỗi chu kỳ làm mới):
   > *"Giải thích TRONG LÚC LÀM: trước mỗi đợt gọi tool sửa tệp hoặc chạy lệnh quan trọng, xuất ngay 1–2 câu văn bản ngắn (đang làm gì, vì sao, chạm tệp nào) rồi mới gọi tool — KHÔNG chạy im lặng cả chuỗi rồi mới giải thích ở cuối."*
2. **Đồng bộ mẫu `AGENTS.md`** tại `internal/bridge/templates.go`, `rules/AGENTS.md` và `AGENTS.md` gốc để cả Antigravity, Claude Code và Codex đều nhận đúng chỉ thị **In-Flight Execution Narration**.
3. **Bổ sung unit test hồi quy** `TestBuildNarrationDirectiveIncludesInFlightRule` để đảm bảo không bao giờ bị mất lại nội dung này khi chỉnh sửa sau này.

---

## 6. Đề Xuất Cải Tiến & Tối Ưu Cho Giai Đoạn Tiếp Theo

| Ưu tiên | Hạng mục | Lợi ích trực tiếp |
|---|---|---|
| **P0 (Đã làm ngay)** | Vá 4 lỗ hổng bảo mật (`NotebookEdit`, `apply_patch Delete`, `isHardSecretOrRawFile`, `SEC-SHORTCUT-02`), miễn `force_ask` cho manifest/config thường nhật trên `WF_FAST`, sửa chỉ thị giải thích trực tiếp trong lúc làm, đồng bộ `docs/CONTEXT.md` và tài liệu đồng hành. | Giảm mạnh popup thừa trên dự án tự tạo, giải thích rõ ngay trong lúc chạy, đóng 4 điểm hở bảo mật. |
| **P1 (Ngắn hạn)** | Thêm lệnh `sen doctor` (kiểm tra PATH, khóa HMAC, trạng thái hook, `harness_tamper.log`) và `sen uninstall`. | Giảm 80% sự cố cài đặt/gỡ bỏ cho người dùng mới. |
| **P1 (Ngắn hạn)** | Tách profile `web-public` vs `web-internal` (cho phép dự án web nội bộ/dashboard tắt `SEC-WEB-GUARD-01` hoặc SEO một cách tường minh mà không cần `--skip-security`). | Giảm ma sát cho ứng dụng SaaS/admin/nội bộ mà vẫn giữ chuẩn an ninh lõi. |
| **P2 (Trung hạn)** | Hỗ trợ GitLab CI trong `sen done --watch-ci` (qua `glab` CLI) song song với GitHub Actions (`gh`). | Khớp với kho chính trên GitLab của Sen-VN. |
| **P2 (Trung hạn)** | Cung cấp `sen mcp` (MCP Server nhẹ) phơi bày `sen_brief`, `sen_intake`, `sen_begin`, `sen_verify`, `sen_status`, `sen_decisions`. | Giảm lỗi thoát ký tự shell Windows (`cmd.exe` nuốt `\|`), tích hợp mượt hơn với mọi IDE AI. |
| **P3 (Dài hạn)** | Tách lõi Trọng tài (Evidence/Scope/Human Gate) khỏi gói quy chuẩn mở rộng (`SSDS`, `SEO`, `Web-Guard`) và song song hóa `tests/e2e` với binary build 1 lần (`TestMain`). | Giảm thời gian chạy `tests/e2e` trên Windows từ ~3 phút xuống <45 giây; kiến trúc module hóa bền vững. |
