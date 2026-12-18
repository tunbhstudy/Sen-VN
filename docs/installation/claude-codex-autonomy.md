# Claude Code, Codex, chế độ tự hành & `sen mission` (v1.8.1)

Tài liệu này dành cho người dùng Sen-VN muốn:

- dùng cùng một trọng tài Sen cho **Antigravity, Claude Code và Codex**, và đổi qua lại bất kỳ lúc nào;
- giao việc rồi **rời máy bất cứ lúc nào** mà agent vẫn làm tiếp, không đứng chờ hộp thoại xin quyền;
- chỉ phải tự duyệt **3 nhóm quyết định thật sự quan trọng**: đổi schema DB / xóa dữ liệu, secret, thanh toán.

---

## 1. Nối hook cho từng harness

Chạy trong thư mục dự án (chạy lại an toàn, không ghi đè hook riêng của bạn):

```bash
sen init                      # mặc định --harness all = Claude Code + Codex
sen init --harness agy        # thêm Antigravity (hook camelCase)
sen init --harness none       # không nối hook
```

| Harness | Tệp được ghi | Ghi chú |
|---|---|---|
| Claude Code | `.claude/settings.json` (hooks), `CLAUDE.md` chứa `@AGENTS.md` | Hook: SessionStart, UserPromptSubmit, PreToolUse (Bash, PowerShell, Edit, Write, MultiEdit, NotebookEdit), Stop. |
| Codex | `.codex/hooks.json` | Codex yêu cầu **tin cậy dự án và hook một lần**: mở dự án bằng Codex và chấp nhận. `sen mission` tự truyền `--dangerously-bypass-hook-trust` khi chạy `codex exec`. |
| Antigravity | `.agents/hooks.json` | Như các phiên bản trước. Antigravity chưa có CLI headless nên chưa dùng được làm agent cho `sen mission`. |

Agent không thể tự sửa các tệp cấu hình hook trên (Sen chặn cả ghi tệp lẫn lệnh shell ghi vào chúng).

---

## 2. Chế độ tự hành (Unattended Autonomy Mode)

Bật cho một dự án (**chỉ người dùng được chạy** — agent gọi lệnh này sẽ bị hỏi lại/chặn):

```bash
sen status --autonomy on      # tắt: sen status --autonomy off
```

Hoặc bật tạm cho một phiên bằng biến môi trường `SEN_AUTONOMY=on` (`sen mission` tự đặt biến này cho agent con).

Khi bật:

| Loại thao tác | Hành vi |
|---|---|
| Sửa mã, chạy test, lệnh thường | Tự cho phép, ghi vết vào nhật ký (`auto_approved`). |
| **Đổi schema DB / xóa dữ liệu** (migration, `.sql`, `schema.prisma`, lệnh `DROP`/`ALTER`, xóa `.db`/`data/`/`uploads/`…) | **Hoãn** vào hàng đợi quyết định; agent làm tiếp phần khác. |
| **Secret** (`.env*`, khóa, `secrets/`, `wrangler secret`, `gh secret`…) | **Hoãn**. |
| **Thanh toán** (tệp/thư mục payment, billing, checkout, stripe, vnpay, momo, zalopay…; gọi API thanh toán) | **Hoãn**. |
| Tự phê duyệt quản trị Sen (`--approve`, `--skip-*`, `--sync-baseline`, `--allow-main`…) | **Từ chối** (agent không được tự nới luật). |

Agent nhận thông điệp `[SEN AUTONOMY] Deferred D-n …` và được dặn không thử lại hay lách luật.

> **Mẹo cho dự án do Sen tự tạo từ đầu (Greenfield / cá nhân):**
> - Ở chế độ mặc định (`WF_FAST`), Sen đã miễn hộp thoại xin duyệt cho các tệp manifest/cấu hình phát triển thường nhật (`package.json`, `go.mod`, `tsconfig.json`, `vite.config.*`, `tailwind.config.*`, `.env.example`...).
> - Nếu bạn muốn Sen **không bao giờ dừng hỏi quyền** cả khi sửa test cũ (`--allow-edit-tests`), xóa tệp thường (`--allow-delete`) hoặc sửa tệp trọng yếu phi-bí-mật (`auth`, `config`...), hãy tự gõ **`sen status --autonomy on`** một lần trong terminal của dự án đó. Mọi thao tác thường sẽ tự chạy kèm nhật ký kiểm toán, chỉ 3 nhóm thực sự nguy hiểm (schema DB/xóa dữ liệu, secret, thanh toán) mới xếp vào hàng chờ `.sen/decisions.json`.

### Hàng đợi quyết định (Decision Queue)

```bash
sen status --decisions                          # xem danh sách chờ duyệt
sen status --decide "D-1=approve,D-2=reject"    # duyệt từng mục
sen status --decide "all=approve"               # duyệt tất cả mục đang chờ
```

Sau khi duyệt, lần sau agent thực hiện đúng thao tác đó sẽ được cho phép (hoặc bị từ chối nếu bạn reject).

---

## 3. Giao việc dài: `sen mission`

```bash
# Giao mục tiêu, chạy nền, dừng muộn nhất 07:00 sáng
sen mission start --goal "Xây dựng trang quản trị đơn hàng theo docs/spec.md" --until 07:00 --detach

# Hoặc dùng checklist có sẵn (mỗi dòng "- [ ] việc" hoặc "1. việc")
sen mission start --spec docs/plan.md --agents codex,claude --detach

sen mission status      # checklist hiện tại
sen mission stop        # dừng an toàn sau lượt agent đang chạy
sen mission report      # ghi & in .sen/mission/<id>/REPORT.md
sen mission run <id>    # tiếp tục (sau khi duyệt quyết định hoặc sau khi dừng)
sen mission list
```

Cách hoạt động:

1. Nếu chỉ có `--goal`, agent đầu tiên lập checklist (không được sửa tệp ở bước này).
2. Mỗi mục được giao cho agent headless (`claude -p` hoặc `codex exec`) kèm tiền tố mã task bắt buộc, ví dụ `M230000-03-…`.
3. Mục chỉ **xong** khi sổ cái Sen có task với tiền tố đó ở trạng thái **VERIFIED** và không còn task OPEN — lời "đã xong" của agent không được tính.
4. Hết hạn mức (rate/usage limit) → chuyển sang agent kế tiếp, không tính là một lần thử; nếu mọi agent đều hết hạn mức thì chờ rồi chạy tiếp.
5. Thất bại 3 lần → `sen undo` các task dở dang của mục đó và đánh dấu **QUARANTINED**, chuyển sang mục sau.
6. Mục tạo ra quyết định chờ duyệt mà chưa VERIFIED → **BLOCKED_ON_DECISION**; duyệt xong chạy `sen mission run` để làm tiếp.
7. Nếu kho Git sạch, mission làm việc trên nhánh riêng `sen/mission-<id>` (tắt bằng `--no-branch`). Mission không push/deploy.

### Quyền của agent headless (`--permission`)

| Giá trị | Claude Code | Codex |
|---|---|---|
| `safe` (mặc định) | `--permission-mode acceptEdits` + danh sách lệnh an toàn (sen, go/npm/node/pytest test, git đọc/commit…). Lệnh ngoài danh sách bị từ chối (không có ai bấm duyệt). | `--sandbox workspace-write` (sandbox thường chặn mạng → `npm install` có thể thất bại). |
| `bypass` | `--permission-mode bypassPermissions` | `--dangerously-bypass-approvals-and-sandbox` |

Ở cả hai chế độ, hook Sen vẫn kiểm soát từng thao tác: 3 nhóm quan trọng luôn bị hoãn chờ bạn. Dùng `bypass` khi dự án cần công cụ ngoài danh sách an toàn và bạn tin tưởng máy đang chạy.

### Agent tùy chỉnh

Người dùng (không phải agent) có thể khai báo agent khác trong `.sen/mission/agents.json`:

```json
[{ "name": "mycli", "command": ["mycli", "run", "--cwd", "{dir}", "{prompt}"] }]
```

Rồi chạy `sen mission start --agents mycli,claude ...`.

---

## 4. Lưu ý bảo mật

- **Lệnh chỉ dành cho người** — `sen status --decide`, `sen status --autonomy`, `sen mission start|run` — được chính `sen` từ chối nếu không chạy từ **terminal tương tác** hoặc nếu đang ở trong một mission. Bạn phải tự gõ trong terminal; agent không thể chạy thay, kể cả khi đã được bạn bấm "cho phép" trong IDE.
  - Git Bash/mintty trên Windows không được coi là terminal (stdin là pipe): hãy gõ lệnh trong Windows Terminal, PowerShell, cmd hoặc terminal tích hợp của IDE. Vì lý do này, `sen mission start` cũng không chạy được từ Task Scheduler hay CI. Hãy tự khởi động mission trong terminal với `--detach`.
- `.sen/decisions.json` được **ký HMAC** bằng khóa dự án lưu ngoài workspace (cùng khóa với `.sen/config.hmac`). Nếu tệp bị sửa tay hoặc mất chữ ký, mọi quyết định đã duyệt bị hạ về PENDING, và `sen status --decisions` hiện cảnh báo để bạn duyệt lại.
- Khi tự hành đang bật, các cờ quản trị (`--approve`, `--skip-*`, `--sync-baseline`, `--allow-main`…) cũng phải do bạn tự gõ trong terminal. Quyết định loại này trong hàng đợi chỉ là lời nhắc: hãy tự chạy lệnh đó.
- `sen verify`, `sen done` và mỗi lượt mission đều kiểm tra hook Sen còn nguyên trong `.claude/settings.json`, `.codex/hooks.json` (và `.agents/hooks.json` nếu đã nối), đồng thời kiểm tra cấu hình Claude không đặt `disableAllHooks` hay biến `SEN_*`. Nếu bị gỡ, mọi thứ dừng lại cho tới khi bạn chạy lại `sen init`. Chi tiết kiểm tra:
  - Hook phải **khớp đúng mẫu** do `sen init` sinh: đúng lệnh, matcher không hẹp hơn mẫu, timeout ≥ 5 giây, không có khóa lạ như `async`.
  - `~/.claude/settings.json` và `config.toml` của Codex (trong dự án lẫn toàn cục, gồm cả `CODEX_HOME`) không được tắt hook.
  - Hook SessionStart, UserPromptSubmit và Stop cũng chạy kiểm tra này. Mọi vấn đề được ghi vào `.sen/harness_tamper.log` (nhật ký "dính"): tắt hook rồi khôi phục trước khi verify vẫn bị chặn. Nhật ký chỉ được xóa khi **bạn** chạy lại `sen init` trong terminal tương tác; agent chạy `sen init` chỉ khôi phục hook, không xóa được dấu vết. Từ bản sau v1.8.1, `sen init` luôn in `Harness tamper log cleared (...)` khi đã xóa, hoặc `Harness tamper log NOT cleared (...)` kèm lý do khi chưa xóa.
- Agent tùy chỉnh trong `agents.json`: không đặt `{prompt}` trong lệnh chạy qua shell (`powershell -Command`, `cmd /c`, tệp `.cmd/.bat`). Hãy bỏ `{prompt}` để Sen gửi prompt qua stdin.
- Bổ sung từ vòng rà soát 5:
  - Chế độ tự hành đã bật (đã ký) không thể bị tắt bằng biến môi trường. Một dự án con nằm trong dự án cha đang tự hành cũng được coi là tự hành.
  - Hook PreToolUse không phải của Sen, hoặc bất kỳ hook PermissionRequest nào, trong cấu hình Claude/Codex bị coi là can thiệp, vì chúng có thể sửa lệnh hoặc tự duyệt sau khi Sen đã kiểm. Nếu bạn cần hook riêng, hãy dùng PostToolUse.
  - Nếu gốc dự án có tệp `sen.cmd`/`sen.exe`, Windows sẽ ưu tiên chạy tệp đó thay cho bản trên PATH, nên Sen coi đó là can thiệp.
  - Sen giữ một bản sao danh sách harness và nhật ký can thiệp ở thư mục khóa nằm ngoài workspace.
  - Muốn bỏ một harness đã nối (ví dụ chỉ dùng Claude), hãy xóa cả `.sen/harness.json` lẫn tệp `*.harness.json` tương ứng trong thư mục khóa, rồi chạy lại `sen init --harness claude`.
  - `node --test` trong `sen verify` chỉ nhận danh sách cờ được phép: `--test`, `--test-name-pattern`, `--test-concurrency`, `--test-timeout`, `--test-force-exit`, `--no-warnings`, `--enable-source-maps`, `--experimental-test-coverage` và các cờ strip-types. Các biến `NODE_*` (trừ `NODE_ENV`, `NODE_EXTRA_CA_CERTS`) bị loại khỏi môi trường.
  - Lần đầu nâng cấp, tệp `decisions.json` cũ chưa có chữ ký nên mọi phê duyệt cũ bị hạ về PENDING; bạn duyệt lại một lần. Nếu không đọc hay tạo được khóa HMAC, mọi thao tác quan trọng bị chặn (fail-closed).
- Bổ sung từ vòng rà soát 6:
  - Khi bạn bật tự hành bằng `sen status --autonomy on`, trạng thái được sao vào thư mục khóa ngoài workspace. Sửa hay giả mạo `.sen/config.json` không tắt được tự hành; chỉ `sen status --autonomy off` do bạn gõ mới tắt.
  - Thư mục khóa và thư mục home được lấy qua API hồ sơ của hệ điều hành, không dựa vào biến `APPDATA`/`USERPROFILE`/`HOME`. Nếu không xác định được, Sen từ chối thay vì dùng khóa trong dự án.
  - Dự án con chỉ thừa hưởng tự hành của dự án cha trong **cùng kho git**; thư mục Workspace nằm phía trên kho không lan xuống.
  - Lệnh hook phải gọi `sen` trần, đúng tệp `sen` đang chạy, hoặc bản cài trong Program Files.
  - Lệnh chỉ đọc biến `CODEX_HOME`/`CLAUDE_CONFIG_DIR` được phép; gán giá trị cho chúng thì bị chặn.
- Bổ sung từ vòng rà soát 7: đường dẫn dự án được chuẩn hóa qua API đường dẫn vật lý cuối cùng của Windows. Mở dự án qua ổ `subst` hay ổ mạng ánh xạ vẫn dùng đúng khóa, trạng thái tự hành và danh sách harness của đường dẫn thật. Với dự án từng mở qua ổ mạng ánh xạ, khóa cũ được tự di trú; nếu không, hãy tự chạy `sen status --rekey-hmac` một lần.
- Bổ sung sau vòng 7:
  - Nếu `.sen/config.json` đã ký nhưng không xác minh được (bị sửa tay, hoặc khóa OS đã mất), Sen không còn coi là "tự hành tắt". Mọi lệnh quản trị chạy không có terminal (của agent, script, mission) đều bị từ chối, như khi đang tự hành. Bạn vẫn chạy được các lệnh này từ terminal thật.
  - Đổi thời gian chờ của `sen verify`/`sen done` bằng `sen status --set-timeout <giây>` (30–7200), không sửa tay `.sen/config.json`. Đây là lệnh quản trị: agent phải xin xác nhận, và khi đang tự hành thì chỉ bạn chạy được.
  - Lệnh `sen status --rekey-hmac` chỉ dành cho cấu hình kiểu cũ thiếu `.sen/config.hmac`. Nó từ chối ký lại một `config.json` bị sửa tay.
  - Từ v1.8.1, `sen status --rekey-hmac` luôn phải do bạn gõ trong terminal thật (ngoài mission), kể cả khi tự hành đang tắt. Agent hay script không còn tự ký lại được cấu hình kiểu cũ.
  - Từ v1.8.1, "terminal thật" nghĩa là console thật (Windows Terminal, PowerShell, cmd, terminal tích hợp của IDE). Chuyển hướng stdin từ `NUL` hay `/dev/null`, từ tệp hoặc từ pipe đều không được tính. `winpty` không còn được chấp nhận vì nó chạy sen trong một console ẩn.
  - Từ v1.8.1, mỗi lệnh chỉ dành cho người (`--decide`, `--autonomy`, `mission start|run`), `--rekey-hmac` và lệnh quản trị khi đang tự hành sẽ in ra một **mã xác nhận ngẫu nhiên 6 ký tự**. Bạn gõ lại mã đó rồi nhấn Enter trong vòng 120 giây. Mã được in thẳng ra console, không ra stdout. Nếu cửa sổ console cổ điển bị ẩn, bị thu nhỏ hoặc không ở foreground, lệnh bị từ chối trước khi mã hiện ra. Nhờ vậy agent tự mở `sen` trong console ẩn (ví dụ `Start-Process -WindowStyle Hidden`) không tự duyệt được. Hook của Sen cũng coi việc mở `sen` qua `Start-Process`, `start`, `conhost`, `winpty` là lệnh chỉ dành cho người.
- Khuyến nghị: cài `sen` vào Program Files. Bản cài mặc định nằm trong `%LOCALAPPDATA%`, thư mục mà tài khoản của bạn (và agent) ghi được, nên agent có thể thay chính `sen.exe` mà Sen không tự phát hiện được.
- Giới hạn còn lại (rà soát vòng 5–7 xếp mức Medium/Low; chấp nhận theo thiết kế):
  - Bản `sen` trần được tra theo PATH. Nếu một thư mục người dùng ghi được nằm trên PATH, agent có thể đặt bản giả ở đó. Nên cài sen vào Program Files hoặc giữ PATH sạch.
  - Hook trong plugin Claude Code hoặc frontmatter của skill/agent (`.claude/agents`, `.claude/skills`) chưa được kiểm.
  - Xóa `decisions.json` hoặc khôi phục bản cũ hơn sẽ xóa nhật ký tự cho phép; phê duyệt nguy hiểm không bị mở khóa.
  - Chưa xác nhận Codex có cần bật cờ tính năng hook trong `config.toml` hay không. Nếu Codex không chạy hook, hãy kiểm tra cấu hình Codex của bạn.
  - Khôi phục một bản `decisions.json` cũ hơn (đã ký) có thể đưa lại các phê duyệt cũ. Mức rủi ro thấp: đó vẫn là phê duyệt do chính bạn đưa ra.
  - `--test-name-pattern` vẫn được phép nên có thể lọc bớt test. `sen verify` chứng minh "các test này đã chạy", không chứng minh yêu cầu đã đúng.
  - Một agent tự tạo terminal giả (PTY/ConPTY) mà nó đọc và ghi được, hoặc bơm phím vào console (WriteConsoleInput), vẫn có thể đọc mã xác nhận và gõ lại. Với ConPTY (Windows Terminal, terminal IDE), Sen không đo được trạng thái hiển thị của cửa sổ. Mã xác nhận nâng rào chắn chứ không phải ranh giới tuyệt đối.
  - Agent chạy cùng tài khoản hệ điều hành về lý thuyết đọc được khóa HMAC. Hook chặn lệnh shell trỏ vào thư mục `sen-vn/keys`, nhưng đó là bộ lọc theo mẫu, không phải ranh giới tuyệt đối.
  - Các bộ chặn lệnh trong hook dựa trên mẫu (regex) nên có thể bị lách bằng cách gián tiếp tinh vi. Lớp bảo vệ cuối là kiểm tra trong chính tiến trình `sen` và kiểm tra hook khi verify/done.
  - Approve một quyết định là duyệt mọi thao tác cùng loại lên đúng đích đó, nên hãy đọc kỹ đích trước khi duyệt.
  - Bản cài mặc định `%LOCALAPPDATA%\Programs\sen\bin\sen.exe` nằm trong thư mục tài khoản của bạn ghi được, nên agent cùng tài khoản có thể thay chính tệp thực thi.
  - Thư mục cấu hình IDE/harness (`.vscode`, `.idea`, `.claude`, `.codex`, `.cursor`, `.windsurf`) không nằm trong bộ quét phạm vi để tránh báo nhầm. Sen vẫn kiểm tệp hook của Claude/Codex, nhưng không kiểm các tệp có thể tự chạy như `.vscode/tasks.json` hay `.claude/agents`, `.claude/skills`. Hãy xem lại các thư mục này trước khi mở dự án sau một phiên chạy không người trực.
  - Để chạy không người trực an toàn nhất, hãy dùng tài khoản OS hoặc container riêng cho agent.
- Nhật ký chi tiết: `.sen/mission/<id>/runner.log`; trạng thái: `mission.json`, `MISSION.md`.
- Trước khi push/deploy kết quả của mission, vẫn phải qua `security-audit` và `sen done` như quy trình thường.
