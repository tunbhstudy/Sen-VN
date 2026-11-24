# SEN TRUST-ONCE GIT PUSH & BOUNDED AUTO-FIX CI STANDARD (`SEN-STD-CI-001`)
- **Standard ID:** `SEN-STD-CI-001`
- **Version:** `1.0.0`

## 1. Safe Scoped Staging (`CI-GIT-01`)
- `sen done --push` only executes after 100% of local gates (evidence hash-chain, requirements, tests, SEO, comments) pass.
- Stages strictly verified `scope_files` plus Sen state docs (`PROJECT_STATUS.md`, `ROADMAP.md`, `TASKS.md`, `CHANGELOG.md`, `docs/`) — never `git add -A`.
- Blocks committing secrets (`.env`, `*.pem`, `*.key`, private SSH keys).

## 2. Trust-Once Per-Project Auto-Push to `main` / `master` (`CI-GIT-02`, `CI-GIT-03`)
- Feature branches (`feat/*`, `fix/*`, etc.) push directly without human prompt.
- First push to `main`/`master` requires explicit one-time human confirmation (`sen status --approve-auto-push-main` or `sen done --push --allow-main`, intercepted by `PreToolUse` `force_ask`).
- Approval pins `git_auto_push_main: true`, normalized `origin` remote URL, and branch name into `.sen/config.json` signed with OS-level `.sen/config.hmac`.
- Subsequent `sen done --push` runs on the same project auto-push `main`/`master` with zero prompts as long as HMAC, remote URL, and branch match and no `--force` flag is used.
- Remote URL drift, `--force`, HMAC tampering, or `WF_CRITICAL` tier immediately fail-closed; revocable anytime via `sen status --revoke-auto-push-main`.

## 3. Bounded Auto-Fix CI Watch (`CI-WATCH-01`)
- Executes `gh run list`, `gh run watch`, and `gh run view --log-failed` directly via `exec.CommandContext` (passing through `GH_TOKEN`/`GITHUB_TOKEN`/`GH_HOST` solely to `gh` while scrubbing 100% of output via `redact.ScrubText`).
- Records `CI_PASS` / `CI_FAIL` into the hash-chained `evidence` ledger (`task_id="SEN-CI"`).
- Caps consecutive CI repair attempts at `3` (`[CI AUTO-FIX ROUND X/3]`); round `3/3` enters `[CI QUARANTINE 3/3]` until unlocked by human via `sen status --approve`.
