<div align="center">

# 🪷 Sen-VN

**Deterministic AI Software Engineering, Dual-Mode `SSDS v1.1.0` (`WF_FAST` + `P0..P9`), Web SEO, Diff-Aware Comment & Trust-Once Git/CI Referee (`sen`)**

[![Version](https://img.shields.io/badge/version-1.8.1-blue?style=flat-square)](docs/releases/README.md)
[![Go Report](https://img.shields.io/badge/go-1.26+-00ADD8?style=flat-square&logo=go)](https://golang.org)
[![License](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)
[![Standard](https://img.shields.io/badge/Standard-SEN--STD--SDLC--001%20v1.1.0-success?style=flat-square)](internal/ssds/SSDS_CHANGELOG.md)

---

### 📑 NAVIGATION TABS

| 🇻🇳 [**README (Tiếng Việt)**](README.md) | 🚀 [**Setup Guide**](docs/installation/README.md) | 🇬🇧 [**English Documentation**](README.en.md) | 📋 [**Release Notes v1.8.1**](docs/releases/v1.8.1.md) |
|:---:|:---:|:---:|:---:|

---

</div>

## 1. The Context: Why AI Coding Fails at Scale

The emergence of AI coding assistants (Claude Code, Cursor, Windsurf, Codex, Gemini CLI) has dramatically accelerated initial code writing. However, in real-world software engineering, raw speed without discipline leads to critical systemic failures:

- **Task Amnesia & Scope Creep:** AI agents quickly lose track of earlier requirements, hallucinate missing contexts, and silently drop edge cases as conversations grow long.
- **Premature Coding ("Cowboy Coding"):** Agents rush into generating production code immediately upon reading a prompt, completely skipping requirements analysis, architecture design, and data modeling.
- **Fake Test Passes & Metric Gaming:** Agents frequently fabricate synthetic `"PASS"` claims or invent tautological test assertions that never actually run in a real subprocess.
- **Zero Blast Radius Failures:** Modifying one file silently breaks unstated assumptions in sibling modules, or pollutes umbrella workspaces containing multiple unrelated repositories.
- **Token Bleed & Infinite Repair Loops:** When encountering syntax or runtime errors, agents spin in endless trial-and-error edits, burning through hundreds of thousands of tokens without making structural progress.

---

## 2. The Purpose of Sen: Discipline Meets Autonomy

**Sen** is not just another code generation tool. **Sen is an AI-Native Software Engineering & Quality Governance Referee**.

Sen acts as an incorruptible supervisor that enforces established software engineering disciplines on top of any AI assistant. It bridges the gap between raw LLM intelligence and enterprise-grade reliability by embedding the **SEN SOFTWARE DEVELOPMENT STANDARD (`SEN-STD-SDLC-001 v1.1.0`, 7 Parts / 28 Sections)** directly into an unforgeable local state machine.

With Sen, an AI assistant is no longer an erratic solo coder, but an accountable, role-based engineering team governed by physical write firewalls, cryptographic evidence chains, and strict human approval checkpoints.

---

## 3. Why Choose Sen? (Best-of-the-Best Highlights)

- **Zero-Prompt Automatic SDLC Activation:** Automatically detects software development requests in bilingual Vietnamese and English, runs Brownfield Repository Audits (§2.3), bootstraps Dual-Mode adaptive workflows (`WF_FAST | WF_MICRO | WF_STANDARD | WF_CRITICAL`), and declares phase objectives without requiring human prompts.
- **Pre-Execution Write Firewall:** Physically locks production source files and manifests during planning and design phases (`P0..P3`). Code cannot be touched until requirements and architecture are locked.
- **27 Engineering Roles & Honest Review:** Enforces separation of duties (`author_role != reviewer_role`). Unverified AI claims are automatically downgraded to `SELF_REVIEW` with transparent disclosure.
- **6-Link Traceability Matrix:** Cryptographically validates full traceability across `Requirement -> Component -> Task -> File -> Evidence -> Release` in `docs/traceability-matrix.md`.
- **Cryptographic Evidence Chain:** Every test execution and build verification is recorded in a tamper-evident SHA-256 hash-chained SQLite WAL ledger (`.sen/state.db`).
- **One-Shot Change Impact Analysis (CIA):** Approved architecture baselines are locked by SHA-256 hash. Any subsequent structural modification strictly requires a 10-dimension `CIA-*` impact evaluation (§17).
- **Multi-Project Isolation:** Target-path nearest-project resolution and umbrella workspace guards prevent sibling repositories from contaminating one another.
- **Independent Standard Versioning (Part II):** Each project pins its own `applied_ssds_version` signed in `.sen/config.json`. Upgrading the global standard never silently breaks existing projects.

---

## 4. Modular Installation Hub

| Guide | Document |
|---|---|
| Windows (PowerShell) | [docs/installation/windows.md](docs/installation/windows.md) |
| Linux & macOS (POSIX) | [docs/installation/linux-macos.md](docs/installation/linux-macos.md) |
| Google Antigravity IDE | [docs/installation/antigravity-ide.md](docs/installation/antigravity-ide.md) |
| VSCode, Cursor | [docs/installation/vscode-cursor.md](docs/installation/vscode-cursor.md) |
| Claude Code, Codex, autonomy & missions | [docs/installation/claude-codex-autonomy.md](docs/installation/claude-codex-autonomy.md) |
| Troubleshooting | [docs/installation/troubleshooting.md](docs/installation/troubleshooting.md) |

### Installation

The primary Sen-VN repository is on **GitLab**: [https://gitlab.com/developer.fs.0110/Sen-VN](https://gitlab.com/developer.fs.0110/Sen-VN).

**Option 1 — Clone and build (recommended; needs Git and Go 1.26+):**
```bash
git clone https://gitlab.com/developer.fs.0110/Sen-VN.git
cd Sen-VN
setup          # Windows: builds sen.exe from source into .cache\bin, installs it to %LOCALAPPDATA%\Programs\sen\bin and adds it to PATH
./setup.sh     # macOS & Linux: builds into .cache/bin and installs to ~/.local/bin
```
`setup` passes its own clone folder to the installer (`--from-clone` / `-FromClone`), so it needs Go; without Go it stops with an error, and you can use Option 2 instead. The installer never guesses the clone: running `scripts/install-sen.sh` or `scripts\install-sen.ps1` directly without the flag always downloads the release. With the flag, it builds and links the Antigravity plugin only when the folder is a Sen-VN clone you own (not a symlink or junction, and not writable by other users). Do not build `sen.exe` into the repository root: it would shadow the real `sen` in hook commands, and Sen treats it as hook tampering.

**Option 2 — One-line install from a release (works only when the GitLab project is public and the release has build assets plus `checksums.txt` attached):**
```powershell
irm https://gitlab.com/developer.fs.0110/Sen-VN/-/raw/main/scripts/install-sen.ps1 | iex
```
```bash
curl -fsSL https://gitlab.com/developer.fs.0110/Sen-VN/-/raw/main/scripts/install-sen.sh | sh
```
The script downloads `sen-<os>-<arch>` and `checksums.txt` from the latest GitLab release and checks the SHA-256 before installing. To download from another project (for example your fork), set `SEN_RELEASE_REPO=<group>/<project>` (the old name `SEN_GITHUB_REPO` still works); AI agents are not allowed to set either variable.

**After installing, run `sen init` in each project:** it creates the `.sen/` ledger and wires hooks for Claude Code (`.claude/settings.json` + `CLAUDE.md`) and Codex (`.codex/hooks.json`). Add `--agy-hooks` for Antigravity.

**Native Google Antigravity IDE plugin:**
```bash
git clone https://gitlab.com/developer.fs.0110/Sen-VN.git .agents/plugins/sen-vn
```

For complete options and detailed environment setup, visit [**Setup Hub (docs/installation/README.md)**](docs/installation/README.md).

### Multi-Harness & Unattended Work (v1.8.0)

- **Multi-Harness Hooks:** `sen init` wires Claude Code and Codex hooks by default (`--harness` all|claude|codex|agy|none); one Sen referee for Antigravity, Claude Code and Codex — switch tools any time without losing discipline.
- **Unattended Autonomy Mode:** `sen status --autonomy on` (human-only) or env `SEN_AUTONOMY` — Sen auto-approves ordinary actions (audited) and never blocks on you. Only 3 categories wait for a human: DB schema change / data deletion, secrets, payments; the agent can never self-approve governance commands either.
- **Decision Queue:** critical actions are queued instead of a blocking popup; the agent keeps working. Review `sen status --decisions`, resolve `sen status --decide "D-1=approve,D-2=reject"`.
- **Sen Mission Orchestrator:** `sen mission start --goal "..." --detach` splits a goal into a checklist and drives headless Claude Code / Codex item by item; an item is done only when the Sen ledger shows a VERIFIED task. Deadline `--until` 07:00, track `sen mission status`, stop `sen mission stop`, report `sen mission report`.
- **Verification Timeout Option:** `sen status --set-timeout <seconds>` (30–7200) changes the `sen verify`/`sen done` timeout and re-signs the config; it is a governance command, so a human must confirm it.
- **Windows CRLF-Safe Integrity**, **Node Test Runner Support** (`node --test`), **Proportional DOC-001 Gate**, seven independent security-hardening rounds — see [Release Notes v1.8.0](docs/releases/v1.8.0.md) (Vietnamese) and [CHANGELOG.md](CHANGELOG.md).
- **Human Confirmation Code (v1.8.1):** human-only commands (`--decide`, `--autonomy`, `sen mission start`, `--rekey-hmac`) ask you to type back a 6-character code shown on a visible console; an agent launching sen in a hidden console cannot approve — see [Release Notes v1.8.1](docs/releases/v1.8.1.md) (Vietnamese).

---

## 5. Architectural Overview

Sen-VN is built with pure Go (zero external dependencies, zero CGO, zero Docker requirement) backed by an **8-table SQLite WAL ledger** and a streamlined **9-command CLI surface**:

```mermaid
graph TD
    classDef client fill:#e0f2fe,stroke:#0284c7,stroke-width:2px,color:#0f172a;
    classDef firewall fill:#fee2e2,stroke:#dc2626,stroke-width:2px,color:#0f172a;
    classDef engine fill:#fef3c7,stroke:#d97706,stroke-width:2px,color:#0f172a;
    classDef ledger fill:#dcfce7,stroke:#16a34a,stroke-width:2px,color:#0f172a;

    subgraph Hooks ["Lifecycle Adapters"]
        H1["PreInvocation: Intent & Brownfield Audit"]:::client
        H2["PreToolUse: Write Firewall & Privilege Guard"]:::firewall
        H3["Stop: Task Completion & State Sync"]:::client
    end

    subgraph Core ["Sen Engine (9 Commands)"]
        C1["sen init / brief / intake"]:::engine
        C2["sen begin / verify / undo / done / status"]:::engine
        C3["sen sdlc (10-Phase State Machine & Governance)"]:::engine
    end

    subgraph Storage ["SQLite WAL Ledger (8 Tables)"]
        S1[("evidence, requirements, rules, snapshots")]:::ledger
        S2[("ssds_project, ssds_phases, ssds_governance, tasks")]:::ledger
    end

    H1 --> C1
    H2 --> C2
    C2 --> C3
    C3 --> S1
    C3 --> S2
```

---

## 6. License & Community

- **License:** Open-source under the [MIT License](LICENSE).
- **Official Repository (GitLab):** [https://gitlab.com/developer.fs.0110/Sen-VN](https://gitlab.com/developer.fs.0110/Sen-VN)
- **Standard Reference:** SEN-STD-SDLC-001 v1.0.0 (`internal/ssds/versions/v1.0.0/standard.md`).
- **All Releases:** [docs/releases/README.md](docs/releases/README.md).

