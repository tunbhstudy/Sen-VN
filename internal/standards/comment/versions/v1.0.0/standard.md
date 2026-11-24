# SEN DETAILED CODE COMMENT STANDARD (`SEN-STD-CODE-001`)
- **Standard ID:** `SEN-STD-CODE-001`
- **Version:** `1.0.0`
- **Applies To:** `DomainProfile == "code" | "web"` (diff-aware against task snapshot; zero legacy penalty)

## 1. Diff-Aware Scope & Exclusions
- Only newly created files and functions/methods/components whose line spans overlap changed lines against the task pre-edit snapshot are checked.
- Automatically excluded: generated files (`*.pb.go`, `*.gen.go`, `*.d.ts`, `*.min.js`, `next-env.d.ts`), vendor/build directories (`node_modules/`, `.next/`, `dist/`, `build/`, `vendor/`), and data/config files (`.json`, `.yaml`, `.yml`, `.toml`, `.md`, `.css`).
- Test files (`*_test.go`, `*.test.ts(x)`, `*.spec.ts(x)`, `test_*.py`) enforce `CMT-FILE-01`, `CMT-FUNC-01`, `CMT-SYNC-01`, and `CMT-NOISE-01`, and are exempt from `CMT-BLOCK-01`.

## 2. Mandatory Rules (`REQUIRED`)
- **`CMT-FILE-01` (File Header):** Every created or edited source file must begin with a meaningful header comment (`>= 15` non-space characters after comment delimiters) explaining the file's role (allowed after leading `//go:build`, shebang `#!/...`, or `'use client'`/`'use server'` directives).
- **`CMT-FUNC-01` (Function/Method/Component Doc-Comment):** Every newly added or modified function, method, class, or React component (`>= 3` body lines) must have an immediately adjacent doc-comment (`//`, `/* ... */`, `/** ... */`, `#`, or Python docstring `"""..."""`) explaining what it does and why.
- **`CMT-SYNC-01` (Doc-Comment Synchronization on Signature Edit):** When a modified function's signature (parameters or return list) changes compared to the pre-task snapshot, its doc-comment must also be updated so documentation stays accurate.
- **`CMT-BLOCK-01` (Logical Section Comments):** Any newly added or modified non-test function exceeding `25` non-blank code lines OR containing high complexity (nesting depth `>= 3`, or regex/SQL/crypto/concurrency constructs in a function `> 12` lines) must include at least `1` meaningful internal section comment per `25` non-blank lines.
- **`CMT-NOISE-01` (Anti-Noise Filter):** Rejects any doc-comment or section comment that has `< 12` meaningful UTF-8 alphanumeric characters, contains only placeholders (`TODO`, `FIXME`, `WIP`, `fix`, `update`), or merely echoes the identifier name (`< 8` extra meaningful characters after stripping identifier words).
