# Agent guide

pkguard is a Rust workspace (`crates/pkguard-core` + `crates/pkguard`) with an Astro docs site in `site/`.

`CONTEXT.md` defines the domain language — read it before naming anything.

## Setup

```bash
brew install prek && prek install   # git pre-commit hooks (cargo fmt + clippy)
```

## Commands

```bash
cargo test --workspace                              # test
cargo clippy --workspace --all-targets --all-features --locked
cargo fmt                                           # format
cargo run -p pkguard -- scan .                      # run the CLI
cargo run -q -p pkguard -- dump-catalog > site/src/generated/catalog.json  # refresh docs data
pnpm --dir site install --frozen-lockfile && pnpm --dir site run check && pnpm --dir site run build  # site (pnpm, not npm)
node --test scripts/*.test.mjs scripts/*.test.cjs                          # release + docs-drift scripts
```

## Rules

- The docs site renders `site/src/generated/catalog.json`, dumped from the binary. If you change the CLI surface, `Manager`, or preset defaults, regenerate it — CI diffs it against a fresh dump.
- Finding codes and exit codes 0/1/2 are contracts. A new code is fine: register it in `STATIC_FINDING_CODES` (`findings.rs`; a test enforces this) and reuse an existing code or family prefix when the meaning matches. Renaming or removing a released code needs a decision.
- Adding a manager touches the README (manager list, `--fix` table, a "What it checks" section, audit-tools table) and `site/public/llms-full.txt`, which is hand-written; `scripts/docs-managers.test.mjs` fails when a manager is missing from either.
- `scan` is read-only **unless `--fix` is passed**; the default path must never open a file for writing.
- Managers live in one exhaustive `Manager` enum (`crates/pkguard-core/src/manager.rs`); add capabilities there, never in a side table. `Manager::ported()` must track the settings/advisories match arms.
- Settings checks are organized by check family (`settings/checks/`), not by manager.
- A manager's config file and format come from `Manager` (`config_format`, `write_target`). Never restate them in a check module.
- A scan must be safe on an untrusted repo. An audit command that would run repo-supplied code is switched off in `Manager::audit_argv` or `Manager::isolation_env`, and `crates/pkguard/tests/untrusted_repo.rs` proves it.
- An audit starts from the allowlist in `child_env.rs`, never the inherited environment. A credential may be passed only where the repo cannot redirect it (`advisories/isolation.rs`).
- When a switch protects against repo config, check that repo config cannot override it, on every supported major of the real tool. The command line usually wins; the environment often does not.
- Never write a setting without checking a released version of the tool accepts it. Docs describe unreleased settings, and one unknown key stops yarn and uv from running.
- The core has exactly two injection seams: `CommandRunner` (subprocesses) and `Clock` (the current date). Anything else that reaches outside the process needs a decision first.
- The docs domain is pkguard.dev.
- Lints live in the workspace `[lints]` table, not in a CI flag, so a bare `cargo clippy` matches CI. `pedantic` and `nursery` are denied. Silence a lint with `#[expect(..., reason = "...")]` at the narrowest scope that works — never a bare `#[allow]`.
