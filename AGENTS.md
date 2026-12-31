# Working on Cede

## Writing for people

Read and apply [unslop](.agents/skills/unslop/SKILL.md) before sending any Cede
text to a person. This includes chat, plans, documentation, interface labels,
help, errors, examples, screenshots, issue and milestone text, reviews, commit
messages, pull requests, release notes and the website. Review the rendered
result. Preserve commands, identifiers, quotes, licences and machine contracts.
If you cannot load the skill, say so before you publish. A lint pass cannot
substitute for reading the text.

## Checks

Read README.md and the decision records in ARCHITECTURE.md before changing behaviour.
Use GitHub issues for scope and ROADMAP.md for milestone outcomes. Keep handoffs in
ignored brief.md and progress.md, out of commits.

- Cede owns host admission and enforcement, not agent orchestration or the choice of
  model, provider or subscription. See "What belongs elsewhere" in VISION.md. Never fall back
  to an unrestricted launch. Keep observed facts separate from inferred outcomes.
- Keep command output intact. Never put raw arguments, environment, or captured output
  in receipts. Test JSON via the public executable with private, temporary state.
- Verification commands:
  - Focused tests run one Rust target or filter while iterating, for example `cargo test --locked --test scheduler <filter>` or `cargo test --locked --test policy <filter>`.
  - Fast checks run `scripts/test-fast` for `cargo fmt --check`, `scripts/check-copy`, and the portable deterministic targets `--lib`, `--test policy`, and `--test scheduler`, with optional `cargo test` filter arguments.
  - Full checks run `scripts/check` for formatting, Clippy pedantic, the locked build, all Rust tests, ShellCheck, and `scripts/check-copy`. On Linux with a systemd user session, run `scripts/check --linux` to add the `verify-cede` cleanup test and the real scope and service suites `tests/linux.sh`, `tests/service.sh`, `tests/service-guard.sh`, and `tests/work-group.sh`. CI also runs `cargo deny --all-features check`, `cargo machete`, and `gitleaks`.
  - Real app checks run [verify-cede](.agents/skills/verify-cede/SKILL.md) against `target/debug/cede` after changing CLI, service, scope, queue, cancel, or receipt behaviour, and before opening a PR. Update its steps in the same PR if a change makes any step wrong.
- Keep policy code independent of the OS. Add a failing public example before a fix.
  For policy changes, compare the implementation with the capacity contract.
- No privileged setup, global policy change, real stress load or VM lifecycle changes
  in tests. New backends must prove enforcement independently.
- Keep portable receipt reading and scanning independent of Linux so offline
  `doctor`, `status`, `inspect`, and `explain` work on macOS and Windows. Preserve
  the exit-code contract, schema 3 receipt compatibility, and the separation
  between live enforced limits and historical check-time limits. Report older
  receipt schemas clearly without modifying or deleting those files.
- Respect the user's terminal font and colour scheme in the raw CLI, and never
  rely on colour alone to convey state or permission. For any future GUI, desktop
  app, embedded web UI, or website, bundle and ship self-hosted Paper Mono and any
  chosen web or app sans fonts with their licence files rather than relying on
  local font installation or external CDNs. Never name external visual
  inspirations in Cede docs or copy.

Read [docs/PRODUCT.md](docs/PRODUCT.md), [docs/DESIGN.md](docs/DESIGN.md), and [docs/SECURITY.md](docs/SECURITY.md) for scope, terminal and UI rules, and the threat model.
