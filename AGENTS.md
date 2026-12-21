# Working on Cede

Read README.md and the decision records in ARCHITECTURE.md before changing behaviour.
Use GitHub issues for scope and ROADMAP.md for milestone outcomes. Keep handoffs in
ignored brief.md and progress.md, out of commits.

- Cede owns host admission and enforcement, not agent orchestration. Never fall back
  to an unrestricted launch. Keep observed facts separate from inferred outcomes.
- Keep command output intact. Never put raw arguments, environment, or captured output
  in receipts. Test JSON via the public executable with private, temporary state.
- Use cargo fmt --check, cargo clippy --all-targets --all-features -- -D warnings,
  and cargo test --locked. Follow README.md for real Linux acceptance checks.
- No privileged setup, global policy change, real stress load or VM lifecycle changes
  in tests. New backends must prove enforcement independently.
