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

- Cede owns host admission and enforcement, not agent orchestration. Never fall back
  to an unrestricted launch. Keep observed facts separate from inferred outcomes.
- Keep command output intact. Never put raw arguments, environment, or captured output
  in receipts. Test JSON via the public executable with private, temporary state.
- Run `scripts/check`. On Linux with a user manager, run `scripts/check --linux`.
  Keep policy code independent of the OS. Add a failing public example before a fix.
  For policy changes, compare the implementation with the capacity contract and
  show which incorrect decision the tests catch.
- No privileged setup, global policy change, real stress load or VM lifecycle changes
  in tests. New backends must prove enforcement independently.
