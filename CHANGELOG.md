# Changelog

## 0.2.0 — 2026-12-30

- Context-file check: when the scan root contains any of `AGENTS.md`,
  `SOUL.md`, `IDENTITY.md`, `USER.md`, `MEMORY.md`, `TOOLS.md`, missing
  siblings are info, empty files warnings, and files over 32 KiB
  warnings.
- Dead-link check: relative markdown links in `SKILL.md` whose target
  does not exist (code fences, inline code, and external URLs ignored).
- Prompt-injection phrase check (English + Indonesian): text telling
  the agent to ignore instructions, reveal its system prompt, hide
  actions from the user, or act secretly. Warning severity, since
  security skills discuss these phrases legitimately.
- Env-secret check: secret-looking values in real `.env*` files shipped
  inside a skill, reported masked; example/sample/template files and
  placeholder values are exempt.

## 0.1.0 — 2026-12-26

- Initial release.
- Discovers skills (directories containing `SKILL.md`) under a path.
- Structural checks: frontmatter, `name`, `description`, name/directory
  mismatch, duplicate names, symlinks, oversized files.
- Risky-content heuristics: download-and-execute, destructive `rm`,
  `chmod 777`, `sudo`, dynamic eval, base64-to-shell, reverse shells,
  credential-path references.
- Secret detection: private keys, AWS/GitHub tokens, hardcoded
  credentials, seed phrases.
- Text and JSON reports, `--fail-on` thresholds, CI-friendly exit codes.
- Zero dependencies; Python 3.10+ standard library only.
