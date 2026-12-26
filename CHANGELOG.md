# Changelog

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
