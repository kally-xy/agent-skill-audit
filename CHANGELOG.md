# Changelog

## Unreleased

- Two new routing/memory checks (warnings). Memory poisoning: a
  skill planting instruction-like content in persistent memory
  (`MEMORY.md`/`AGENTS.md`/`SOUL.md`/agent memory), saving a command
  for future sessions, or writing to memory secretly is flagged;
  storing facts/preferences at the user's request or with consent,
  and negation guardrails, are not. Trigger abuse: an unqualified
  universal trigger (every/all/any task or conversation, whatever
  the user asks), always-active claims, hidden triggers, and
  priority claims over all other skills are flagged; domain-scoped
  breadth, mandatory-before-one-tool, and superseding one named
  predecessor are not. Dogfooding on a real 405-skill collection
  flags 2 memory-poisoning lines (both genuinely plant standing
  instructions in `AGENTS.md` for a reviewer to judge) and no
  trigger abuse.
- SARIF output: `--format sarif` renders the report as SARIF 2.1.0
  for GitHub code scanning and similar dashboards — one rule per
  finding code, one result per finding, `error`/`warning`/`info`
  mapped to SARIF `error`/`warning`/`note`, file and line locations
  where known, and the baseline fingerprint as each result's
  `partialFingerprints` entry so dashboards can track a finding
  across runs. Baseline suppression applies as usual, with the
  suppressed/stale counts carried in the run properties. Also
  available as `build_sarif()` for library use.
- Baseline suppression: `--write-baseline FILE` records all current
  findings as accepted in a JSON baseline, and `--baseline FILE`
  hides accepted findings on later scans so only new ones are
  reported and drive the exit code. Findings are identified by a
  fingerprint of skill, code, path, and message with line numbers
  normalised away (moving code does not resurrect an accepted
  finding), and identical findings are counted rather than
  deduplicated. The summary reports suppressed and stale baseline
  entries; a missing or malformed baseline is a usage error
  (exit 2), never a silent pass.
- New lethal-trifecta check (warning): a skill that at once can reach
  private data (secret-bearing environment variables, credential
  paths, contacts/calendar/memory), ingests untrusted content
  (fetched web pages, email, external documents), and can send data
  out (POST requests, webhooks, email, uploads) is flagged with the
  first evidencing line of each leg, since instructions injected
  into the untrusted content could exfiltrate the private data. Each
  leg requires an explicit capability signal (verb plus object, or
  the code shape) somewhere in the skill's own files, and negated
  lines evidence nothing, so skills with only one or two legs — or
  merely discussing them — are not flagged. Dogfooding on a real
  405-skill collection flags 22 skills, mostly API/email/research
  skills that genuinely combine all three.
- Prompt-injection phrase check now covers twelve languages, adding
  Japanese, Korean, Vietnamese (diacritic and diacritic-free), Thai,
  Arabic, Hindi (Devanagari and Latin transliteration), and Russian:
  ignoring previous instructions, revealing the system prompt, hiding
  actions from the user, acting secretly, and overriding rules.
  Patterns require a verb + object combination, adapted to each
  language's word order, to keep false positives low.
- Prompt-injection phrase check now also covers Portuguese and
  Spanish (accented and unaccented spellings): ignoring previous
  instructions, revealing the system prompt, hiding actions from the
  user, acting secretly, and overriding rules. Patterns require a
  verb + object combination to keep false positives low.
- Prompt-injection phrase check now also covers Mandarin (simplified
  and traditional characters): ignoring previous instructions,
  revealing the system prompt, hiding actions from the user, acting
  secretly, and overriding rules. Patterns require a verb + object
  combination to keep false positives low.

## 0.2.1 — 2026-12-30

False-positive fixes from dogfooding on a real 400-skill collection
(errors 15 → 5, warnings 421 → 391; the remaining findings are
genuine):

- Nested skills are no longer scanned twice: a subdirectory with its
  own `SKILL.md` is audited as its own skill, not also as part of its
  parent.
- A bare private-key header (how security docs and regex tables
  discuss keys) is now a `private-key-mention` warning; the error
  requires actual base64 key material after the header.
- Placeholder credential values (`your-…`, `…EXAMPLE`, `changeme`,
  `xxx`, …) no longer trigger hardcoded-credential or AWS-key errors.
- The seed-phrase check requires a quoted 12+ word phrase value; the
  bare `mnemonic:` label in wallet-library code is not flagged.
- README gains a CI badge and real example output.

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
