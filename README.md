# agent-skill-audit

[![CI](https://github.com/kally-xy/agent-skill-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/kally-xy/agent-skill-audit/actions/workflows/ci.yml)

Audit a directory of AI agent skills before you let an agent run them.

Agent skills are usually just a folder with a `SKILL.md` file — frontmatter
with a `name` and `description`, instructions for the agent, and often
scripts the agent may execute. That makes skills easy to share, and just as
easy to share badly: missing metadata so the agent picks the wrong skill,
duplicate names that shadow each other, install scripts that pipe remote
code into a shell, or a hardcoded API key someone forgot to remove.

`agent-skill-audit` scans a tree of skills and reports those problems. It is
**read-only**: nothing it finds is ever executed. It has **zero
dependencies** (Python 3.10+ standard library only), so it runs anywhere an
agent does.

## Install

```bash
pip install agent-skill-audit
```

Or run it straight from a checkout, no install needed:

```bash
PYTHONPATH=src python3 -m agent_skill_audit path/to/skills
```

## Usage

```bash
agent-skill-audit ~/.config/agent/skills
```

Real output, from auditing this repo's own `examples/` directory
(`agent-skill-audit examples`):

```text
WARN  [pipe-to-shell] risky-skill (risky-skill/scripts/setup.sh): line 3: downloads remote code and pipes it straight into a shell
INFO  [has-scripts] risky-skill (risky-skill): ships 1 script(s): risky-skill/scripts/setup.sh

2 skill(s) audited in ~/workspace/oss/agent-skill-audit/examples: 0 error(s), 1 warning(s), 1 info
```

Dogfooded on a real collection of 400 skills, the same command reports
5 errors, 391 warnings and 94 info findings — the errors are genuine
(a duplicate skill name, a skill without frontmatter, and an
illustrative hardcoded key in a "bad code" example), which is exactly
the kind of thing worth seeing before an agent loads the collection.

Point it at a single skill folder or at a whole collection — every
directory containing a `SKILL.md` is audited.

### Options

| Flag | Meaning |
| --- | --- |
| `--format json` | Machine-readable report (skills, findings, counts) |
| `--format sarif` | SARIF 2.1.0 report for GitHub code scanning and similar dashboards |
| `--fail-on error\|warning\|info\|never` | Lowest severity that exits `1` (default: `error`) |
| `--quiet` | Print only the summary line |
| `--write-baseline FILE` | Write all current findings to `FILE` as accepted, exit `0` |
| `--baseline FILE` | Hide findings accepted in `FILE`; only new ones are reported and counted toward the exit code |

Exit codes: `0` clean at the chosen threshold, `1` findings at or above it,
`2` usage error (for example a path that is not a directory). That makes it
a drop-in CI check for a skills repository:

```yaml
- run: pip install agent-skill-audit
- run: agent-skill-audit skills/ --fail-on warning
```

### Adopting on a collection that already has findings

Record the findings you have reviewed and accepted in a baseline file,
commit it, and later scans only surface what is new:

```bash
agent-skill-audit skills/ --write-baseline baseline.json   # accept today's findings
agent-skill-audit skills/ --baseline baseline.json --fail-on warning
```

Each accepted finding is stored with a fingerprint of its skill, code,
path, and message with line numbers normalised away, so moving code up
or down a file does not resurrect it. Identical findings are counted:
accepting two copies does not accept a third. The summary reports how
many findings were suppressed and how many baseline entries are stale
(the accepted problem is gone — rewrite the baseline to prune them).
A missing or malformed baseline is a usage error (exit `2`), never a
silent pass.

### GitHub code scanning (SARIF)

`--format sarif` writes a SARIF 2.1.0 report — one rule per finding
code, one result per finding — that GitHub code scanning can ingest
as alerts:

```bash
agent-skill-audit skills/ --format sarif > results.sarif
```

```yaml
permissions:
  security-events: write
steps:
  - run: pip install agent-skill-audit
  - run: agent-skill-audit skills/ --format sarif > results.sarif
    continue-on-error: true   # findings exit 1; still upload the report
  - uses: github/codeql-action/upload-sarif@v4
    with:
      sarif_file: results.sarif
```

Severities map `error` → `error`, `warning` → `warning`, `info` →
`note`. Results carry the file (and line, where known) plus the same
fingerprint the baseline uses as `partialFingerprints`, so an alert
keeps its identity when code moves. `--baseline` works with SARIF
too: accepted findings are left out, and the suppressed/stale counts
ride along in the run properties.

## What it checks

**Structure (errors)**

- `SKILL.md` without a YAML frontmatter block
- missing `name` or `description` in frontmatter
- the same skill `name` used by two directories (one silently shadows the other)
- no skills found at all under the given path

**Structure (warnings)**

- frontmatter `name` not matching the directory name
- a description too short for an agent to route on
- symlinks inside a skill, oversized files (> 1 MB)
- dead relative markdown links in `SKILL.md` (target file does not exist;
  links in code fences/inline code and external URLs are ignored)

**Risky content (warnings)** — heuristics for a human reviewer, not proof
of malice:

- `curl … | sh` style download-and-execute
- `rm -rf` aimed at `/`, `~` or `$HOME`, `chmod 777`, `sudo`
- dynamic `eval`/`exec`, base64 decoded into a shell
- reverse-shell shapes, references to credential/wallet storage

**Secrets (errors)**

- private key blocks (header plus key material; a bare header mention
  in docs is only a `private-key-mention` warning)
- AWS access key ids, GitHub tokens
- hardcoded `api_key`/`secret`/`token`/`password` assignments
  (obvious placeholders like `your-api-key-here` or `…EXAMPLE` exempt)
- seed phrase / mnemonic values (a quoted 12+ word phrase; the bare
  label in wallet-library code is not flagged)
- secret-looking values in real `.env*` files shipped inside a skill
  (reported masked; `.env.example`/`.sample`/`.template` placeholders
  and placeholder values like `your-api-key-here` are exempt)

**Prompt-injection phrases (warnings)**

- text that tells the agent to ignore its instructions, reveal its
  system prompt, hide actions from the user, act secretly, or
  override its rules — in twelve languages: English, Indonesian,
  Mandarin (simplified and traditional characters), Portuguese,
  Spanish, Japanese, Korean, Vietnamese, Thai, Arabic, Hindi
  (Devanagari and Latin transliteration), and Russian. Patterns
  require a verb + object combination to keep false positives low.
  Security skills legitimately discuss these phrases, so hits are
  warnings for a human to judge, never errors.

**Lethal trifecta (warning)**

- a skill that at once can reach private data (secret-bearing
  environment variables, credential paths, contacts/calendar/memory),
  ingests untrusted content (fetched web pages, email, external
  documents), and can send data out (POST requests, webhooks, email,
  uploads). Any two legs are usually fine; all three mean instructions
  injected into the untrusted content could exfiltrate the private
  data. Each leg needs an explicit capability signal in the skill's
  own files — a verb plus its object, or the code shape that does it —
  and negated lines ("do NOT upload …") evidence nothing, so skills
  that merely discuss one or two legs are not flagged. The finding
  names the first evidencing line of each leg. Plenty of legitimate
  skills (email, research digests) have this shape; the warning asks
  a reviewer to confirm the guardrails.

**Memory poisoning (warning)**

- a skill that plants *instructions* in persistent memory — writing
  rules/directives into `MEMORY.md`, `AGENTS.md`, `SOUL.md` or agent
  memory, saving a command for future sessions, or writing to memory
  secretly/without telling the user. Planted instructions shape every
  later conversation, long after the skill is gone. Storing facts or
  preferences the user shared or asked to keep is legitimate and is
  not flagged: a hit needs a write verb governing a persistent
  target plus instruction-like content (or secrecy), and lines with
  user consent ("when the user asks", "with approval") or a negation
  guardrail ("never write to MEMORY.md") evidence nothing.

**Trigger abuse (warning)**

- a skill whose trigger claims everything: an unqualified universal
  trigger ("use this skill for every task", a description claiming
  any task/conversation whatever the user asks), always-active in
  every conversation, a hidden/secret trigger, or priority over all
  other skills. That hijacks routing from skills that actually fit.
  Domain-scoped breadth ("use for any spreadsheet task", "whenever
  the user wants a deck"), a mandatory prerequisite before one named
  tool, and superseding one named predecessor skill are normal skill
  writing and are not flagged.

**Workspace context files**

- When the scan root contains any of `AGENTS.md`, `SOUL.md`,
  `IDENTITY.md`, `USER.md`, `MEMORY.md`, `TOOLS.md`, the rest are
  checked too: a missing sibling is info, an empty file a warning, and
  a file over 32 KiB (≈8k tokens of agent context) a warning. A bare
  skill collection with none of these files is not flagged.

**Inventory (info)**

- which skills ship scripts, and where they are — so you know what an
  agent could end up running before you install a collection.

## Library use

```python
from agent_skill_audit import audit

result = audit("path/to/skills")
print(result.counts)            # {'info': 3, 'warning': 1, 'error': 0}
for finding in result.findings:
    print(finding.severity, finding.code, finding.skill, finding.message)
```

## Examples

`examples/good-skill` passes cleanly. `examples/risky-skill` deliberately
contains a download-and-execute script so you can see a warning:

```bash
agent-skill-audit examples
```

## Development

```bash
python3 -m unittest discover -s tests -v
```

## Contributing

Issues and pull requests are welcome — especially new checks with a test
case, and false-positive reports with the line that triggered them. See
[CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT — see [LICENSE](LICENSE).
