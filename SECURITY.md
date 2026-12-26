# Security

`agent-skill-audit` is read-only by design: it never executes, imports, or
shells out to anything it scans, and it makes no network calls.

If you find a way for a malicious skill folder to make the auditor execute
code, write files, or crash in a way that hides findings, please open a
GitHub issue marked `security` (without a live exploit payload if you can
avoid it) so it can be fixed quickly.

Findings are heuristics for human review. A clean report is not a guarantee
that a skill is safe, and a warning is not proof that it is malicious.
