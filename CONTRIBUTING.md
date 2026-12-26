# Contributing

Thanks for helping make agent skills safer to share.

- **Bug reports:** include the command you ran, the finding code, and the
  smallest skill folder that reproduces it.
- **False positives:** paste the exact line that was flagged. Heuristics
  will misfire sometimes; tightening them is valuable work.
- **New checks:** add the pattern or rule plus a test in
  `tests/test_audit.py` that fails without it. Keep the tool read-only and
  dependency-free — standard library only.
- **Style:** plain Python 3.10+, type hints on public functions, no
  formatting bikeshedding.

Run the tests before opening a pull request:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```
