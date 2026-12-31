# Contributing to dockcordon

Thanks for wanting to improve the cordon. The bar is deliberately high:
this tool exists to make security claims that survive review, so every
change must keep the receipts trustworthy.

## Ground rules

- Read-only engine: no subprocess, no network, no `eval`/`exec`, no new
  dependencies. The dependency badge says 0 - keep it there.
- Deterministic output: same input must produce a byte-identical
  receipt. No timestamps, no randomness, no locale-dependent ordering.
- Fail closed: when the audit cannot decide (unreadable file, unknown
  instruction, bound exceeded), the receipt must say ERROR - never
  silently pass.
- Honest evidence: findings cite real lines; snippets never contain a
  full secret value.

## Workflow

1. Fork / branch from `main`.
2. Make the change in `dockcordon.py` (single-file by design).
3. Add or update tests in `tests/`:
   - every rule needs a positive and a negative test;
   - every bug fix needs a regression test that failed before the fix;
   - adversarial cases go in `tests/test_adversarial.py`.
4. Run the full suite locally:

   ```bash
   python -m pytest tests/ -q
   python dockcordon.py selfcheck
   ```

5. If you changed any output wording or ordering, regenerate the
   committed example receipts and include the diff in your PR - the CI
   diffs receipts byte-for-byte, so this diff IS your changelog:

   ```bash
   python dockcordon.py audit examples/Dockerfile.vulnerable > examples/receipts/vulnerable.report.txt
   python dockcordon.py audit examples/Dockerfile.hardened > examples/receipts/hardened.report.txt
   python dockcordon.py audit examples/leaky-context/Dockerfile --context examples/leaky-context > examples/receipts/leaky-context.report.txt
   python dockcordon.py audit examples/clean-context/Dockerfile --context examples/clean-context > examples/receipts/clean-context.report.txt
   ```

6. New rules: add the rule id, severity, rationale, and fix text to
   `references/finding-codes.md` in the same PR.
7. Update `CHANGELOG.md`.

## What will get a PR rejected

- Rules that flag without evidence, or "fix" text that does not fix.
- Heuristics with high false-positive rates that erode trust in BLOCK.
- Any weakening of a test to make the suite pass.
- Network calls, subprocesses, or new dependencies.
