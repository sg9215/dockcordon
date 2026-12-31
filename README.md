<p align="center"><img src="assets/banner.png" alt="dockcordon banner" width="880"></p>

# dockcordon

**The cordon sanitaire for container builds: audit what a Dockerfile
actually ships - before anyone builds it.**

AI coding agents write Dockerfiles constantly, and they get the
dangerous parts wrong in consistent ways: secrets pasted into `ENV` and
`ARG` (recoverable from image history with `docker history --no-trunc`),
sensitive files swept into the build context by a missing or defeated
`.dockerignore`, images that run as root, base images floating on
`:latest`, and `curl | sh` executed at build time. The failure is
invisible until someone pulls the image and reads layer history - by
which point the secret is burned.

dockcordon replaces that with a deterministic, evidence-first
pre-flight audit, entirely offline and dependency-free:

- **stage-graph aware** - findings know whether they reach the final
  image or stay orphaned in a builder stage, and say so explicitly;
- **build-context audit** - decides file by file whether a sensitive
  file on disk would actually enter the build context under Docker's
  ignore semantics (full-path matching, `**`, `!` last-match-wins,
  excluded-parent cascade), and content-scans shippable text files for
  high-signal secret patterns;
- **evidence-cited and secret-safe** - every finding cites
  `file:line` and the concrete fix; literal secret values are NEVER
  echoed into receipts (they get committed), only `KEY=<redacted:N
  chars>`;
- **fail-closed** - unreadable files, oversized ignore files, unknown
  instructions, missing `FROM`, and bound overruns produce an ERROR
  receipt (exit 3) or an explicit coverage finding, never a silent
  pass; the hostile-pattern matcher is a linear DP (no regex
  backtracking, so it cannot hang).

<p align="center">
  <a href="https://github.com/sg9215/dockcordon/actions/workflows/ci.yml"><img src="https://github.com/sg9215/dockcordon/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT">
  <img src="https://img.shields.io/badge/Python-3.10%2B-blue.svg" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/Dependencies-0%20%28stdlib%20only%29-brightgreen.svg" alt="Dependencies: 0 (stdlib only)">
  <img src="https://img.shields.io/badge/Tests-271%20passed-brightgreen.svg" alt="Tests: 271 passed">
</p>

## What it does

```bash
$ python dockcordon.py audit Dockerfile --context .
# dockcordon receipt - Dockerfile

**Verdict: BLOCK** - BLOCK - do not build
HIGH 3 / MEDIUM 2 / LOW 2

- **[HIGH] DK-ENV-001** (line 2, stage stage0)
  - evidence: `AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMIexample`
  - why: ENV 'AWS_SECRET_ACCESS_KEY' holds a literal value that looks
    like a secret; shipped in the final image and readable via docker
    inspect/history.
  - fix: Remove the literal; inject at runtime (secrets manager,
    --mount=type=secret for build-time needs).
...
```

- **audit** - parses the Dockerfile (line continuations, parser
  directives including `escape=\``, heredocs, JSON exec form), builds
  the stage graph (`FROM ... AS` names, `COPY --from` edges, forward
  references), runs 23 evidence-cited checks, and prints a receipt
  with verdict `PASS` / `WARN` / `BLOCK` / `ERROR` (exit 0/1/2/3).
- **context** - audits a build-context directory in isolation or
  alongside the Dockerfile: sensitive-path detection, secret-content
  scanning, negation-defeat evidence, missing-`.dockerignore` posture,
  and bounded resource limits.
- **selfcheck / demo** - engine integrity assertions and sample
  receipts, wired into CI.

All 23 rule ids, severities, rationales, and fixes are documented in
[`references/finding-codes.md`](references/finding-codes.md). The
threat model is in [`references/threat-model.md`](references/threat-model.md).

## What makes it different

- hadolint, dockle, and friends lint style and image metadata.
  dockcordon answers a different question: **what will this build
  actually ship, and can I prove what lands where?** Stage-graph
  reasoning separates "your secret ships in the final image" (HIGH)
  from "your secret stays in an orphaned builder stage" (MEDIUM with
  explicit evidence) - naive line-by-line linters cannot tell the two
  apart.
- The build-context audit is the piece most tooling skips entirely:
  it replays Docker's documented ignore semantics against your real
  files and reports the exact `.dockerignore` line that failed you.
- Determinism: same input, byte-identical receipt. The committed
  example receipts are diffed byte-for-byte in CI, so any output
  change is a visible, reviewable event.
- Zero dependencies, pure standard library, single file - auditable in
  one sitting, safe to run in air-gapped environments.

## Installation

No installation required - it is one file:

```bash
curl -LO https://raw.githubusercontent.com/sg9215/dockcordon/main/dockcordon.py
python3 dockcordon.py --version
```

or clone the repository. Requires Python 3.10+ (uses only the standard
library: `argparse`, `json`, `os`, `re`, `sys`, `dataclasses`, `stat`,
`tempfile`). Nothing is executed from the audited files; nothing
phones home.

## Usage examples

```bash
# verdict + evidence receipt for one Dockerfile
python dockcordon.py audit Dockerfile

# the full pre-flight: Dockerfile + the real build context
python dockcordon.py audit Dockerfile --context .

# machine-readable receipt for CI
python dockcordon.py audit Dockerfile --context . --format json --out receipt.json

# audit just the build context (no Dockerfile needed)
python dockcordon.py context .

# stricter gating: any LOW finding also blocks (exit 2)
python dockcordon.py audit Dockerfile --fail-on low

# engine integrity
python dockcordon.py selfcheck
```

Worked examples with committed, byte-exact receipts live in
[`examples/`](examples/README.md): a deliberately vulnerable
Dockerfile (BLOCK), a hardened one (PASS), a leaky build context
(BLOCK with DK-CTX evidence), and a clean one (PASS).

## Configuration

There is none, on purpose. The resource bounds (10,000-line Dockerfile
cap, 2 MB cap, 20,000-file context cap, 500-file content-scan cap) are
constants at the top of `dockcordon.py` - raise them explicitly in
your fork if you audit unusually large builds. No config files, no
environment variables, no network endpoints.

## Security model

Read-only by construction: dockcordon opens the Dockerfile, the
context directory, and nothing else - no subprocess, no `eval`, no
temp-file execution, no network syscalls (CI tests assert the engine
still works with `socket.socket` monkeypatched to raise). Symlinked
directories are pruned from the context walk; symlinked files are
never content-scanned; binary files are skipped by a NUL-byte probe.
Findings never contain full secret values - evidence snippets are
trimmed to 160 characters and secret-pattern matches are truncated.
See [SECURITY.md](SECURITY.md) for the full model, the honest
limitations, and the disclosure policy.

## Testing

```bash
python -m pytest tests/ -q      # 271 tests: parser, rules, ignore
                                # semantics, context, CLI, adversarial
python dockcordon.py selfcheck  # engine integrity assertions
python dockcordon.py demo       # sample receipts
```

The adversarial suite covers hostile inputs (bidi/zero-width chars,
binary junk, unterminated heredocs, 4000-deep JSON arrays, oversized
files), offline enforcement (network monkeypatched to raise), and a
repo self-scan asserting no credential-shaped literals are committed.
[`ADVERSARIAL-TESTS.md`](ADVERSARIAL-TESTS.md) records the cases and
their outcomes.

## Known limitations

- Static analysis cannot see runtime behavior, base-image internals,
  or registry trust. A pinned digest is verified for *format*, not for
  existence or integrity.
- The `.dockerignore` implementation covers Docker's documented
  semantics; exotic Go pattern escapes (`\\` escapes inside patterns)
  are out of scope and documented in [DESIGN.md](DESIGN.md).
- Secret heuristics are name- and shape-based by design: they find
  what looks like a credential, not what is semantically one. Expect
  honest LOW-noise, not magic.
- `docker build` itself (BuildKit features like `--mount=type=secret`
  inside remote contexts) is treated as out of scope; the engine
  parses what the file says.

## License

MIT - see [LICENSE](LICENSE).

## Contributing

Bug reports and adversarial test cases are especially welcome: if you
find a Dockerfile pattern dockcordon misjudges, open an issue with the
minimal reproducing Dockerfile. See
[CONTRIBUTING.md](CONTRIBUTING.md) for the workflow (tests must pass;
new rules need a positive and a negative test plus a
finding-codes.md entry).
