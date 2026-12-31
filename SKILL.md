---
name: dockcordon
description: Pre-flight security auditor for Dockerfiles and their build contexts. Audits what a Docker build would actually ship - stage-graph aware secret/ENV/ARG findings, curl|sh detection, root posture, floating tags, port exposure - plus a file-by-file .dockerignore verdict that decides whether sensitive files (.env, keys, .git, credentials) actually enter the build context. Offline, zero dependencies, deterministic, evidence-cited receipts. Use when writing, reviewing, or about to build any Dockerfile, when asked to check a Dockerfile or image definition for security issues, or before handing an agent-generated Dockerfile to docker build.
---

# dockcordon

**The cordon sanitaire for container builds: audit what a Dockerfile
actually ships - before anyone builds it.**

## When to use

- Before `docker build` on any Dockerfile you did not personally review
  line by line (especially agent-generated ones).
- When reviewing a PR that adds or changes a Dockerfile or build context.
- When someone asks "is it safe to build/ship this Dockerfile?".
- When a repo has no `.dockerignore` and a broad `COPY . .`.
- Before sharing a project that contains a Dockerfile.

Do NOT use for: runtime container hardening, image-layer vulnerability
scanning (that needs real image data and a registry), Kubernetes
manifests, or compose files. dockcordon is static and honest about that
boundary (see SECURITY.md).

## Workflow

### Step 1 - audit the Dockerfile

```bash
python dockcordon.py audit Dockerfile
```

Output is a receipt (human-readable Markdown by default) ending in a
verdict. Add `--format json` for machine-readable output.

- `PASS` (exit 0) - no findings. Still not a guarantee; read SECURITY.md.
- `WARN` (exit 1) - only LOW/MEDIUM findings; review advised.
- `BLOCK` (exit 2) - at least one HIGH finding; do not build.
- `ERROR` (exit 3) - the audit could not complete (unreadable file,
  unknown instruction, no FROM, bound exceeded). Fail closed: never
  treat an ERROR receipt as clean.

### Step 2 - audit the build context too

Most real-world secret leaks live in the build context, not the
Dockerfile text. Always pass the context directory when it is known:

```bash
python dockcordon.py audit Dockerfile --context .
```

The context audit decides, file by file, whether a sensitive file on
disk would actually enter the build context under Docker's ignore
semantics, and scans shippable text files for high-signal secret
patterns. It reports:

- `DK-CTX-001` - a sensitive file (`.env`, keys, `.git`, `.npmrc`,
  `.aws/`, ...) is present and NOT excluded - it will ship.
- `DK-CTX-002` - a shippable file's CONTENT matches a secret pattern
  (AWS key ids, private key blocks, GitHub/Slack/Anthropic/Google
  token shapes, JWTs).
- `DK-CTX-003` - no `.dockerignore` while the Dockerfile copies broadly.
- `DK-CTX-004` - a `!` negation re-includes a path that an earlier
  line excluded (evidence cites both lines).
- `DK-CTX-005` - the context exceeded the bounded scan limit (fail-closed).
- `DK-CTX-006` - content scanning hit its 500-file cap: files beyond it
  were name-checked but their CONTENT was never inspected.

You can also audit a context in isolation:

```bash
python dockcordon.py context .
```

### Step 3 - interpret the receipt

Every finding has: severity (HIGH/MEDIUM/LOW), a rule id
(`references/finding-codes.md` explains all of them), a `file:line`
evidence snippet, a `why` (the concrete failure mode), and a `fix`.
Findings are sorted by line; receipts are byte-deterministic.

Severity rules of thumb:

- HIGH means "do not build this" - a secret that demonstrably ships
  (ENV/ARG literal, sensitive COPY in a propagating stage, context
  leak), root runtime user, `curl | sh`, or an exposed Docker API port.
- MEDIUM means "review before shipping" - floating base tags, remote
  ADD, broad COPY, sudo, risky ports.
- LOW means "hygiene advisory" - missing HEALTHCHECK, shell-form CMD,
  package-index bloat, builder-stage root.

### Step 4 - fix and re-run

Apply the `fix` text from the receipt, re-run the same command, and
confirm the verdict changed. For CI integration use:

```bash
python dockcordon.py audit Dockerfile --context . --format json --out receipt.json
```

Exit codes are stable, so `--fail-on` is optional: by default any HIGH
blocks (exit 2). `--fail-on low|medium|high` lowers the bar if your
pipeline wants stricter gating.

## What it does NOT do (honest boundary)

- No network access, ever. It cannot verify that a pinned digest exists.
- Static analysis only: it reasons about what the Dockerfile and
  context WOULD produce, not about a built image. Runtime posture,
  image-layer scanning, and registry trust need other tools.
- The stage graph is conservative: a builder stage that is COPY-ied
  into the final image counts as "propagating"; findings there are
  escalated, and builder-only findings are explicitly marked
  "stays in the builder stage (not shipped)".
- `.dockerignore` matching implements Docker's documented semantics
  (full-path filepath.Match + `**`, trailing-/ dir-only, `!`
  last-match-wins, excluded-parent cascade). Exotic Go pattern escapes
  are out of scope and listed in DESIGN.md as known deviations.

## Self-check

```bash
python dockcordon.py selfcheck   # engine integrity assertions
python dockcordon.py demo        # receipts for embedded samples
```
