# DESIGN.md - dockcordon architecture

This document explains how the engine works and where its edges are.
It is the reference for anyone auditing the auditor.

## 1. Goals and non-goals

Goals:

- Answer one question deterministically: **what would `docker build`
  on this Dockerfile, from this build context, actually ship?**
- Produce receipts that a reviewer can verify line by line, with
  evidence that points at real source lines.
- Fail closed on anything the engine cannot decide.
- Run anywhere Python 3.10+ runs, with zero dependencies and zero
  network access.

Non-goals (explicitly out of scope):

- Runtime container hardening, seccomp/capabilities, orchestration.
- Image-layer vulnerability scanning (needs real image data).
- docker-compose / Kubernetes manifests.
- Guaranteeing that any pattern is (or is not) a live secret; the
  engine reports *what looks like* a credential and where.

## 2. Pipeline

```
Dockerfile text
   |
   v
parse_dockerfile()          # directives, continuations, heredocs
   |                          -> records: (start, end, raw, heredoc_body)
   |                            -> instructions[], stages[], errors[]
   v
propagating_stages()        # transitive closure over COPY --from edges
   |
   v
check_rules()               # 17 Dockerfile rules -> Finding[]
   |
   +--> scan_context()      # optional: .dockerignore decision engine
   |      |                 # + sensitive-path + secret-content rules
   |      v
   |    Finding[] (DK-CTX-001..006, DK-CTX-ERR fail-closed marker)
   v
verdict_for()               # BLOCK if any HIGH; WARN if any MEDIUM/LOW
   |                        # ERROR if parse errors exist
   v
build_receipt() / render_markdown()   # deterministic JSON / Markdown
```

Every stage is bounded (see section 6) and every failure path leads to
verdict ERROR with exit code 3.

## 3. Parser details

- **Newlines**: CRLF and CR are normalized before splitting.
- **BOM**: stripped; a NUL byte anywhere fails the parse (binary junk
  is not a Dockerfile).
- **Directives**: `# key=value` lines before the first instruction.
  Only `escape=` changes behavior (`\` default, `` ` `` supported;
  anything else is recorded as an error). Directive lines after the
  first instruction are ordinary comments.
- **Continuations**: a logical instruction spans physical lines while
  it ends with an odd number of trailing escape characters
  (so `\\` at EOL is a literal backslash, not a continuation, matching
  Docker's rule). An unterminated continuation at EOF raises
  ParseError. Known edge: a comment line inside a continuation is
  joined into the instruction rather than dropped (documented
  deviation; Docker's parser drops it).
- **Heredocs**: after a logical `RUN`/`COPY`/`ADD` line whose args
  match `<<[-]?['"]?DELIM['"]?`, subsequent physical lines are
  captured verbatim as `heredoc_body` until a line equal to DELIM.
  Unterminated heredocs raise ParseError. Heredoc bodies are scanned
  by the RUN rules (download-and-execute, chmod, sudo) but are not
  parsed as instructions.
- **Pre-FROM instructions**: only `ARG` is legal before the first
  `FROM` (global build arg, tracked as stage `-1` and flagged MEDIUM
  if secret-shaped). Any other pre-FROM instruction is an error -
  Docker rejects such builds, so the audit fails closed.
- **JSON exec form**: if args start with `[` and parse as a JSON
  array, the instruction is exec-form (relevant to DK-CMD-001 and
  source extraction for COPY/ADD). Broken JSON is shell-form.
- **Stage graph**: every `FROM` opens a stage; `AS name` registers the
  name (duplicates are errors). `COPY --from=X` edges are resolved in
  a second pass so forward references to later stages work (BuildKit
  behavior). Unknown stage references are errors.
- **Unknown instructions**: recorded as errors; the audit then fails
  closed with verdict ERROR (Docker would reject the build, so
  pretending to evaluate it would be dishonest).

## 4. Stage propagation

`propagating_stages()` computes the set of stages whose filesystem can
reach the final image:

1. The final stage (the last `FROM`) is always propagating.
2. If stage T is propagating and a `COPY --from=S` appears in T,
   S becomes propagating. Repeat to fixpoint.

Rules use this to set severity with an explicit explanation in the
finding: a secret COPY in a propagating stage is HIGH ("reaches the
final image"); the same COPY in a non-propagating stage is MEDIUM with
"stays in the builder stage (not shipped)". This is the core
differentiator versus line-by-line linters.

## 5. .dockerignore decision engine

Docker's documented semantics (docs.docker.com, " .dockerignore file"),
as implemented:

- Patterns are matched against the **full context-root-relative path**
  (Go `filepath.Match` style). `*` and `?` never cross `/`; `[...]`
  classes supported (negation with leading `!` inside the class).
- `**` matches zero or more whole segments; compiled per position
  (leading/middle/trailing).
- A leading `/` is normalized away (root-relative either way).
- A trailing `/` marks a directory-only pattern: it excludes a
  directory and (via ancestors) its contents, but never a FILE of the
  same name.
- `!` negation: the LAST matching pattern wins.
- Excluded-parent cascade: a file under an excluded directory stays
  excluded even if a `!` pattern matches the file itself (Docker's
  documented rule), unless the parent is re-included first.

Decision procedure for a file `rel`:

1. For each ancestor directory, find the last matching pattern. If the
   deepest matched ancestor is excluded, the file is excluded
   (evidence cites that line).
2. Otherwise find the last matching pattern for the file itself;
   included iff it is absent or a negation.

Known deviations (documented honestly):

- Go pattern `\\` escapes inside patterns are not supported.
- Unterminated `[` classes are treated as a literal `[`.
- Trailing spaces on ignore lines are stripped (Docker preserves some
  of them with backslash escapes).

**No-regex matching (ReDoS-proof).** Patterns are compiled into plain
segment lists and matched by a hand-written dynamic-programming
matcher (`_seg_match` per segment, `_glob_match` across segments with
`**` handling). Translating globs to regexes produces
`a[^/]*a[^/]*...` shapes with exponential backtracking on hostile
patterns; the DP matcher is O(len(pattern) x len(path)) with no
backtracking, so the auditor cannot be hung by a crafted
`.dockerignore`. This is regression-tested with the classic
exponential-backtracking pattern shape.

## 6. Resource bounds

| Bound | Value | Rationale |
|---|---|---|
| MAX_LINES | 10,000 | parser refuses to hang on generated junk |
| MAX_BYTES | 2 MB | Dockerfile audit input cap |
| MAX_CONTEXT_FILES | 20,000 | context enumeration cap (overrun -> DK-CTX-005, in every mode) |
| MAX_CONTENT_SCAN_FILES | 500 | files opened for secret-content scan (overrun -> DK-CTX-006) |
| MAX_CONTENT_SCAN_BYTES | 256 KiB | per-file content cap (oversized files skipped, documented) |
| MAX_IGNORE_BYTES | 100 KiB | .dockerignore size cap (overrun -> DK-CTX-ERR, fail closed) |
| MAX_IGNORE_PATTERNS | 2,000 | compiled-pattern cap (overrun -> DK-CTX-ERR, fail closed) |
| SNIPPET_MAX | 160 chars | evidence snippet length |

## 7. Determinism guarantees

- No timestamps, no randomness, no locale dependence in receipts.
- Findings are deduplicated by (rule, line, file, snippet) - so two
  distinct secrets on one line are both reported - and sorted by
  (line, rule).
- Literal secret values never appear in receipts: evidence for
  secret-shaped ENV/ARG assignments is `KEY=<redacted:N chars>`.
- JSON receipts have a fixed key order; Markdown receipts are generated
  from the same ordered data.
- CI diffs committed example receipts byte-for-byte, so any output
  change is a reviewed event.

## 8. Why no third-party dependencies

The engine is a single ~1500-line file using `argparse`, `json`, `os`,
`re`, `sys`, `dataclasses`, `stat`, and `tempfile` only. This is a
security posture decision, not a style preference: an auditor that
phones home or ships a supply chain contradicts itself. The full
source fits in one sitting of review.

## 9. Extending

Add a rule by (a) appending a rule block in `check_rules()` or a
context rule in `scan_context()`, (b) adding positive and negative
tests, (c) documenting it in `references/finding-codes.md`, and (d)
regenerating example receipts if output changes. See CONTRIBUTING.md.
