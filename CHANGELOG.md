# Changelog

All notable changes to dockcordon are documented here. The format
follows Keep a Changelog; the project does not use semantic
versioning's minor/patch granularity for a single-file tool - every
behavior change is listed explicitly.

## [1.0.0] - 2026-12-31

### Added
- Initial release: offline, zero-dependency, deterministic pre-flight
  security auditor for Dockerfiles and build contexts.
- Dockerfile parser: line continuations (default and `escape=\``
  directives), parser directives, heredocs (`RUN`/`COPY`/`ADD`,
  quoted and dash forms), JSON exec-form detection, stage graph with
  named stages, `COPY --from` edges (by name and index, forward
  references), duplicate-stage-name errors, unknown-instruction
  errors.
- Stage-graph propagation analysis: transitive closure of stages that
  reach the final image via `COPY --from`.
- 17 Dockerfile rules (DK-PIN-001, DK-ROOT-001/002, DK-ENV-001,
  DK-ARG-001, DK-RUN-001, DK-COPY-001/002, DK-ADD-001/002,
  DK-PORT-001/002, DK-PRIV-001/002, DK-HYG-001/002, DK-CMD-001) with
  evidence-cited findings. Literal secret values are never echoed:
  secret-shaped ENV/ARG evidence is `KEY=<redacted:N chars>`.
- Build-context audit: .dockerignore compilation and decision engine
  (Docker's documented semantics: full-path matching, `**`, trailing-/
  dir-only, `!` last-match-wins, excluded-parent cascade), 6 context
  rules (DK-CTX-001..006) plus a fail-closed DK-CTX-ERR for unreadable
  or oversized ignore files, secret-content scanning of shippable text
  files, symlink pruning, binary skipping, bounded resource limits.
- ReDoS-proof ignore matching: globs are matched by a linear
  dynamic-programming matcher (no regex backtracking); a regression
  test times the classic exponential pattern shape (< 5s, versus > 120s
  hang with a regex implementation).
- Fail-closed coverage statements: DK-CTX-005 (file bound) reports in
  every audit mode; DK-CTX-006 reports when the content-scan cap is
  hit; `--out` write failures exit 3 with an honest stderr message.
- Verdict model: PASS / WARN / BLOCK / ERROR with exit codes 0/1/2/3;
  `--fail-on low|medium|high` override.
- Receipts: deterministic Markdown and JSON (no timestamps, stable key
  order, sorted findings).
- CLI: `audit`, `context`, `selfcheck`, `demo`, `--version`.
- 271 tests (parser, rules, ignore semantics, context scan, CLI,
  adversarial, security self-checks, and regression tests for every
  independent-review fix) plus selfcheck assertions - including
  receipt-redaction checks - wired into CI with byte-exact committed
  example receipts.
