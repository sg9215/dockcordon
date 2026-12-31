# SECURITY.md - dockcordon security model

## What dockcordon is

A static, read-only, offline auditor for Dockerfiles and their build
contexts. It answers "what would this build ship?" with evidence and
fails closed when it cannot answer.

## Self-security properties (all test-enforced)

- **Read-only**: opens the target Dockerfile, the context directory,
  and `.dockerignore`; writes nothing except a receipt you explicitly
  request via `--out`.
- **No network**: no socket usage anywhere in the engine. CI runs the
  full audit with `socket.socket` monkeypatched to raise
  (`test_engine_offline_socket_blocked`).
- **No code execution**: no `subprocess`, no `os.system`, no
  `eval`/`exec`, no `shell=True`, no dynamic imports. A test greps the
  engine source for these (`test_engine_no_subprocess_import`).
- **Bounded**: every loop has an explicit cap (10k lines, 2 MB
  Dockerfile, 20k context files, 500 content scans, 256 KiB per file,
  100 KiB / 2000 patterns for .dockerignore); overrun produces a
  finding or an ERROR, never an infinite loop or a silent pass.
- **ReDoS-proof matching**: .dockerignore globs are matched by a
  linear dynamic-programming matcher, not regex - a crafted pattern
  cannot cause exponential backtracking. A regression test times the
  classic exponential pattern shape (must finish in < 5s; the regex
  version hung > 120s).
- **Path discipline**: the context walk uses `os.walk(followlinks=False)`,
  prunes symlinked directories, never content-scans symlinked files,
  and reports only paths relative to the context root. There is no
  traversal surface: the engine reads what the caller points it at,
  and nothing outside.
- **No secret amplification**: evidence snippets are trimmed to 160
  chars; secret-content matches are truncated to at most 24 chars plus
  ellipsis in receipts; literal secret VALUES in ENV/ARG findings are
  never echoed at all - receipts show `KEY=<redacted:N chars>`
  (selfcheck and dedicated tests assert the raw value is absent from
  every receipt). Full values are never echoed.
- **Fail closed**: unreadable files, unknown instructions, missing
  `FROM`, malformed structures, or unexpected internal exceptions all
  produce verdict ERROR (exit 3) with a non-sensitive message. A test
  asserts an internal failure never yields PASS.

## Threat model (what it defends against)

The asset is the secret material in and around a Docker build:
credentials in ENV/ARG, sensitive files in the build context, private
keys in layers. Attackers are: a malicious or careless contributor, an
AI agent that generated a plausible-but-wrong Dockerfile, or an
attacker who can influence repository content (a planted `.env`, a
negation line added to `.dockerignore`). See
`references/threat-model.md` for the full analysis.

## What dockcordon cannot do (honest limits)

- It cannot verify a pinned digest exists or that a registry is
  trustworthy - it has no network by design.
- It cannot see runtime behavior, orchestrator config, or what happens
  to secrets after `docker run`.
- Its secret heuristics are name- and shape-based: they catch
  credential-looking material, not semantic secrets (a base64 blob in
  a variable named `A` is invisible to it).
- It does not replace runtime/image scanners (trivy, dockle on built
  images, registry scanning) - it complements them earlier in the
  pipeline.
- Static analysis is necessary, not sufficient. A PASS receipt is
  evidence of the absence of *known-shape* findings, not proof of
  security.

## Handling of untrusted input

The Dockerfile and context files are treated as untrusted data, never
as instructions: no part of the audited content influences engine
behavior beyond matching rules. Findings quote content as inert
evidence. The receipt is Markdown/JSON with no HTML rendering by the
engine; embedders should escape snippets when rendering receipts in
HTML contexts (snippets can contain angle brackets from the source).

## Disclosure policy

Found a vulnerability in dockcordon itself (not a Dockerfile it
flagged)? Open a GitHub issue marked SECURITY, or a PR with a failing
test first. Please do not publish exploit details until a fix ships.
Every accepted security fix gets a regression test in the same PR.

## Committed secret hygiene

The repository must contain no credential-shaped literals. Tests
enforce this by scanning all repo files against the engine's
live-credential token shapes (AWS key ids, GitHub/Slack/Anthropic
token prefixes) via `test_repo_files_free_of_token_patterns`. Example
fixtures intentionally contain clearly-fake MARKERS ("ROBOT PRIVATE
KEY" block, `demo-only-not-a-real-secret`) - markers, not
credential-shaped strings.
