# Threat model

## Assets

1. Credential material reachable from a container build: secrets in
   ENV/ARG, private keys, `.env` files, cloud credentials
   (`.aws/`, `.npmrc`, service-account JSON), registry auth
   (`.docker/config.json`), terraform state.
2. Build-time code execution surface: the build host running
   attacker-chosen code (`curl | sh`).
3. The final image's layer history: whatever got baked in remains
   recoverable after distribution.

## Adversaries

- **A1 - Careless agent**: an AI coding agent writes a plausible
  Dockerfile that bakes in a secret it found in the repo. Goal of the
  defense: BLOCK before `docker build`.
- **A2 - Malicious contributor**: plants a sensitive file and adds a
  `.dockerignore` negation so it slips through review. Goal: DK-CTX-004
  evidence naming both lines.
- **A3 - Compromised upstream**: the build fetches and executes a URL
  that now serves attacker code. Goal: DK-RUN-001 blocks the pattern.
- **A4 - Registry/tag attacker**: mutates a floating tag to ship
  malicious base layers. Goal: DK-PIN-001 pushes to pinned digests.

## Trust boundaries

- The Dockerfile and every context file are **untrusted data**. No
  content in them influences engine behavior; they are only matched
  against rules and quoted (trimmed) as evidence.
- The engine trusts the caller's invocation (which paths to audit) but
  trusts nothing about the files' contents.
- dockcordon is a pre-flight gate, not a sandbox: it must never be the
  only control, and it must never run anything it audits.

## Attack surface of the engine itself

- Input parsing (hostile Dockerfile text): bounded, no recursion, JSON
  parsing guarded against deep nesting; every structural failure is a
  ParseError -> ERROR verdict.
- Filesystem enumeration: read-only walk with symlink pruning and file
  caps.
- Output: receipts quote trimmed snippets only; no full secret values.

## Residual risks (documented honestly)

- Heuristic false negatives: a secret in a variable named `A` with
  base64 content ships unnoticed (name/shape heuristics only).
- Semantic gap: static analysis cannot see runtime, orchestrator, or
  registry trust; a pinned digest is format-checked, not verified.
- The `.dockerignore` subset deviates from Go in exotic escapes
  (DESIGN.md section 5).
- A hostile build can still leak secrets through channels dockcordon
  does not model (network calls inside RUN, CI logs, BuildKit cache
  export). The tool reduces the class of *statically visible* leaks;
  it does not claim more.

## Defense-in-depth pairing

Run dockcordon pre-build; run image scanners (trivy/grype) post-build;
keep runtime secrets in a secrets manager, injected via
`--mount=type=secret` for build-time needs and runtime env/agent
mounts for operations; rotate anything that ever entered a layer.
