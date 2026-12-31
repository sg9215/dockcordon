# Finding codes

Every dockcordon finding carries a stable rule id. Severities: HIGH
(blocks the build), MEDIUM (review advised), LOW (hygiene advisory).
Any HIGH makes the verdict BLOCK; any MEDIUM/LOW makes it WARN;
nothing makes it PASS. Unparseable or unreadable input overrides
everything with ERROR.

## Dockerfile rules

### DK-PIN-001 - Floating base image (MEDIUM)
The `FROM` image is untagged, tagged `:latest`, or comes from a build
variable. Builds are not reproducible and a mutated or poisoned tag
ships silently into your image. Fix: pin an exact version tag
(`python:3.12.7-slim`) or a digest (`image@sha256:...`). `scratch` and
digest-pinned images are exempt.

### DK-ROOT-001 - No USER in the final stage (HIGH)
The container runs as root: most base images default to root, and a
container compromise with root is a host-adjacent compromise (mounts,
docker socket if present). Fix: add a dedicated non-root user and make
the `USER <uid>:<gid>` the last USER instruction.

### DK-ROOT-002 - Final stage runs as root (HIGH) / builder-stage root (LOW)
An explicit `USER root` (or uid `0`) in the final stage is HIGH; the
same in a builder stage is LOW (not shipped, but build-time compromise
amplification). Only the LAST `USER` of the final stage is evaluated,
because that is the runtime user.

### DK-ENV-001 - Literal secret in ENV (HIGH final / LOW builder)
An `ENV` key that looks like a credential (password, token, api key,
secret, keystore, ...) with a literal value. In the final stage the
value ships and is readable via `docker inspect` and image history; in
a builder stage it stays out of the image but is still bad practice.
Variable references (`$VAR`, `${VAR}`), placeholders (`<...>`,
`your-...`, `example...`), and empty values are not flagged. The
evidence snippet shows the KEY and the value LENGTH only
(`KEY=<redacted:N chars>`) - receipts get committed, so secret values
must never appear in them.

### DK-ARG-001 - Secret-shaped ARG (HIGH/MEDIUM/LOW)
`ARG` names that look like credentials. Severity ladder:
- literal default value -> HIGH (baked into the file);
- used by RUN in the final stage -> HIGH (build args are recorded in
  image history and recoverable via `docker history --no-trunc`);
- otherwise in the final stage -> MEDIUM (--build-arg exposure when
  consumed);
- builder-stage only -> LOW.
Fix: use BuildKit's `--mount=type=secret`.

### DK-RUN-001 - Download-and-execute at build time (HIGH)
`curl|wget ... | sh/bash/zsh/dash/ksh`, `sh -c "$(curl ...)"`,
`curl ... | python`. A compromised upstream, MITM, or hijacked domain
becomes build-time code execution. Also scanned inside heredoc bodies
and across continuation-joined lines. Fix: install from a pinned,
verified package index or fetch a versioned artifact and verify its
checksum/signature before executing.

### DK-COPY-001 - Sensitive path in COPY/ADD (HIGH if propagating / MEDIUM if not)
Source operand matches a sensitive-path pattern: `.git/`, `.env*`,
`id_rsa`/`id_dsa`/`id_ecdsa`/`id_ed25519`, `*.pem`, `*.key`,
`*.p12|pfx|jks|keystore`, `.npmrc`, `.netrc`, `.pgpass`,
`.git-credentials`, `.htpasswd`, `.aws/`, `.ssh/`, `.kube/`, `.docker/`,
`.gnupg/`, `*service-account*.json`, `credentials.json`, `*.ovpn`,
`*.tfstate`, private `*.gpg/*.asc`. `.example`/`sample`/`template`/
`.dist`/`.pub` names are allowlisted in the context scan (COPY sources
are not allowlisted - you rarely mean to ship those either, and the
finding text says so). Severity follows stage propagation, with the
reason spelled out in the finding.

### DK-COPY-002 - Broad COPY source (MEDIUM)
`COPY . /app` style: everything not excluded by `.dockerignore` enters
layers and the daemon - including what you forgot was there. Also
covers `..` traversal-looking sources. Fix: copy specific paths and
pair with a reviewed `.dockerignore` (`dockcordon context .`).

### DK-ADD-001 - ADD of a remote URL (MEDIUM)
`ADD https://...` fetches at build time with no checksum verification.
Fix: COPY a pinned artifact and verify its checksum.

### DK-ADD-002 - ADD of a local archive (LOW)
Auto-extraction is surprising and `../` tar-slip entries are a classic
extraction risk. Fix: COPY plus an explicit bounded extraction.

### DK-PORT-001 - Exposed Docker engine API port (HIGH)
`EXPOSE 2375` / `2376`: anyone reaching the container can drive the
Docker engine. Fix: never expose the Docker API in application images.

### DK-PORT-002 - Exposed remote-access port (MEDIUM)
22 (SSH), 23 (telnet), 3389 (RDP), 5900/5901 (VNC). Advisory.

### DK-PRIV-001 - World-writable permissions (HIGH)
`chmod 777` / `chmod -R 777` / `chmod a+rwx`: any process in the
container can tamper with the path. Fix: least-privilege ownership and
0700/0755.

### DK-PRIV-002 - sudo/su in RUN (MEDIUM)
Containers already have a hard privilege boundary; sudo masks it.
Fix: switch USER explicitly or use a dedicated stage.

### DK-HYG-001 - Package-index bloat (LOW)
`apt-get update` without `rm -rf /var/lib/apt/lists*` in the same
chain, or `apk add` without `--no-cache`: megabytes of index data ship
in the layer.

### DK-HYG-002 - Missing HEALTHCHECK (LOW)
Final stage declares CMD/ENTRYPOINT but no HEALTHCHECK; orchestrators
cannot detect a wedged process.

### DK-CMD-001 - Shell-form CMD/ENTRYPOINT (LOW)
Runs under `/bin/sh -c`: no signal handling, so SIGTERM never reaches
your process. Fix: JSON exec form.

## Build-context rules

### DK-CTX-001 - Sensitive file ships in the build context (HIGH)
A sensitive path (same pattern family as DK-COPY-001) exists on disk
and is NOT excluded by `.dockerignore` - it will enter the context,
the daemon, and layer caches. Evidence names the exact file and, when
an ignore file exists, the winning line that failed to exclude it.

### DK-CTX-002 - Secret content in a shippable file (HIGH)
A file that would ship matches a high-signal content pattern: AWS
access key ids (`AKIA...`), private key blocks (`-----BEGIN ... PRIVATE
KEY-----`), GitHub fine-grained/classic tokens, Slack tokens,
Anthropic keys, Google API keys, JWTs. Binary files (NUL probe) and
oversized files are skipped. Evidence cites `file:line` and truncates
the match - the secret is never fully echoed. Fix: revoke (it is
burned), remove, ignore, rotate.

### DK-CTX-003 - No .dockerignore with broad COPY (MEDIUM)
The context has no `.dockerignore` while the Dockerfile copies
broadly. Tomorrow's accidental secret ships by default. Fix: create a
reviewed ignore file with an allowlist mindset.

### DK-CTX-004 - Negation defeats an exclusion (HIGH)
A sensitive path is re-included by a `!` pattern after an exclusion
line matched it. Evidence cites both line numbers. This is the classic
"someone added `!.env` to debug and forgot" failure.

### DK-CTX-005 - Context exceeds the scan bound (MEDIUM)
More than 20,000 files: the audit covered the first files only
(fail-closed note). Fix: trim the context or raise the bound
explicitly.

### DK-CTX-ERR - Unreadable .dockerignore (HIGH, fail-closed marker)
The ignore file exists but cannot be read: the audit cannot decide
what ships, so it refuses to certify anything.
