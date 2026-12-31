# Examples

- `Dockerfile.vulnerable` - deliberately violates every rule; audits to
  **BLOCK** (exit code 2).
- `Dockerfile.hardened` - the same service done right; audits to
  **PASS** (exit code 0). The base-image digest is an illustrative
  sample, not a real image reference.
- `leaky-context/` - a build context that would ship `.env` and a
  private-key-marked notes file; the combined audit BLOCKs with
  DK-CTX-001 / DK-CTX-002 evidence.
- `clean-context/` - the same project with a reviewed `.dockerignore`;
  audits to **PASS**.
- `receipts/` - committed, byte-exact receipts. CI re-runs the audits
  and diffs against these files, so any engine change that alters
  output breaks the build.
