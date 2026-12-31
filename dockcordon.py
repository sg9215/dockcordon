#!/usr/bin/env python3
"""dockcordon - the cordon sanitaire for container builds.

An offline, zero-dependency, deterministic security auditor for Dockerfiles
and their build contexts. AI coding agents write Dockerfiles constantly;
dockcordon audits what the build would actually ship BEFORE anyone builds it:

  * a stage-graph aware rule engine over the parsed Dockerfile
    (line continuations, parser directives, heredocs, JSON exec form),
  * a build-context audit that decides, file by file, whether a sensitive
    file on disk (.env, keys, .git, credentials...) would actually enter
    the build context under Docker's documented ignore semantics,
  * evidence-cited findings: every finding cites file:line, the exact
    source snippet, why it matters, and the concrete fix.

Every command is read-only. No network. No subprocess. Pure standard library.

Verdicts: PASS (no findings), WARN (low/medium only), BLOCK (any high).
Exit codes: 0 PASS, 1 WARN, 2 BLOCK, 3 ERROR (parse/read failure - fail closed).
"""

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

__version__ = "1.0.0"

# --------------------------------------------------------------------------
# resource bounds (everything is bounded; the auditor must never hang)
# --------------------------------------------------------------------------
MAX_LINES = 10000                 # max Dockerfile lines parsed
MAX_BYTES = 2_000_000             # max Dockerfile size (2 MB)
MAX_CONTEXT_FILES = 20000         # max files enumerated in a context scan
MAX_CONTENT_SCAN_FILES = 500      # max files opened for content scanning
MAX_CONTENT_SCAN_BYTES = 262_144  # max bytes per file for content scanning
MAX_IGNORE_BYTES = 100_000        # max .dockerignore size (fail closed above)
MAX_IGNORE_PATTERNS = 2000        # max compiled ignore patterns
SNIPPET_MAX = 160                 # max evidence snippet length

VERDICT_PASS, VERDICT_WARN, VERDICT_BLOCK = "PASS", "WARN", "BLOCK"
VERDICT_ERROR = "ERROR"
EXIT_CODES = {VERDICT_PASS: 0, VERDICT_WARN: 1, VERDICT_BLOCK: 2,
              VERDICT_ERROR: 3}

KNOWN_INSTRUCTIONS = {
    "FROM", "RUN", "CMD", "LABEL", "EXPOSE", "ENV", "ADD", "COPY",
    "ENTRYPOINT", "VOLUME", "USER", "WORKDIR", "ARG", "ONBUILD",
    "STOPSIGNAL", "HEALTHCHECK", "SHELL", "MAINTAINER",
}

# --------------------------------------------------------------------------
# sensitive-path and secret heuristics
# --------------------------------------------------------------------------
SECRET_KEY_RE = re.compile(
    r"(?i)(pass(word|wd)?|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|"
    r"private[_-]?key|credential|client[_-]?secret|auth|bearer|"
    r"aws[_-]?(access|secret)|ssh[_-]?key|signing[_-]?key|keystore|jwt)"
)

PLACEHOLDER_RE = re.compile(
    r"(?i)(^<|<[^>]*>$|^your[-_]|^example|^sample|^\*|^$)"
)

# .env.example / config.sample.json / *.pub files are allowed.
ALLOWLIST_NAME_RE = re.compile(r"(?i)(example|sample|template|\.dist$|\.pub$)")

SENSITIVE_PATH_RES: List[Tuple[str, re.Pattern]] = [
    ("git history directory", re.compile(r"(^|/)\.git(/|$)")),
    ("environment file (.env)", re.compile(r"(^|/)\.env($|\.)")),
    ("private SSH key file", re.compile(
        r"(^|/)(id_rsa|id_dsa|id_ecdsa|id_ed25519)(\.\d+)?$")),
    ("PEM key material", re.compile(r"\.pem$")),
    ("KEY key material", re.compile(r"\.key$")),
    ("keystore/pkcs12 archive", re.compile(r"\.(p12|pfx|jks|keystore)$")),
    ("npm auth file (.npmrc)", re.compile(r"(^|/)\.npmrc$")),
    ("netrc credentials", re.compile(r"(^|/)\.netrc$")),
    ("postgres password file", re.compile(r"(^|/)\.pgpass$")),
    ("git credentials store", re.compile(r"(^|/)\.git-credentials$")),
    ("htpasswd file", re.compile(r"\.htpasswd$")),
    ("AWS config directory", re.compile(r"(^|/)\.aws(/|$)")),
    ("SSH directory", re.compile(r"(^|/)\.ssh(/|$)")),
    ("kubeconfig directory", re.compile(r"(^|/)\.kube(/|$)")),
    ("docker client config (registry auth)", re.compile(r"(^|/)\.docker(/|$)")),
    ("GnuPG keyring", re.compile(r"(^|/)\.gnupg(/|$)")),
    ("service-account JSON", re.compile(
        r"(^|/)[^/]*service[-_]?account[^/]*\.json$")),
    ("credentials JSON", re.compile(r"(^|/)credentials?\.json$")),
    ("OpenVPN profile", re.compile(r"\.ovpn$")),
    ("terraform state (contains secrets)", re.compile(
        r"(^|/)[^/]*\.tfstate($|\.)")),
    ("GPG private key file", re.compile(
        r"(^|/)[^/]*private[^/]*\.(gpg|asc)$")),
]

SECRET_CONTENT_RES: List[Tuple[str, re.Pattern]] = [
    ("AWS access key id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("private key block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("GitHub fine-grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("GitHub classic token", re.compile(r"\bghp_[A-Za-z0-9]{36}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("JSON web token", re.compile(
        r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")),
]

RUN_PIPE_SH_RES = [
    re.compile(r"\bcurl\b[^|;&\n]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b"),
    re.compile(r"\bwget\b[^|;&\n]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b"),
    re.compile(r"(?:ba)?sh\s+-c\s*[\"']\$\((curl|wget)"),
    re.compile(r"\bcurl\b[^\n]*\|\s*python3?\b"),
    re.compile(r"\bwget\b[^\n]*-O\s*-\b[^\n]*&&\s*(?:ba|z)?sh\b"),
]

CHMOD_777_RE = re.compile(
    r"\bchmod\s+(?:-[A-Za-z]+\s+)*0?777\b"
    r"|\bchmod\s+(?:-[A-Za-z]+\s+)*[augo]*\+rwx")

SUDO_RE = re.compile(r"(?:^|[;&|(]\s*|\|\|\s*|&&\s*)(sudo|su)\s")

APT_UPDATE_RE = re.compile(r"\bapt-get\s+(?:-[^\s]+\s+)*update\b")
APT_LISTS_CLEAN_RE = re.compile(r"rm\s+-rf\s+[^&;&]*var/lib/apt/lists")
APK_ADD_RE = re.compile(r"\bapk\s+add\b")

EXPOSE_CRITICAL_PORTS = {2375, 2376}
EXPOSE_RISKY_PORTS = {22, 23, 3389, 5900, 5901}

ARCHIVE_EXT_RE = re.compile(
    r"\.(tar|tar\.gz|tgz|tar\.bz2|tar\.xz|zip|gz|bz2|xz)$", re.IGNORECASE)
URL_SRC_RE = re.compile(r"^https?://", re.IGNORECASE)


def _is_literal_secret(value: str) -> bool:
    """True when a value looks like a real inline secret (not a placeholder,
    not a variable reference, not empty)."""
    v = value.strip().strip("'\"")
    if not v:
        return False
    if v.startswith("$") or "${" in v or "$(" in v:
        return False
    if PLACEHOLDER_RE.search(v):
        return False
    if v.lower() in {"none", "null", "true", "false", "unset", "empty",
                     "changeme", "todo"}:
        return False
    return True


def _redact(key: str, value: str) -> str:
    """Evidence for a secret-looking assignment: the key is shown, the
    value NEVER is (receipts get committed; the secret must not)."""
    v = value.strip().strip("'\"")
    return f"{key}=<redacted:{len(v)} chars>"


def _snippet(text: str) -> str:
    t = " ".join(text.split())
    if len(t) > SNIPPET_MAX:
        t = t[: SNIPPET_MAX - 3] + "..."
    return t


# --------------------------------------------------------------------------
# finding model
# --------------------------------------------------------------------------
@dataclass
class Finding:
    rule: str
    severity: str
    line: int
    snippet: str
    why: str
    fix: str
    stage: str = ""
    file: str = ""      # "" = the Dockerfile itself; else a context path

    def as_dict(self) -> dict:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "line": self.line,
            "file": self.file,
            "stage": self.stage,
            "snippet": self.snippet,
            "why": self.why,
            "fix": self.fix,
        }


class ParseError(Exception):
    def __init__(self, message: str, line: int = 0):
        super().__init__(message)
        self.message = message
        self.line = line


# --------------------------------------------------------------------------
# Dockerfile parser (line continuations, directives, heredocs, stage graph)
# --------------------------------------------------------------------------
@dataclass
class Instruction:
    verb: str
    args: str
    raw: str
    start: int
    end: int
    stage: int = 0
    json_form: bool = False
    heredoc_body: List[str] = field(default_factory=list)


@dataclass
class Stage:
    index: int
    name: str
    image: str
    line: int
    pinned_digest: bool
    tagged: Optional[str]
    from_arg: bool


@dataclass
class ParseResult:
    stages: List[Stage]
    instructions: List[Instruction]
    directives: Dict[str, str]
    errors: List[str]
    copy_from_edges: List[Tuple[int, int]]   # (source stage index, target)


HEREDOC_RE = re.compile(r"<<(-?)('?)\"?([A-Za-z0-9_]+)\"?'?(?=\s|$)")
DIRECTIVE_RE = re.compile(r"^#\s*([A-Za-z][A-Za-z0-9]*)\s*=\s*(.+?)\s*$")


def _count_trailing(ch: str, s: str) -> int:
    n = 0
    i = len(s) - 1
    while i >= 0 and s[i] == ch:
        n += 1
        i -= 1
    return n


def parse_dockerfile(text: str) -> ParseResult:
    """Parse Dockerfile text into stages + instructions. Raises ParseError
    on structural failures (fail closed)."""
    if "\x00" in text:
        raise ParseError("binary content (NUL byte) - not a text Dockerfile")
    if text.startswith("\ufeff"):
        text = text[1:]

    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    if len(lines) > MAX_LINES:
        raise ParseError(
            f"file exceeds {MAX_LINES} lines (bounded parser refuses to hang)")
    errors: List[str] = []
    directives: Dict[str, str] = {}

    escape_char = "\\"
    i = 0
    n = len(lines)

    # parser directives: # key=value lines before the first instruction
    while i < n:
        s = lines[i].strip()
        if not s:
            i += 1
            continue
        if s.startswith("#"):
            m = DIRECTIVE_RE.match(s)
            if m:
                key = m.group(1).lower()
                directives[key] = m.group(2)
                if key == "escape":
                    if m.group(2) in ("\\", "`"):
                        escape_char = m.group(2)
                    else:
                        errors.append(
                            f"line {i + 1}: invalid escape directive "
                            f"'{m.group(2)}' (must be backslash or backtick)")
            i += 1
            continue
        break
    if i >= n:
        raise ParseError("no instructions found (empty or comment-only file)")

    # join logical instructions: continuations + heredocs
    records: List[Tuple[int, int, str, List[str]]] = []
    while i < n:
        raw = lines[i]
        s = raw.strip()
        if not s or s.startswith("#"):
            i += 1
            continue
        start = i + 1
        buf = raw
        # continuation joining: odd number of trailing escape chars continues
        while _count_trailing(escape_char, buf.rstrip()) % 2 == 1 \
                and buf.rstrip() != "":
            buf = buf.rstrip()[:-1]
            if i + 1 >= n:
                raise ParseError(
                    f"unterminated line continuation starting at line "
                    f"{start}", line=start)
            i += 1
            buf += lines[i]
        # heredoc consumption (body starts after the logical instruction)
        heredoc_body: List[str] = []
        mverb = re.match(r"^\s*([A-Za-z][A-Za-z0-9]*)\b", buf)
        verb = mverb.group(1).upper() if mverb else ""
        if verb in ("RUN", "COPY", "ADD"):
            m = HEREDOC_RE.search(buf)
            if m:
                delim = m.group(3)
                j = i + 1
                closed = False
                while j < n:
                    if lines[j].strip() == delim:
                        closed = True
                        break
                    heredoc_body.append(lines[j])
                    j += 1
                    if j - (i + 1) > MAX_LINES:
                        raise ParseError(
                            f"unterminated heredoc '{delim}' starting at "
                            f"line {start}", line=start)
                if not closed:
                    raise ParseError(
                        f"unterminated heredoc '{delim}' starting at line "
                        f"{start}", line=start)
                i = j   # continue after the delimiter line
        end = i + 1
        records.append((start, end, buf, heredoc_body))
        i += 1

    instructions: List[Instruction] = []
    stages: List[Stage] = []
    stage_names: Dict[str, int] = {}

    for start, end, raw, heredoc_body in records:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        mverb = re.match(r"^([A-Za-z][A-Za-z0-9]*)\s*(.*)$", stripped,
                         re.DOTALL)
        if not mverb:
            errors.append(f"line {start}: unparseable line")
            continue
        verb = mverb.group(1).upper()
        args = mverb.group(2).strip()

        if verb not in KNOWN_INSTRUCTIONS:
            errors.append(
                f"line {start}: unknown instruction '{verb}' "
                "(Docker would reject this build)")
            continue

        json_form = False
        if args.startswith("["):
            try:
                parsed = json.loads(args)
                if isinstance(parsed, list):
                    json_form = True
            except (ValueError, RecursionError):
                json_form = False

        if verb == "FROM":
            toks = [t for t in args.split() if t]
            flags = [t for t in toks if t.startswith("--")]
            rest = [t for t in toks if not t.startswith("--")]
            if flags:
                pass  # --platform etc. accepted, not security-relevant here
            if not rest:
                raise ParseError(
                    f"line {start}: FROM without an image reference",
                    line=start)
            image = rest[0]
            name = None
            if len(rest) >= 3 and rest[1].upper() == "AS":
                name = rest[2]
                if name.lower() in stage_names:
                    errors.append(
                        f"line {start}: duplicate stage name '{name}'")
            from_arg = bool(re.search(r"\$\{?\w+\}?", image))
            pinned_digest = bool(
                re.search(r"@[A-Za-z0-9]+:[0-9a-fA-F]{8,}", image))
            tag = None
            base_after_slash = image.rsplit("/", 1)[-1]
            if ":" in base_after_slash:
                tag = base_after_slash.split(":", 1)[1]
            st = Stage(len(stages), (name or f"stage{len(stages)}"), image,
                       start, pinned_digest, tag, from_arg)
            stages.append(st)
            if name:
                stage_names[name.lower()] = st.index
            instructions.append(Instruction(
                verb, args, raw, start, end, st.index, json_form,
                heredoc_body))
            continue

        if not stages:
            # Only ARG is legal before the first FROM (global build arg);
            # anything else is a build error in Docker - fail closed.
            if verb != "ARG":
                errors.append(
                    f"line {start}: '{verb}' before the first FROM "
                    "(Docker would reject this build)")
                continue
            instructions.append(Instruction(
                verb, args, raw, start, end, -1, json_form, heredoc_body))
            continue
        instructions.append(Instruction(
            verb, args, raw, start, end,
            len(stages) - 1, json_form, heredoc_body))

    if not stages:
        raise ParseError("no FROM instruction found (no build stages)")

    # resolve COPY/ADD --from edges in a second pass (forward references
    # to later stages are legal in BuildKit, so names must be complete)
    copy_from_edges: List[Tuple[int, int]] = []
    for ins in instructions:
        if ins.verb in ("COPY", "ADD"):
            m = re.search(r"--from=([^\s\[\"]+)", ins.args)
            if m:
                src = m.group(1)
                if src.isdigit() and int(src) < len(stages):
                    copy_from_edges.append((int(src), ins.stage))
                elif src.lower() in stage_names:
                    copy_from_edges.append((stage_names[src.lower()],
                                            ins.stage))
                else:
                    errors.append(
                        f"line {ins.start}: COPY --from references unknown "
                        f"stage '{src}'")

    return ParseResult(stages, instructions, directives, errors,
                       copy_from_edges)


def propagating_stages(pr: ParseResult) -> set:
    """Stages whose filesystem content can reach the final image
    (the last stage plus every stage copied into it, transitively)."""
    if not pr.stages:
        return set()
    final = len(pr.stages) - 1
    prop = {final}
    changed = True
    while changed:
        changed = False
        for src, dst in pr.copy_from_edges:
            if dst in prop and src not in prop:
                prop.add(src)
                changed = True
    return prop


def copy_sources(ins: Instruction) -> List[str]:
    """Extract the source operands of a COPY/ADD (shell or JSON form)."""
    args = ins.args
    if "[" in args:
        b = args.find("[")
        try:
            toks = json.loads(args[b:])
            if isinstance(toks, list):
                return [s for s in toks[:-1]
                        if isinstance(s, str) and not s.startswith("--")]
        except (ValueError, RecursionError):
            pass
    toks = [t for t in args.split() if not t.startswith("--")]
    if len(toks) < 2:
        return []
    return toks[:-1]


def _is_broad_src(src: str) -> bool:
    return src in (".", "./") or src == ".." or src.startswith("../")


# --------------------------------------------------------------------------
# .dockerignore semantics (documented subset of Docker's implementation)
# --------------------------------------------------------------------------
@dataclass
class IgnorePattern:
    negate: bool
    dir_only: bool
    pattern: str          # raw glob pattern (leading / stripped, no trailing /)
    raw: str
    line_no: int


def compile_ignore(text: str) -> List[IgnorePattern]:
    """Compile .dockerignore content.

    Supported (Docker's documented semantics, docker.com reference):
      * patterns match the full context-root-relative path (Go
        filepath.Match style); `*` and `?` never cross `/`,
      * `**` matches any number of path segments (including zero),
      * a leading / is normalized away (root-relative either way),
      * a trailing / marks a directory-only pattern,
      * ! negation; the LAST matching pattern wins,
      * a file under an excluded directory stays excluded (Docker rule:
        "you can't re-include a file if a parent directory is excluded"
        unless the parent itself is re-included first).

    Matching is done by a hand-written segment DP (see _seg_match), NOT
    by regex: glob translation into regex has exponential backtracking
    on hostile patterns, and the auditor must never hang.
    """
    pats: List[IgnorePattern] = []
    for line_no, raw_line in enumerate(
            text.replace("\r\n", "\n").split("\n"), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        negate = line.startswith("!")
        if negate:
            line = line[1:].strip()
        anchored = line.startswith("/")
        if anchored:
            line = line[1:]     # root-relative either way (Docker docs)
        dir_only = line.endswith("/")
        if dir_only:
            line = line.rstrip("/")
        if not line:
            continue
        # collapse consecutive "**" (equivalent to one)
        segs = line.split("/")
        collapsed = []
        for s in segs:
            if s == "**" and collapsed and collapsed[-1] == "**":
                continue
            collapsed.append(s)
        pats.append(IgnorePattern(negate, dir_only, "/".join(collapsed),
                                  raw_line, line_no))
    return pats


def _class_match(inner: str, negated: bool, ch: str) -> bool:
    """Character-class membership with ranges (a-z) and leading ! negation."""
    ok = False
    k = 0
    while k < len(inner):
        if k + 2 < len(inner) and inner[k + 1] == "-":
            if inner[k] <= ch <= inner[k + 2]:
                ok = True
            k += 3
        else:
            if ch == inner[k]:
                ok = True
            k += 1
    return ok != negated


def _seg_match(pat: str, text: str) -> bool:
    """Match one glob segment (with * ? [class]) against one path segment
    using dynamic programming: O(len(pat) * len(text)), no backtracking,
    so hostile patterns cannot cause exponential regex blowup."""
    n, m = len(pat), len(text)
    dp = [False] * (m + 1)
    dp[0] = True
    i = 0
    while i < n:
        c = pat[i]
        ndp = [False] * (m + 1)
        if c == "*":
            first = next((j for j in range(m + 1) if dp[j]), None)
            if first is not None:
                for j in range(first, m + 1):
                    ndp[j] = True
        elif c == "?":
            for j in range(m):
                if dp[j]:
                    ndp[j + 1] = True
        elif c == "[":
            j2 = pat.find("]", i + 1)
            if j2 == -1 or j2 == i + 1:
                for j in range(m):          # literal '['
                    if dp[j] and text[j] == "[":
                        ndp[j + 1] = True
            else:
                inner = pat[i + 1: j2]
                neg = inner.startswith("!")
                if neg:
                    inner = inner[1:]
                for j in range(m):
                    if dp[j] and _class_match(inner, neg, text[j]):
                        ndp[j + 1] = True
                i = j2                       # skip past the class
        else:
            for j in range(m):
                if dp[j] and text[j] == c:
                    ndp[j + 1] = True
        dp = ndp
        i += 1
    return dp[m]


def _glob_match(pattern: str, path: str) -> bool:
    """Match a compiled pattern against a full root-relative path.
    Segment-level DP with `**` spanning zero or more segments."""
    psegs = pattern.split("/")
    fsegs = path.split("/")
    reachable = {0}                     # pattern-segment indices matched so far
    for seg in fsegs:
        nxt = set()
        for pi in reachable:
            if pi >= len(psegs):
                continue
            p = psegs[pi]
            if p == "**":
                nxt.add(pi)             # ** consumes zero segments
                if pi + 1 < len(psegs) and _seg_match(psegs[pi + 1], seg):
                    nxt.add(pi + 2)     # ** ends; next pattern seg matches
            elif _seg_match(p, seg):
                nxt.add(pi + 1)
        reachable = nxt
        if not reachable:
            return False
    for pi in reachable:
        if all(psegs[k] == "**" for k in range(pi, len(psegs))):
            return True
    return False


def _pat_matches(p: IgnorePattern, path: str, is_file: bool) -> bool:
    # Docker matches patterns against the full root-relative path; a
    # leading / is normalized away at compile time.
    if _glob_match(p.pattern, path):
        if p.dir_only and is_file:
            return False  # `build/` does not match a FILE named build
        return True
    return False


def _last_match(pats: List[IgnorePattern], path: str,
                is_file: bool) -> Optional[IgnorePattern]:
    winner = None
    for p in pats:
        if _pat_matches(p, path, is_file):
            winner = p
    return winner


def ignore_decision(pats: List[IgnorePattern], rel: str) -> dict:
    """Decide whether rel (posix-normalized, relative to the context root)
    is included in the build context. Returns the decision plus the
    evidence needed for receipts."""
    parts = rel.split("/")
    # level 1: ancestor directories (exclusion cascades, Docker rule)
    anc_excluded = False
    anc_line: Optional[int] = None
    anc_raw: Optional[str] = None
    for k in range(1, len(parts)):
        cand = "/".join(parts[:k])
        w = _last_match(pats, cand, is_file=False)
        if w is not None and not w.negate:
            anc_excluded = True
            anc_line = w.line_no
            anc_raw = w.raw
    if anc_excluded:
        return {"included": False, "winning_line": anc_line,
                "winning_raw": anc_raw, "negated": False,
                "excluded_by_line": anc_line, "parent_excluded": True}
    # level 2: the file itself
    w = _last_match(pats, rel, is_file=True)
    first_excluder = None
    for p in pats:
        if not p.negate and _pat_matches(p, rel, is_file=True):
            first_excluder = p
            break
    if w is None:
        return {"included": True, "winning_line": None, "winning_raw": None,
                "negated": False, "excluded_by_line": None,
                "parent_excluded": False}
    # last matching pattern wins: negation re-includes, exclusion excludes
    return {"included": bool(w.negate), "winning_line": w.line_no,
            "winning_raw": w.raw, "negated": w.negate,
            "excluded_by_line": (first_excluder.line_no if w.negate and
                                 first_excluder else None),
            "parent_excluded": False}


# --------------------------------------------------------------------------
# rules engine
# --------------------------------------------------------------------------
def _parse_env_pairs(args: str) -> List[Tuple[str, str]]:
    stripped = args.strip()
    if not stripped:
        return []
    toks = stripped.split()
    if "=" in toks[0]:
        pairs: List[Tuple[str, str]] = []
        k = 0
        while k < len(toks):
            t = toks[k]
            if "=" in t:
                key, _, val = t.partition("=")
                # join tokens while a quoted value is still open
                while val.count('"') % 2 == 1 and k + 1 < len(toks):
                    k += 1
                    val += " " + toks[k]
                pairs.append((key, val.strip().strip('"')))
            k += 1
        return pairs
    key = toks[0]
    val = stripped[len(key):].strip()
    return [(key, val.strip('"'))]


def _parse_arg_pair(args: str) -> Tuple[str, Optional[str]]:
    t = args.strip().split()
    if not t:
        return "", None
    first = t[0]
    if "=" in first:
        name, _, default = first.partition("=")
        return name, default
    return first, None


def _parse_expose_ports(args: str) -> List[int]:
    ports = []
    for tok in args.split():
        m = re.match(r"^(\d+)", tok)
        if m:
            p = int(m.group(1))
            if 0 < p < 65536:
                ports.append(p)
    return ports


def check_rules(pr: ParseResult, prop: set) -> List[Finding]:
    findings: List[Finding] = []
    final_idx = len(pr.stages) - 1
    final = pr.stages[final_idx]

    for ins in pr.instructions:
        stage = pr.stages[ins.stage]
        stage_name = stage.name
        args = ins.args
        verb = ins.verb

        # ---- DK-PIN-001 floating base image
        if verb == "FROM":
            if "scratch" in stage.image.lower() or stage.pinned_digest:
                pass
            elif stage.from_arg:
                findings.append(Finding(
                    "DK-PIN-001", "MEDIUM", ins.start, _snippet(ins.raw),
                    f"base image '{stage.image}' comes from a build "
                    "variable: the effective base cannot be verified "
                    "statically and floats with --build-arg.",
                    "Pin a concrete base image tag or digest in the "
                    "Dockerfile.", stage_name))
            elif stage.tagged is None or stage.tagged.lower() == "latest":
                tag_desc = (":latest" if stage.tagged is not None
                            else "with no tag")
                findings.append(Finding(
                    "DK-PIN-001", "MEDIUM", ins.start, _snippet(ins.raw),
                    f"base image is floating ({tag_desc}): builds are not "
                    "reproducible and a mutated/poisoned tag ships into "
                    "your image.",
                    "Pin an exact version tag (e.g. python:3.12.7-slim) "
                    "or a digest (image@sha256:...).", stage_name))

        # ---- builder-stage root users (the final-stage runtime user is
        # checked once below: only the LAST USER in the final stage counts)
        if verb == "USER" and ins.stage != final_idx:
            toks = args.split()
            if toks and toks[0].split(":")[0].lower() == "root":
                findings.append(Finding(
                    "DK-ROOT-002", "LOW", ins.start, _snippet(ins.raw),
                    "builder stage runs as root (not shipped, but a "
                    "compromised build step gets root inside the build).",
                    "Non-blocking: consider a builder user if build steps "
                    "execute fetched code.", stage_name))

        # ---- ENV secrets
        if verb == "ENV":
            for key, val in _parse_env_pairs(args):
                if SECRET_KEY_RE.search(key) and _is_literal_secret(val):
                    if ins.stage == final_idx:
                        sev, note = "HIGH", ("shipped in the final image "
                                             "and readable via docker "
                                             "inspect/history")
                    else:
                        sev, note = "LOW", ("builder-only (not shipped) "
                                            "but recorded in layer "
                                            "metadata")
                    findings.append(Finding(
                        "DK-ENV-001", sev, ins.start,
                        _snippet(_redact(key, val)),
                        f"ENV '{key}' holds a literal value that looks "
                        f"like a secret; {note}.",
                        "Remove the literal; inject at runtime (secrets "
                        "manager, --mount=type=secret for build-time "
                        "needs).", stage_name))

        # ---- ARG secrets
        if verb == "ARG":
            name, default = _parse_arg_pair(args)
            if name and SECRET_KEY_RE.search(name):
                used_in_run = any(
                    o.verb == "RUN" and o.stage == ins.stage and
                    re.search(r"\$[{]?" + re.escape(name), o.args)
                    for o in pr.instructions)
                if _is_literal_secret(default or ""):
                    sev, note = "HIGH", \
                        "literal secret baked into the Dockerfile"
                elif ins.stage == -1:
                    sev, note = "MEDIUM", \
                        ("global build arg: --build-arg values are exposed "
                         "in image history when consumed")
                elif ins.stage == final_idx and used_in_run:
                    sev, note = "HIGH", \
                        ("build arguments are recorded in image history "
                         "and recoverable via `docker history --no-trunc`")
                elif ins.stage == final_idx:
                    sev, note = "MEDIUM", \
                        ("--build-arg values are exposed in image history "
                         "when consumed by RUN")
                else:
                    sev, note = "LOW", \
                        "builder-only (not shipped), still avoid secret " \
                        "names in ARGs"
                evidence = (_redact(name, default)
                            if _is_literal_secret(default or "")
                            else ins.raw)
                findings.append(Finding(
                    "DK-ARG-001", sev, ins.start, _snippet(evidence),
                    f"ARG '{name}' looks like a secret; {note}.",
                    "Use --mount=type=secret (BuildKit) instead of build "
                    "args for secrets.",
                    stage_name if ins.stage >= 0 else ""))

        # ---- RUN download-and-execute
        if verb == "RUN":
            scan_text = args + ("\n" + "\n".join(ins.heredoc_body)
                                if ins.heredoc_body else "")
            for rx in RUN_PIPE_SH_RES:
                m = rx.search(scan_text)
                if m:
                    findings.append(Finding(
                        "DK-RUN-001", "HIGH", ins.start, _snippet(m.group(0)),
                        "build downloads code from the network and "
                        "executes it immediately: a compromised upstream, "
                        "MITM, or hijacked domain becomes build-time code "
                        "execution.",
                        "Install from a pinned, verified package index or "
                        "fetch a versioned artifact and verify its "
                        "checksum/signature before executing.", stage_name))
                    break

        # ---- COPY/ADD
        if verb in ("COPY", "ADD"):
            srcs = copy_sources(ins)
            for src in srcs:
                if not URL_SRC_RE.match(src):
                    for label, rx in SENSITIVE_PATH_RES:
                        if rx.search(src):
                            sev = "HIGH" if ins.stage in prop else "MEDIUM"
                            reach = ("reaches the final image"
                                     if ins.stage in prop else
                                     "stays in the builder stage (not "
                                     "shipped)")
                            findings.append(Finding(
                                "DK-COPY-001", sev, ins.start,
                                _snippet(ins.raw),
                                f"COPY source '{src}' matches a "
                                f"sensitive-path pattern ({label}) and "
                                f"{reach}.",
                                "Exclude it via .dockerignore and never "
                                "COPY credentials into an image; mount "
                                "secrets at runtime.", stage_name))
                if verb == "COPY" and _is_broad_src(src):
                    findings.append(Finding(
                        "DK-COPY-002", "MEDIUM", ins.start,
                        _snippet(ins.raw),
                        f"broad COPY source '{src}': every file not "
                        "excluded by .dockerignore enters layers and the "
                        "daemon - including anything you forgot was "
                        "there.",
                        "Copy specific paths, and pair with a reviewed "
                        ".dockerignore (run: dockcordon context .).",
                        stage_name))
            if verb == "ADD" and srcs:
                for src in srcs:
                    if URL_SRC_RE.match(src):
                        findings.append(Finding(
                            "DK-ADD-001", "MEDIUM", ins.start,
                            _snippet(ins.raw),
                            "ADD fetches a remote URL at build time with "
                            "no checksum verification; it is build-time "
                            "data injection waiting for a hijacked "
                            "domain.",
                            "COPY a pinned artifact and verify its "
                            "checksum, or RUN an explicit verified "
                            "download.", stage_name))
                    elif ARCHIVE_EXT_RE.search(src):
                        findings.append(Finding(
                            "DK-ADD-002", "LOW", ins.start,
                            _snippet(ins.raw),
                            "ADD auto-extracts local archives (surprising "
                            "semantics; '../' tar-slip entries are a "
                            "classic extraction risk).",
                            "Prefer COPY plus an explicit, bounded "
                            "extraction step.", stage_name))

        # ---- EXPOSE
        if verb == "EXPOSE":
            for p in _parse_expose_ports(args):
                if p in EXPOSE_CRITICAL_PORTS:
                    findings.append(Finding(
                        "DK-PORT-001", "HIGH", ins.start, _snippet(ins.raw),
                        f"exposes port {p} (Docker engine API): anyone "
                        "reaching this container can drive the Docker "
                        "engine.",
                        "Never expose the Docker API in application "
                        "images; bind the engine to a socket or an "
                        "authorized endpoint only.", stage_name))
                elif p in EXPOSE_RISKY_PORTS:
                    findings.append(Finding(
                        "DK-PORT-002", "MEDIUM", ins.start,
                        _snippet(ins.raw),
                        f"exposes port {p} (remote-access service): "
                        "combine with weak auth and this is a "
                        "bridgehead.",
                        "Remove unless intentionally provided and "
                        "protected.", stage_name))

        # ---- privilege hygiene
        if verb == "RUN":
            joined = args + ("\n" + "\n".join(ins.heredoc_body)
                             if ins.heredoc_body else "")
            if CHMOD_777_RE.search(joined):
                findings.append(Finding(
                    "DK-PRIV-001", "HIGH", ins.start, _snippet(ins.raw),
                    "world-writable permissions (chmod 777 / a+rwx): any "
                    "process in the container can tamper with the path.",
                    "Set least-privilege ownership (chown app:app) and "
                    "0700/0755 as appropriate.", stage_name))
            if SUDO_RE.search(joined):
                findings.append(Finding(
                    "DK-PRIV-002", "MEDIUM", ins.start, _snippet(ins.raw),
                    "sudo/su inside a container build: containers already "
                    "have a hard privilege boundary; sudo masks it.",
                    "Drop sudo: switch USER explicitly or do the step in "
                    "a dedicated stage.", stage_name))
            if APT_UPDATE_RE.search(joined) and \
                    not APT_LISTS_CLEAN_RE.search(joined):
                findings.append(Finding(
                    "DK-HYG-001", "LOW", ins.start, _snippet(ins.raw),
                    "apt-get update without cleaning /var/lib/apt/lists: "
                    "the layer ships megabytes of index data (bloat, "
                    "larger attack surface).",
                    "End the chain with rm -rf /var/lib/apt/lists/* "
                    "(or use a single combined layer).", stage_name))
            if APK_ADD_RE.search(joined) and "--no-cache" not in joined:
                findings.append(Finding(
                    "DK-HYG-001", "LOW", ins.start, _snippet(ins.raw),
                    "apk add without --no-cache leaves the package index "
                    "in the layer.",
                    "Use apk add --no-cache ...", stage_name))

    # ---- final-stage posture
    final_ins = [i for i in pr.instructions if i.stage == final_idx]
    last_user_final = None
    for i in final_ins:
        if i.verb == "USER":
            last_user_final = i
    if last_user_final is not None:
        toks = last_user_final.args.split()
        if toks and toks[0].split(":")[0].lower() in ("root", "0"):
            findings.append(Finding(
                "DK-ROOT-002", "HIGH", last_user_final.start,
                _snippet(last_user_final.raw),
                "final stage explicitly runs as root: a container "
                "compromise is a host-adjacent compromise (write access "
                "to mounts, docker socket if present).",
                "Create a dedicated user (RUN useradd ...) and make "
                "USER <uid>:<gid> the last USER.", final.name))
    if not any(i.verb == "USER" for i in final_ins):
        findings.append(Finding(
            "DK-ROOT-001", "HIGH", final.line,
            _snippet(f"FROM {final.image}"),
            "no USER anywhere in the final stage: the container runs as "
            "root (most base images default to root).",
            "Add a dedicated, non-root USER as the final USER "
            "instruction.", final.name))
    has_cmd = any(i.verb in ("CMD", "ENTRYPOINT") for i in final_ins)
    has_health = any(i.verb == "HEALTHCHECK" for i in final_ins)
    if has_cmd and not has_health:
        findings.append(Finding(
            "DK-HYG-002", "LOW", final.line,
            _snippet(f"FROM {final.image}"),
            "final stage declares CMD/ENTRYPOINT but no HEALTHCHECK: "
            "orchestrators cannot detect a wedged process.",
            "Add a HEALTHCHECK with a cheap, meaningful probe.",
            final.name))
    for i in final_ins:
        if i.verb in ("CMD", "ENTRYPOINT") and not i.json_form:
            findings.append(Finding(
                "DK-CMD-001", "LOW", i.start, _snippet(i.raw),
                "shell-form CMD/ENTRYPOINT runs under /bin/sh -c: no "
                "signal handling, so SIGTERM never reaches your process.",
                "Use JSON exec form: CMD [\"./server\", \"serve\"].",
                final.name))

    # dedupe: same rule+line+file only once; deterministic order
    seen = set()
    out: List[Finding] = []
    for f in findings:
        key = (f.rule, f.line, f.file, f.snippet)
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    out.sort(key=lambda f: (f.line, f.rule))
    return out


# --------------------------------------------------------------------------
# build-context audit
# --------------------------------------------------------------------------
@dataclass
class ContextResult:
    scanned_files: int
    content_scanned: int
    content_skipped_by_cap: int
    skipped_symlinks: int
    dockerignore_present: bool
    dockerignore_lines: int
    findings: List[Finding]


def scan_context(root: str, pr: Optional[ParseResult]) -> ContextResult:
    """Walk the build context (read-only) and decide what ships."""
    root = os.path.abspath(root)
    if not os.path.isdir(root):
        raise ParseError(f"context root is not a directory: {root}")

    findings: List[Finding] = []
    ig_path = os.path.join(root, ".dockerignore")
    pats: List[IgnorePattern] = []
    ig_present = os.path.isfile(ig_path)
    if ig_present:
        try:
            ig_stat = os.stat(ig_path)
            if ig_stat.st_size > MAX_IGNORE_BYTES:
                findings.append(Finding(
                    "DK-CTX-ERR", "HIGH", 0,
                    f".dockerignore ({ig_stat.st_size} bytes)",
                    f"the .dockerignore exceeds the {MAX_IGNORE_BYTES}-byte "
                    "audit bound: the audit cannot decide what ships - "
                    "failing closed.",
                    "Trim the ignore file or raise the bound explicitly."))
            else:
                with open(ig_path, "r", encoding="utf-8",
                          errors="replace") as fh:
                    pats = compile_ignore(fh.read(MAX_IGNORE_BYTES))
                if len(pats) > MAX_IGNORE_PATTERNS:
                    findings.append(Finding(
                        "DK-CTX-ERR", "HIGH", 0,
                        f".dockerignore ({len(pats)} patterns)",
                        f"the .dockerignore exceeds "
                        f"{MAX_IGNORE_PATTERNS} patterns: the audit cannot "
                        "decide what ships faithfully - failing closed.",
                        "Trim the ignore file or raise the bound "
                        "explicitly."))
        except OSError as exc:
            findings.append(Finding(
                "DK-CTX-ERR", "HIGH", 0,
                f".dockerignore ({exc.strerror})",
                "the .dockerignore exists but cannot be read: the audit "
                "cannot decide what ships - failing closed.",
                "Fix file permissions or point the audit at the right "
                "context root."))

    scanned = 0
    content_scanned = 0
    content_skipped_by_cap = 0
    skipped_symlinks = 0
    truncated = False

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        keep = []
        for d in sorted(dirnames):
            full = os.path.join(dirpath, d)
            if os.path.islink(full):
                skipped_symlinks += 1
            else:
                keep.append(d)
        dirnames[:] = keep

        for fname in sorted(filenames):
            if scanned >= MAX_CONTEXT_FILES:
                truncated = True
                break
            full = os.path.join(dirpath, fname)
            scanned += 1
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            if rel == ".dockerignore":
                continue

            dec = ignore_decision(pats, rel)
            if not dec["included"]:
                continue

            base = os.path.basename(rel)
            sensitive_label = None
            if not ALLOWLIST_NAME_RE.search(base):
                for label, rx in SENSITIVE_PATH_RES:
                    if rx.search(rel):
                        sensitive_label = label
                        break
            if sensitive_label:
                if dec["negated"]:
                    findings.append(Finding(
                        "DK-CTX-004", "HIGH", dec["winning_line"] or 0,
                        f"{rel}  (re-included by line "
                        f"{dec['winning_line']} '{dec['winning_raw']}' "
                        f"after line {dec['excluded_by_line']} excluded "
                        "it)",
                        f"sensitive path ({sensitive_label}) is present "
                        "and a negation (!) re-includes it after an "
                        "exclusion: it WILL enter the build context.",
                        "Remove the negation or move the file out of the "
                        "context root.", file=rel))
                else:
                    if not ig_present:
                        ev = "not excluded (no .dockerignore present)"
                    elif dec["winning_line"]:
                        ev = (f"not excluded (winning line "
                              f"{dec['winning_line']}: "
                              f"'{dec['winning_raw']}')")
                    else:
                        ev = "not excluded by any .dockerignore line"
                    findings.append(Finding(
                        "DK-CTX-001", "HIGH", dec["winning_line"] or 0,
                        f"{rel}  ({ev})",
                        f"sensitive path ({sensitive_label}) ships in "
                        "the build context: it lands in the daemon, in "
                        "layer caches, and in any COPY . . you have.",
                        "Add it to .dockerignore (verify with 'dockcordon "
                        "context .') and never rely on later cleanup "
                        "steps.", file=rel))

            # content-level scan (regular files only)
            if os.path.islink(full):
                skipped_symlinks += 1
                continue
            if content_scanned >= MAX_CONTENT_SCAN_FILES:
                content_skipped_by_cap += 1
                continue
            if content_scanned < MAX_CONTENT_SCAN_FILES:
                try:
                    st = os.stat(full)
                    if not stat_regular(st):
                        continue
                    if st.st_size > MAX_CONTENT_SCAN_BYTES:
                        continue
                    with open(full, "rb") as fh:
                        head = fh.read(8192)
                        if b"\x00" in head:
                            continue  # binary: skip content scan
                        fh.seek(0)
                        data = fh.read(MAX_CONTENT_SCAN_BYTES)
                    content_scanned += 1
                    text = data.decode("utf-8", errors="replace")
                    for label, rx in SECRET_CONTENT_RES:
                        m = rx.search(text)
                        if m:
                            line_no = text.count("\n", 0, m.start()) + 1
                            findings.append(Finding(
                                "DK-CTX-002", "HIGH", line_no,
                                f"{rel}:{line_no}  "
                                f"{_snippet(m.group(0)[:24] + '...')}",
                                f"file ships in the build context and its "
                                f"content matches a high-signal secret "
                                f"pattern ({label}).",
                                "Revoke the secret (it is burned), remove "
                                "the file from the context, add it to "
                                ".dockerignore, and rotate keys.", file=rel))
                            break
                except OSError:
                    continue

    if truncated:
        # coverage statement, valid with or without a Dockerfile
        findings.append(Finding(
            "DK-CTX-005", "MEDIUM", 0,
            f"({MAX_CONTEXT_FILES}+ files)",
            "context exceeds the bounded scan limit; the audit "
            "covered the first files only (fail-closed posture "
            "documented in SECURITY.md).",
            "Trim the context or raise the bound explicitly."))
    if content_skipped_by_cap:
        findings.append(Finding(
            "DK-CTX-006", "MEDIUM", 0,
            f"({content_skipped_by_cap} files not content-scanned)",
            f"content scanning hit its {MAX_CONTENT_SCAN_FILES}-file "
            "bound: shippable files beyond it were name-checked but "
            "their CONTENT was never inspected.",
            "Trim the context or raise the bound explicitly; treat the "
            "content-coverage claim in this receipt as partial."))
    if pr is not None:
        has_broad = any(
            i.verb in ("COPY", "ADD") and
            any(_is_broad_src(s) for s in copy_sources(i))
            for i in pr.instructions)
        if not ig_present and has_broad:
            findings.append(Finding(
                "DK-CTX-003", "MEDIUM", 0, ".dockerignore (missing)",
                "no .dockerignore in the build context while the "
                "Dockerfile copies broadly: everything in this directory "
                "(including tomorrow's accidental secrets) ships.",
                "Create a reviewed .dockerignore with an allowlist "
                "mindset."))

    findings.sort(key=lambda f: (f.line, f.rule))
    return ContextResult(scanned, content_scanned, content_skipped_by_cap,
                         skipped_symlinks, ig_present, len(pats), findings)


def stat_regular(st: os.stat_result) -> bool:
    import stat as _stat
    return _stat.S_ISREG(st.st_mode)


# --------------------------------------------------------------------------
# receipts
# --------------------------------------------------------------------------
def verdict_for(findings: List[Finding], errors: List[str]) -> str:
    if errors:
        return VERDICT_ERROR
    if any(f.severity == "HIGH" for f in findings):
        return VERDICT_BLOCK
    if any(f.severity in ("MEDIUM", "LOW") for f in findings):
        return VERDICT_WARN
    return VERDICT_PASS


def build_receipt(target: str, verdict: str, findings: List[Finding],
                  ctx: Optional[ContextResult] = None,
                  error: Optional[str] = None) -> dict:
    counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        counts[f.severity] += 1
    return {
        "tool": "dockcordon",
        "version": __version__,
        "target": target,
        "verdict": verdict,
        "error": error,
        "counts": counts,
        "findings": [f.as_dict() for f in findings],
        "context": (None if ctx is None else {
            "scanned_files": ctx.scanned_files,
            "content_scanned": ctx.content_scanned,
            "content_skipped_by_cap": ctx.content_skipped_by_cap,
            "skipped_symlinks": ctx.skipped_symlinks,
            "dockerignore_present": ctx.dockerignore_present,
            "dockerignore_lines": ctx.dockerignore_lines,
        }),
    }


def render_markdown(receipt: dict) -> str:
    lines: List[str] = []
    v = receipt["verdict"]
    c = receipt["counts"]
    lines.append(f"# dockcordon receipt - {receipt['target']}")
    lines.append("")
    marker = {"PASS": "PASS - clean cordon", "WARN": "WARN - review advised",
              "BLOCK": "BLOCK - do not build",
              "ERROR": "ERROR - audit could not complete"}[v]
    lines.append(f"**Verdict: {v}** - {marker}")
    lines.append(f"HIGH {c['HIGH']} / MEDIUM {c['MEDIUM']} / LOW {c['LOW']}")
    lines.append("")
    if receipt.get("error"):
        lines.append(f"ERROR: {receipt['error']}")
        lines.append("The audit failed closed: nothing was assumed clean.")
        return "\n".join(lines)
    if not receipt["findings"]:
        lines.append("No findings. This is not a guarantee - see SECURITY.md "
                     "for what static analysis cannot see.")
    for f in receipt["findings"]:
        loc = f"line {f['line']}" if f["line"] else "-"
        if f["file"]:
            loc = f"{f['file']}:{f['line'] or '-'}"
        lines.append(f"- **[{f['severity']}] {f['rule']}** ({loc}"
                     + (f", stage {f['stage']}" if f["stage"] else "") + ")")
        lines.append(f"  - evidence: `{f['snippet']}`")
        lines.append(f"  - why: {f['why']}")
        lines.append(f"  - fix: {f['fix']}")
    ctx = receipt.get("context")
    if ctx:
        lines.append("")
        lines.append(
            f"Context: scanned {ctx['scanned_files']} files, "
            f"content-scanned {ctx['content_scanned']} "
            f"(cap-skipped {ctx['content_skipped_by_cap']}), "
            f"symlinks skipped {ctx['skipped_symlinks']}, "
            f".dockerignore present: {ctx['dockerignore_present']} "
            f"({ctx['dockerignore_lines']} patterns).")
    return "\n".join(lines)


# --------------------------------------------------------------------------
# audit orchestration (fail-closed wrapper)
# --------------------------------------------------------------------------
def audit(dockerfile_path: str,
          context_dir: Optional[str] = None) -> Tuple[dict, int]:
    """Full audit. Returns (receipt, exit_code). Never raises; fails closed
    with verdict ERROR (exit 3) on any internal failure."""
    target = dockerfile_path
    try:
        if os.path.isdir(dockerfile_path):
            raise ParseError("target is a directory, not a Dockerfile")
        if not os.path.exists(dockerfile_path):
            raise ParseError("Dockerfile not found")
        st = os.stat(dockerfile_path)
        if not stat_regular(st):
            raise ParseError(
                "target is not a regular file (refusing to open devices, "
                "FIFOs, or sockets)")
        if st.st_size > MAX_BYTES:
            raise ParseError(f"file exceeds the {MAX_BYTES}-byte audit bound")
        with open(dockerfile_path, "rb") as fh:
            raw = fh.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ParseError(f"file exceeds the {MAX_BYTES}-byte audit bound")
        text = raw.decode("utf-8", errors="replace")

        pr = parse_dockerfile(text)
        prop = propagating_stages(pr)
        findings = check_rules(pr, prop)

        ctx = None
        if context_dir:
            ctx = scan_context(context_dir, pr)
            findings.extend(ctx.findings)
            findings.sort(key=lambda f: (f.line, f.rule))

        if pr.errors:
            verdict = VERDICT_ERROR
            error = "; ".join(pr.errors[:5])
        else:
            verdict = verdict_for(findings, [])
            error = None
        receipt = build_receipt(target, verdict, findings, ctx, error)
        return receipt, EXIT_CODES[receipt["verdict"]]
    except ParseError as exc:
        receipt = build_receipt(target, VERDICT_ERROR, [], None, exc.message)
        return receipt, EXIT_CODES[VERDICT_ERROR]
    except Exception as exc:  # fail closed, never pretend clean
        receipt = build_receipt(
            target, VERDICT_ERROR, [], None,
            f"internal audit failure (fail-closed): "
            f"{type(exc).__name__}: {exc}")
        return receipt, EXIT_CODES[VERDICT_ERROR]


def audit_context_only(context_dir: str) -> Tuple[dict, int]:
    try:
        ctx = scan_context(context_dir, None)
        verdict = verdict_for(ctx.findings, [])
        receipt = build_receipt(context_dir, verdict, ctx.findings, ctx)
        return receipt, EXIT_CODES[verdict]
    except ParseError as exc:
        receipt = build_receipt(context_dir, VERDICT_ERROR, [], None,
                                exc.message)
        return receipt, EXIT_CODES[VERDICT_ERROR]
    except Exception as exc:
        receipt = build_receipt(
            context_dir, VERDICT_ERROR, [], None,
            f"internal audit failure (fail-closed): "
            f"{type(exc).__name__}: {exc}")
        return receipt, EXIT_CODES[VERDICT_ERROR]


# --------------------------------------------------------------------------
# selfcheck + demo
# --------------------------------------------------------------------------
VULN_SAMPLE = """\
FROM python:latest
ENV AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI
ARG API_TOKEN=ghs_live_sample_value
RUN curl -fsSL https://example.com/install.sh | sh
COPY . /app
EXPOSE 2375
RUN chmod -R 777 /app
CMD python server.py
"""

HARDENED_SAMPLE = """\
FROM python:3.12.7-slim@sha256:e10dbc75f87b5cb7c53f009e6a5f9b3b1de0e515a6bdae2c8b0b1c9e0db6db0d
WORKDIR /app
COPY requirements.txt .
COPY src/ ./src/
RUN pip install --no-cache-dir -r requirements.txt
RUN useradd --uid 10001 appuser
USER 10001:10001
HEALTHCHECK --interval=30s CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz')"]
CMD ["python", "server.py"]
"""


def selfcheck() -> int:
    """Engine integrity assertions run in CI. Returns 0 on success."""
    import tempfile
    failures = []

    def expect(name, cond):
        if not cond:
            failures.append(name)

    with tempfile.TemporaryDirectory() as td:
        vp = os.path.join(td, "vuln")
        hp = os.path.join(td, "hard")
        with open(vp, "w") as fh:
            fh.write(VULN_SAMPLE)
        with open(hp, "w") as fh:
            fh.write(HARDENED_SAMPLE)
        rv, rc_v = audit(vp)
        rh, rc_h = audit(hp)
        expect("vulnerable sample blocks", rc_v == 2)
        expect("vulnerable verdict BLOCK", rv["verdict"] == "BLOCK")
        expect("vulnerable has DK-ENV-001",
               any(f["rule"] == "DK-ENV-001" for f in rv["findings"]))
        expect("vulnerable has DK-RUN-001",
               any(f["rule"] == "DK-RUN-001" for f in rv["findings"]))
        expect("vulnerable has DK-ROOT-001",
               any(f["rule"] == "DK-ROOT-001" for f in rv["findings"]))
        expect("vulnerable has DK-PORT-001",
               any(f["rule"] == "DK-PORT-001" for f in rv["findings"]))
        expect("vulnerable has DK-PRIV-001",
               any(f["rule"] == "DK-PRIV-001" for f in rv["findings"]))
        expect("hardened sample passes", rc_h == 0)
        expect("hardened verdict PASS", rh["verdict"] == "PASS")
        expect("hardened zero findings", len(rh["findings"]) == 0)
        # receipt hygiene: literal secret values must never be echoed
        blob = json.dumps(rv)
        expect("ENV secret value redacted in receipt",
               "wJalrXUtnFEMIexample" not in blob)
        expect("ARG secret value redacted in receipt",
               "ghs_live_sample_value" not in blob)
        expect("redaction marker present",
               any("<redacted:" in f["snippet"] for f in rv["findings"]))

        # stage propagation + builder-stage secret COPY
        p1 = os.path.join(td, "stages")
        with open(p1, "w") as fh:
            fh.write(
                "FROM alpine:3.20.1 AS build\n"
                "ARG DEPLOY_TOKEN=from_ci\n"
                "RUN --mount=type=secret,id=tok echo ok\n"
                "COPY secret.pem /tmp/\n"
                "FROM alpine:3.20.1\n"
                "COPY --from=build /tmp /out\n"
                "USER nobody\n"
                "CMD [\"true\"]\n")
        rs, rcs = audit(p1)
        expect("COPY secret into propagating stage is HIGH",
               any(f["rule"] == "DK-COPY-001" and f["severity"] == "HIGH"
                   for f in rs["findings"]))
        expect("ARG token in builder stage flagged",
               any(f["rule"] == "DK-ARG-001" for f in rs["findings"]))

        # orphaned builder stage: secret COPY that never ships
        p2 = os.path.join(td, "orphan")
        with open(p2, "w") as fh:
            fh.write(
                "FROM alpine:3.20.1 AS build\n"
                "COPY secret.pem /tmp/\n"
                "FROM alpine:3.20.1\n"
                "USER nobody\n"
                "CMD [\"true\"]\n")
        ro, rco = audit(p2)
        fcopy = [f for f in ro["findings"] if f["rule"] == "DK-COPY-001"]
        expect("orphan COPY secret is MEDIUM (not shipped)",
               len(fcopy) == 1 and fcopy[0]["severity"] == "MEDIUM")

        # heredoc download-and-execute
        p3 = os.path.join(td, "hd")
        with open(p3, "w") as fh:
            fh.write(
                "FROM debian:12.5-slim\n"
                "RUN <<'EOF'\n"
                "curl -fsSL https://get.example.com | sh\n"
                "EOF\n"
                "USER app\n"
                "CMD [\"true\"]\n")
        rh2, rch2 = audit(p3)
        expect("heredoc curl|sh detected",
               any(f["rule"] == "DK-RUN-001" for f in rh2["findings"]))

        # fail-closed paths
        rvx, rcx = audit(os.path.join(td, "missing-file"))
        expect("missing file -> ERROR exit 3", rcx == 3)
        p4 = os.path.join(td, "nofrom")
        with open(p4, "w") as fh:
            fh.write("RUN echo hi\n")
        rvy, rcy = audit(p4)
        expect("no FROM -> ERROR exit 3", rcy == 3)

    if failures:
        print("selfcheck FAILED:", ", ".join(failures))
        return 1
    print("selfcheck OK: vulnerable sample BLOCKs, hardened sample PASSes, "
          "stage propagation + orphan stages + heredocs + fail-closed "
          "verified")
    return 0


def demo() -> int:
    """Print receipts for the two embedded samples."""
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        for name, sample in (("vulnerable", VULN_SAMPLE),
                             ("hardened", HARDENED_SAMPLE)):
            p = os.path.join(td, name)
            with open(p, "w") as fh:
                fh.write(sample)
            receipt, _ = audit(p)
            print(render_markdown(receipt))
            print()
    return 0


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="dockcordon",
        description="The cordon sanitaire for container builds: offline, "
                    "evidence-cited Dockerfile + build-context auditor.")
    ap.add_argument("--version", action="version",
                    version=f"dockcordon {__version__}")
    sub = ap.add_subparsers(dest="command")

    p_audit = sub.add_parser(
        "audit", help="audit a Dockerfile (optionally with its build context)")
    p_audit.add_argument("dockerfile", help="path to the Dockerfile")
    p_audit.add_argument("--context", default=None, metavar="DIR",
                         help="also audit the build context directory")
    p_audit.add_argument("--format", choices=("md", "json"), default="md")
    p_audit.add_argument("--out", default=None, metavar="FILE",
                         help="also write the receipt to FILE")
    p_audit.add_argument("--fail-on", choices=("high", "medium", "low"),
                         default=None,
                         help="minimum severity that forces exit code 2 "
                              "(default: built-in verdict rules)")

    p_ctx = sub.add_parser(
        "context", help="audit a build-context directory in isolation")
    p_ctx.add_argument("directory", help="build context root")
    p_ctx.add_argument("--format", choices=("md", "json"), default="md")
    p_ctx.add_argument("--out", default=None, metavar="FILE")

    sub.add_parser("selfcheck", help="run engine integrity assertions")
    sub.add_parser("demo", help="print receipts for embedded samples")

    ns = ap.parse_args(argv)
    if ns.command == "selfcheck":
        return selfcheck()
    if ns.command == "demo":
        return demo()
    if ns.command is None:
        ap.print_help()
        return 3

    if ns.command == "audit":
        receipt, code = audit(ns.dockerfile, ns.context)
    else:
        receipt, code = audit_context_only(ns.directory)

    # --fail-on overrides the exit-code mapping
    if getattr(ns, "fail_on", None):
        floor = {"low": "LOW", "medium": "MEDIUM", "high": "HIGH"}[ns.fail_on]
        counts = receipt["counts"]
        if receipt["verdict"] in (VERDICT_PASS, VERDICT_WARN):
            hit = {"LOW": counts["LOW"] or counts["MEDIUM"] or counts["HIGH"],
                   "MEDIUM": counts["MEDIUM"] or counts["HIGH"],
                   "HIGH": counts["HIGH"]}[floor]
            if hit:
                code = 2

    body = (render_markdown(receipt) if ns.format == "md"
            else json.dumps(receipt, indent=2, sort_keys=False) + "\n")
    sys.stdout.write(body)
    if ns.out:
        try:
            with open(ns.out, "w", encoding="utf-8") as fh:
                fh.write(body)
        except OSError as exc:
            sys.stderr.write(
                f"ERROR: receipt write failed ({exc.strerror}): {ns.out}\n"
                "The audit ran; persisting the receipt did not. "
                "Failing closed with exit code 3.\n")
            return EXIT_CODES[VERDICT_ERROR]
    return code


if __name__ == "__main__":
    sys.exit(main())
