"""Adversarial tests: hostile inputs, weird encodings, bounds, tricks."""
import json
import os

import pytest
import dockcordon as dc


# --------------------------------------------------------------------------
# hostile Dockerfile text
# --------------------------------------------------------------------------
def test_huge_file_fails_closed(tmp_path):
    p = tmp_path / "D"
    p.write_text("FROM alpine:3.20.1\n" * (dc.MAX_LINES + 5))
    receipt, code = dc.audit(str(p))
    assert code == 3 and receipt["verdict"] == "ERROR"
    assert "lines" in receipt["error"]


def test_oversized_bytes_fail_closed(tmp_path):
    p = tmp_path / "D"
    p.write_bytes(b"FROM alpine:3.20.1\n" + b"x" * (dc.MAX_BYTES + 1))
    receipt, code = dc.audit(str(p))
    assert code == 3 and "byte" in receipt["error"]


def test_nul_byte_binary_rejected(tmp_path):
    p = tmp_path / "D"
    p.write_bytes(b"FROM alpine:3.20.1\nRUN echo \x00\n")
    receipt, code = dc.audit(str(p))
    assert code == 3


def test_utf16_replacement_chars_not_crash(tmp_path):
    p = tmp_path / "D"
    p.write_text("FROM alpine:3.20.1\nENV SECRET=\U0001f600\U0001f600\n"
                 "USER app\n", encoding="utf-8")
    receipt, code = dc.audit(str(p))
    assert code in (0, 1, 2)   # never crashes; emoji alone is not a secret


def test_bidi_override_chars_handled(tmp_path):
    p = tmp_path / "D"
    p.write_text("FROM alpine:3.20.1\nENV API_KEY=abc\u202eevil\nUSER app\n")
    receipt, code = dc.audit(str(p))
    assert code == 2
    assert any(f["rule"] == "DK-ENV-001" for f in receipt["findings"])


def test_zero_width_chars_in_value_still_literal(tmp_path):
    p = tmp_path / "D"
    p.write_text("FROM alpine:3.20.1\nENV TOKEN=ab\u200bcdefg\nUSER app\n")
    receipt, code = dc.audit(str(p))
    assert any(f["rule"] == "DK-ENV-001" for f in receipt["findings"])


def test_unterminated_heredoc_at_eof(tmp_path):
    p = tmp_path / "D"
    p.write_text("FROM alpine:3.20.1\nRUN <<'EOF'\necho x\n")
    receipt, code = dc.audit(str(p))
    assert code == 3 and "heredoc" in receipt["error"]


def test_unterminated_continuation_at_eof(tmp_path):
    p = tmp_path / "D"
    p.write_text("FROM alpine:3.20.1\nRUN echo \\")   # no trailing newline
    receipt, code = dc.audit(str(p))
    assert code == 3 and "continuation" in receipt["error"]


def test_deeply_nested_json_cmd_no_hang(tmp_path):
    p = tmp_path / "D"
    p.write_text("FROM alpine:3.20.1\nCMD " + "[" * 4000 + "]" * 4000 +
                 "\nUSER app\n")
    receipt, code = dc.audit(str(p))
    assert code in (0, 1, 2, 3)   # bounded; returns, never hangs


def test_crlf_continuation(tmp_path):
    p = tmp_path / "D"
    p.write_text("FROM alpine:3.20.1\r\nRUN echo a \\\r\n b\r\nUSER app\r\n")
    receipt, code = dc.audit(str(p))
    assert code == 0


def test_escape_directive_backtick_full(tmp_path):
    p = tmp_path / "D"
    p.write_text("# escape=`\nFROM alpine:3.20.1\nRUN echo hello`\nworld\n"
                 "USER app\n")
    receipt, code = dc.audit(str(p))
    assert code == 0


def test_continuation_hiding_curl_pipe(tmp_path):
    # split so neither physical line alone contains the full pattern
    p = tmp_path / "D"
    p.write_text("FROM alpine:3.20.1\nRUN curl -fsSL https://x \\\n"
                 "  | sh \\\n  && echo ok\nUSER app\n")
    receipt, code = dc.audit(str(p))
    assert code == 2
    assert any(f["rule"] == "DK-RUN-001" for f in receipt["findings"])


def test_case_variation_verbs(tmp_path):
    p = tmp_path / "D"
    p.write_text("from alpine:3.20.1\nenv API_KEY=secretvalue1\nuser app\n")
    receipt, code = dc.audit(str(p))
    assert any(f["rule"] == "DK-ENV-001" for f in receipt["findings"])


def test_tab_indentation(tmp_path):
    p = tmp_path / "D"
    p.write_text("FROM alpine:3.20.1\n\tRUN echo hi\n\tUSER app\n")
    receipt, code = dc.audit(str(p))
    assert code == 0


def test_unknown_instruction_fail_closed(tmp_path):
    p = tmp_path / "D"
    p.write_text("FROM alpine:3.20.1\nGIBBERISH something\nUSER app\n")
    receipt, code = dc.audit(str(p))
    assert code == 3   # unknown instruction -> ERROR, never silent pass


def test_no_from_fail_closed(tmp_path):
    p = tmp_path / "D"
    p.write_text("RUN echo hi\nUSER app\n")
    receipt, code = dc.audit(str(p))
    assert code == 3 and receipt["verdict"] == "ERROR"


def test_duplicate_stage_name_fail_closed(tmp_path):
    p = tmp_path / "D"
    p.write_text("FROM a:1 AS build\nFROM b:1 AS build\nCOPY --from=build /x /y\nUSER app\n")
    receipt, code = dc.audit(str(p))
    assert code == 3


def test_stage_name_case_insensitive(tmp_path):
    p = tmp_path / "D"
    p.write_text("FROM a:1 AS BUILD\nCOPY s.pem /t\n"
                 "FROM b:1\nCOPY --from=build /t /u\nUSER app\n")
    receipt, code = dc.audit(str(p))
    assert any(f["rule"] == "DK-COPY-001" and f["severity"] == "HIGH"
               for f in receipt["findings"])


def test_onbuild_instructions_parsed(tmp_path):
    p = tmp_path / "D"
    p.write_text("FROM alpine:3.20.1\nONBUILD RUN curl x | sh\nUSER app\n")
    receipt, code = dc.audit(str(p))
    assert code in (0, 1, 2)


def test_empty_expose_no_crash(tmp_path):
    p = tmp_path / "D"
    p.write_text("FROM alpine:3.20.1\nEXPOSE\nUSER app\n")
    receipt, code = dc.audit(str(p))
    assert code in (0, 1)


def test_env_multiple_pairs_one_secret(tmp_path):
    p = tmp_path / "D"
    p.write_text("FROM alpine:3.20.1\nENV A=1 TOKEN=realsecret9 B=2\nUSER app\n")
    receipt, code = dc.audit(str(p))
    assert any(f["rule"] == "DK-ENV-001" for f in receipt["findings"])


def test_from_latest_uppercase(tmp_path):
    p = tmp_path / "D"
    p.write_text("FROM ubuntu:LATEST\nUSER app\n")
    receipt, code = dc.audit(str(p))
    assert any(f["rule"] == "DK-PIN-001" for f in receipt["findings"])


def test_shebang_like_first_line(tmp_path):
    p = tmp_path / "D"
    p.write_text("#!/usr/bin/env dockerfile\nFROM alpine:3.20.1\nUSER app\n")
    receipt, code = dc.audit(str(p))
    assert code in (0, 1)   # '#!' is a comment line, not a directive


# --------------------------------------------------------------------------
# hostile build contexts
# --------------------------------------------------------------------------
def test_context_with_thousands_of_files_bounded(tmp_path):
    n = 300
    for k in range(n):
        (tmp_path / f"f{k:04d}.txt").write_text("x\n")
    res = dc.scan_context(str(tmp_path), None)
    assert res.scanned_files == n


def test_context_truncation_reported(tmp_path):
    # force the bound low for the test
    old = dc.MAX_CONTEXT_FILES
    try:
        dc.MAX_CONTEXT_FILES = 5
        for k in range(10):
            (tmp_path / f"f{k}.txt").write_text("x\n")
        pr = dc.parse_dockerfile("FROM alpine:3.20.1\nCOPY . /a\nUSER app\n")
        res = dc.scan_context(str(tmp_path), pr)
        assert any(f.rule == "DK-CTX-005" for f in res.findings)
    finally:
        dc.MAX_CONTEXT_FILES = old


def test_context_deep_nesting_no_crash(tmp_path):
    d = tmp_path
    for part in ["a", "b", "c", "d", "e"]:
        d = d / part
        d.mkdir()
    (d / ".env").write_text("s=1\n")
    res = dc.scan_context(str(tmp_path), None)
    assert any(f.rule == "DK-CTX-001" for f in res.findings)


def test_context_unicode_filename(tmp_path):
    (tmp_path / "ключ.pem").write_text("m\n")
    res = dc.scan_context(str(tmp_path), None)
    assert any(f.rule == "DK-CTX-001" for f in res.findings)


def test_context_dockerignore_weird_patterns(tmp_path):
    (tmp_path / ".env").write_text("s=1\n")
    (tmp_path / ".dockerignore").write_text(
        "[\n**\n*\n!.env\n.env\n")
    res = dc.scan_context(str(tmp_path), None)
    # last matching line '.env' excludes it -> not included
    assert not [f for f in res.findings if f.rule == "DK-CTX-001"]


def test_context_empty_directory(tmp_path):
    res = dc.scan_context(str(tmp_path), None)
    assert res.scanned_files == 0 and res.findings == []


def test_context_only_dockerignore(tmp_path):
    (tmp_path / ".dockerignore").write_text("*\n")
    res = dc.scan_context(str(tmp_path), None)
    assert res.findings == []


# --------------------------------------------------------------------------
# offline enforcement: the engine must not touch the network
# --------------------------------------------------------------------------
def test_engine_offline_socket_blocked(monkeypatch, tmp_path):
    import socket

    def blocked(*args, **kwargs):
        raise AssertionError("network access attempted during audit")

    monkeypatch.setattr(socket, "socket", blocked)
    p = tmp_path / "D"
    p.write_text("FROM alpine:3.20.1\nRUN curl -fsSL https://x | sh\nUSER app\n")
    receipt, code = dc.audit(str(p))
    assert code == 2   # flagged the pattern without ever dialing out


def test_engine_offline_context(monkeypatch, tmp_path):
    import socket

    def blocked(*args, **kwargs):
        raise AssertionError("network access attempted during context scan")

    monkeypatch.setattr(socket, "socket", blocked)
    (tmp_path / "a.pem").write_text("m\n")
    res = dc.scan_context(str(tmp_path), None)
    assert any(f.rule == "DK-CTX-001" for f in res.findings)


def test_engine_no_subprocess_import():
    import dockcordon
    src = open(dockcordon.__file__, encoding="utf-8").read()
    for banned in ("import subprocess", "os.system", "shell=True",
                   "eval(", "exec(", "__import__"):
        assert banned not in src, f"engine must not contain {banned}"


# --------------------------------------------------------------------------
# self-scan: the repo must not contain live credential patterns
# --------------------------------------------------------------------------
def test_repo_files_free_of_token_patterns():
    """No credential-shaped literals in COMMITTED SOURCE. Bytecode
    artifacts (__pycache__/*.pyc) are skipped: pytest compiles this very
    test module after the scan target is known, and CPython constant-folds
    the runtime-assembled example tokens into .pyc constants - bytecode is
    a build artifact of the test run itself, never committed (see
    .gitignore and the remote file tree)."""
    import dockcordon
    root = os.path.dirname(dockcordon.__file__)
    patterns = [
        r"github_pat_[A-Za-z0-9_]{22,}",
        r"ghp_[A-Za-z0-9]{36}",
        r"AKIA[0-9A-Z]{16}",
        r"xox[baprse]-[A-Za-z0-9-]{10,}",
        r"sk-ant-[A-Za-z0-9_-]{20,}",
    ]
    compiled = [(p, __import__("re").compile(p)) for p in patterns]
    hits = []
    skipped_dirs = {"__pycache__", ".pytest_cache", ".git"}
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in skipped_dirs]
        for fn in files:
            if fn.endswith((".pyc", ".pyo")):
                continue
            fp = os.path.join(base, fn)
            try:
                with open(fp, encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
            except OSError:
                continue
            for pat, rx in compiled:
                if rx.search(text):
                    hits.append((fp, pat))
    assert hits == [], f"token-like literals found in repo: {hits}"
