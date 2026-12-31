"""Regression tests for the independent-review fixes (Task 6 audit).

H1 ReDoS hang via hostile .dockerignore  -> linear DP matching
H2 secret values echoed into receipts    -> _redact() evidence
H3 standalone-context bound unreported   -> CTX-005 outside pr guard
M1 silent content-scan cap               -> DK-CTX-006
M2 same-line dedupe hid a second secret  -> dedupe key includes snippet
M3 --out failure traceback exit 1        -> exit 3, honest stderr
"""
import json
import os
import time

import dockcordon as dc


# --------------------------------------------------------------------------
# H1: hostile .dockerignore must not hang (linear DP, no regex backtracking)
# --------------------------------------------------------------------------
def test_hostile_ignore_pattern_no_hang(tmp_path):
    hostile = "a" + "a*a" * 16 + "b\n"          # exponential-backtracking shape
    (tmp_path / ".dockerignore").write_text(hostile)
    for k in range(20):
        (tmp_path / f"{'a' * 60}file{k}.txt").write_text("x\n")
    t0 = time.time()
    res = dc.scan_context(str(tmp_path), None)
    elapsed = time.time() - t0
    assert elapsed < 5.0, f"hostile ignore pattern took {elapsed:.1f}s"
    assert res.scanned_files == 21  # 20 files + .dockerignore itself


def test_hostile_ignore_pattern_decision_stable():
    # same pattern class must still produce sane match decisions
    pats = dc.compile_ignore("a*a*a*b\n")
    assert dc.ignore_decision(pats, "aaab")["included"] is False
    assert dc.ignore_decision(pats, "ab")["included"] is True


def test_deeply_stared_pattern_completes():
    pats = dc.compile_ignore("*" * 40 + "\n")
    assert dc.ignore_decision(pats, "x" * 200)["included"] is False


# --------------------------------------------------------------------------
# H2: literal secret values never appear in receipts
# --------------------------------------------------------------------------
def test_env_secret_value_redacted_in_receipt(tmp_path):
    p = tmp_path / "D"
    p.write_text("FROM alpine:3.20.1\n"
                 "ENV AWS_SECRET_ACCESS_KEY=SuperRealSecretValue123\n"
                 "USER app\n")
    receipt, code = dc.audit(str(p))
    assert code == 2
    blob = json.dumps(receipt)
    assert "SuperRealSecretValue123" not in blob
    finding = next(f for f in receipt["findings"] if f["rule"] == "DK-ENV-001")
    assert "<redacted:23 chars>" in finding["snippet"]
    assert "AWS_SECRET_ACCESS_KEY" in finding["snippet"]  # key stays visible


def test_arg_literal_secret_value_redacted(tmp_path):
    p = tmp_path / "D"
    p.write_text("FROM alpine:3.20.1\nARG API_TOKEN=ZuperZecretValue99\n"
                 "RUN make\nUSER app\n")
    receipt, _ = dc.audit(str(p))
    blob = json.dumps(receipt)
    assert "ZuperZecretValue99" not in blob
    finding = next(f for f in receipt["findings"] if f["rule"] == "DK-ARG-001")
    assert "<redacted:18 chars>" in finding["snippet"]


def test_arg_name_only_evidence_unredacted(tmp_path):
    # ARG without a literal default quotes the raw line (no value to hide)
    p = tmp_path / "D"
    p.write_text("FROM alpine:3.20.1\nARG DEPLOY_TOKEN\n"
                 "RUN curl -H \"A: $DEPLOY_TOKEN\" https://x\nUSER app\n")
    receipt, _ = dc.audit(str(p))
    finding = next(f for f in receipt["findings"] if f["rule"] == "DK-ARG-001")
    assert "ARG DEPLOY_TOKEN" in finding["snippet"]
    assert "<redacted" not in finding["snippet"]


# --------------------------------------------------------------------------
# H3: standalone context audit must report the file bound
# --------------------------------------------------------------------------
def test_context_only_truncation_reported(tmp_path):
    old = dc.MAX_CONTEXT_FILES
    try:
        dc.MAX_CONTEXT_FILES = 5
        for k in range(10):
            (tmp_path / f"f{k}.txt").write_text("x\n")
        receipt, code = dc.audit_context_only(str(tmp_path))
        assert code == 1   # MEDIUM-only -> WARN, NOT silent PASS
        rules = {f["rule"] for f in receipt["findings"]}
        assert "DK-CTX-005" in rules
    finally:
        dc.MAX_CONTEXT_FILES = old


def test_context_only_small_clean_passes(tmp_path):
    (tmp_path / "a.txt").write_text("x\n")
    receipt, code = dc.audit_context_only(str(tmp_path))
    assert code == 0 and receipt["verdict"] == "PASS"


# --------------------------------------------------------------------------
# M1: content-scan cap must be a visible finding (DK-CTX-006)
# --------------------------------------------------------------------------
def test_content_scan_cap_reported(tmp_path):
    old = dc.MAX_CONTENT_SCAN_FILES
    try:
        dc.MAX_CONTENT_SCAN_FILES = 3
        for k in range(8):
            (tmp_path / f"f{k}.txt").write_text("content\n")
        res = dc.scan_context(str(tmp_path), None)
        hits = [f for f in res.findings if f.rule == "DK-CTX-006"]
        assert len(hits) == 1
        assert hits[0].severity == "MEDIUM"
        assert res.content_scanned == 3
        assert res.content_skipped_by_cap == 5
    finally:
        dc.MAX_CONTENT_SCAN_FILES = old


def test_content_scan_cap_in_receipt(tmp_path):
    old = dc.MAX_CONTENT_SCAN_FILES
    try:
        dc.MAX_CONTENT_SCAN_FILES = 2
        for k in range(6):
            (tmp_path / f"f{k}.txt").write_text("content\n")
        receipt, code = dc.audit_context_only(str(tmp_path))
        assert code == 1
        assert receipt["context"]["content_skipped_by_cap"] == 4
        assert any(f["rule"] == "DK-CTX-006" for f in receipt["findings"])
    finally:
        dc.MAX_CONTENT_SCAN_FILES = old


# --------------------------------------------------------------------------
# M2: two secrets on one line must both be reported
# --------------------------------------------------------------------------
def test_two_env_secrets_same_line_both_reported():
    pr = dc.parse_dockerfile(
        "FROM alpine:3.20.1\nENV TOKEN=onevalue12 DB_PASS=twovalue34\n"
        "USER app\n")
    fs = dc.check_rules(pr, dc.propagating_stages(pr))
    envs = [f for f in fs if f.rule == "DK-ENV-001"]
    assert len(envs) == 2
    keys = {f.snippet.split("=")[0] for f in envs}
    assert keys == {"TOKEN", "DB_PASS"}
    for f in envs:
        assert "onevalue12" not in f.snippet
        assert "twovalue34" not in f.snippet


# --------------------------------------------------------------------------
# M3: --out failure exits 3 with no traceback
# --------------------------------------------------------------------------
def test_out_write_failure_exit_3(tmp_path, capsys):
    p = tmp_path / "D"
    p.write_text("FROM alpine:3.20.1\nUSER app\n")
    bad_out = str(tmp_path / "no-such-dir" / "receipt.json")
    rc = dc.main(["audit", str(p), "--format", "json", "--out", bad_out])
    assert rc == 3
    err = capsys.readouterr().err
    assert "receipt write failed" in err


def test_out_write_success(tmp_path):
    p = tmp_path / "D"
    p.write_text("FROM python:latest\nUSER app\n")   # DK-PIN-001 -> WARN
    out = tmp_path / "receipt.json"
    rc = dc.main(["audit", str(p), "--format", "json", "--out", str(out)])
    assert rc == 1
    assert json.loads(out.read_text())["verdict"] == "WARN"


# --------------------------------------------------------------------------
# sudo at command boundaries (audit LOW fix)
# --------------------------------------------------------------------------
def test_apt_install_sudo_not_flagged():
    pr = dc.parse_dockerfile(
        "FROM debian:12.5-slim\n"
        "RUN apt-get update && apt-get install -y sudo \\\n"
        "    && rm -rf /var/lib/apt/lists/*\nUSER app\n")
    fs = dc.check_rules(pr, dc.propagating_stages(pr))
    assert not [f for f in fs if f.rule == "DK-PRIV-002"]


def test_sudo_at_command_boundary_flagged():
    pr = dc.parse_dockerfile(
        "FROM alpine:3.20.1\nRUN echo hi && sudo make install\nUSER app\n")
    fs = dc.check_rules(pr, dc.propagating_stages(pr))
    assert [f.rule for f in fs if f.rule == "DK-PRIV-002"]


def test_leading_sudo_flagged():
    pr = dc.parse_dockerfile(
        "FROM alpine:3.20.1\nRUN sudo make install\nUSER app\n")
    fs = dc.check_rules(pr, dc.propagating_stages(pr))
    assert [f.rule for f in fs if f.rule == "DK-PRIV-002"]


# --------------------------------------------------------------------------
# pre-FROM instructions (audit LOW fix)
# --------------------------------------------------------------------------
def test_non_arg_before_from_is_error():
    receipt, code = dc.audit_text_stub(
        "ENV SECRET=x\nFROM alpine:3.20.1\nUSER app\n") \
        if hasattr(dc, "audit_text_stub") else (None, None)
    # use the file path instead
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        p = os.path.join(td, "D")
        with open(p, "w") as fh:
            fh.write("ENV SECRET=x\nFROM alpine:3.20.1\nUSER app\n")
        receipt, code = dc.audit(p)
    assert code == 3
    assert "before the first FROM" in (receipt["error"] or "")


def test_global_secret_arg_medium():
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        p = os.path.join(td, "D")
        with open(p, "w") as fh:
            fh.write("ARG DEPLOY_TOKEN\n"
                     "FROM alpine:3.20.1\nRUN echo $DEPLOY_TOKEN\n"
                     "USER app\n")
        receipt, code = dc.audit(p)
    finding = next(f for f in receipt["findings"]
                   if f["rule"] == "DK-ARG-001")
    assert finding["severity"] == "MEDIUM"
    assert finding["stage"] == ""
    assert "global build arg" in finding["why"]


def test_global_arg_version_ok():
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        p = os.path.join(td, "D")
        with open(p, "w") as fh:
            fh.write("ARG VERSION=1.2\nFROM alpine:${VERSION}\nUSER app\n")
        receipt, code = dc.audit(p)
    assert not any(f["rule"] == "DK-ARG-001" for f in receipt["findings"])


# --------------------------------------------------------------------------
# ignore-file bounds -> DK-CTX-ERR fail closed
# --------------------------------------------------------------------------
def test_ignore_file_too_large_fails_closed(tmp_path):
    old = dc.MAX_IGNORE_BYTES
    try:
        dc.MAX_IGNORE_BYTES = 10
        (tmp_path / ".dockerignore").write_text(
            "# this ignore file is longer than ten bytes by far\n.env\n")
        (tmp_path / ".env").write_text("S=1\n")
        res = dc.scan_context(str(tmp_path), None)
        assert any(f.rule == "DK-CTX-ERR" for f in res.findings)
        # .env still flagged by name (it ships - honest), but the ERR
        # finding keeps the receipt from ever certifying the context
        assert any(f.rule == "DK-CTX-001" for f in res.findings)
    finally:
        dc.MAX_IGNORE_BYTES = old


# --------------------------------------------------------------------------
# FIFO / non-regular Dockerfile target
# --------------------------------------------------------------------------
def test_fifo_target_fails_closed(tmp_path):
    fifo = tmp_path / "D"
    os.mkfifo(str(fifo))
    receipt, code = dc.audit(str(fifo))
    assert code == 3
    assert "regular file" in receipt["error"]


# --------------------------------------------------------------------------
# multi-token quoted ENV value (audit LOW fix)
# --------------------------------------------------------------------------
def test_env_quoted_multiword_value():
    pairs = dc._parse_env_pairs('GREETING="a b c"')
    assert pairs == [("GREETING", "a b c")]


def test_env_quoted_then_pair():
    pairs = dc._parse_env_pairs('A="x y" B=2')
    assert ("A", "x y") in pairs and ("B", "2") in pairs
