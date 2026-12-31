"""Build-context audit tests: what actually ships, evidence quality."""
import os

import dockcordon as dc


def make_tree(root, files):
    for rel, content in files.items():
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as fh:
            fh.write(content)


# --------------------------------------------------------------------------
# DK-CTX-001 sensitive files that would ship
# --------------------------------------------------------------------------
def test_env_ships_without_ignore(tmp_path):
    make_tree(tmp_path, {".env": "DB_PASS=x\n", "app.py": "print(1)\n"})
    res = dc.scan_context(str(tmp_path), None)
    hits = [f for f in res.findings if f.rule == "DK-CTX-001"]
    assert len(hits) == 1
    assert hits[0].file == ".env"
    assert "no .dockerignore" in hits[0].snippet


def test_env_excluded_by_ignore(tmp_path):
    make_tree(tmp_path, {".env": "DB_PASS=x\n", "app.py": "print(1)\n",
                         ".dockerignore": ".env\n"})
    res = dc.scan_context(str(tmp_path), None)
    assert not [f for f in res.findings if f.rule == "DK-CTX-001"]


def test_nested_env_caught(tmp_path):
    make_tree(tmp_path, {"sub/.env": "x=1\n", ".dockerignore": "node_modules\n"})
    res = dc.scan_context(str(tmp_path), None)
    hits = [f for f in res.findings if f.rule == "DK-CTX-001"]
    assert [h.file for h in hits] == ["sub/.env"]


def test_env_example_allowlisted(tmp_path):
    make_tree(tmp_path, {".env.example": "DB_PASS=\n"})
    res = dc.scan_context(str(tmp_path), None)
    assert not [f for f in res.findings if f.rule == "DK-CTX-001"]


def test_git_dir_ships(tmp_path):
    make_tree(tmp_path, {".git/config": "[core]\n", "app.py": "x\n"})
    res = dc.scan_context(str(tmp_path), None)
    hits = [f for f in res.findings if f.rule == "DK-CTX-001"]
    assert hits and hits[0].file.startswith(".git/")


def test_git_dir_excluded(tmp_path):
    make_tree(tmp_path, {".git/config": "[core]\n",
                         ".dockerignore": ".git\n"})
    res = dc.scan_context(str(tmp_path), None)
    assert not [f for f in res.findings if f.rule == "DK-CTX-001"]


def test_pem_ships(tmp_path):
    make_tree(tmp_path, {"certs/server.pem": "data\n"})
    res = dc.scan_context(str(tmp_path), None)
    hits = [f for f in res.findings if f.rule == "DK-CTX-001"]
    assert [h.file for h in hits] == ["certs/server.pem"]


# --------------------------------------------------------------------------
# DK-CTX-004 negation defeats exclusion
# --------------------------------------------------------------------------
def test_negation_re_includes_sensitive(tmp_path):
    make_tree(tmp_path, {".env": "x=1\n",
                         ".dockerignore": ".env\n!.env\n"})
    res = dc.scan_context(str(tmp_path), None)
    hits = [f for f in res.findings if f.rule == "DK-CTX-004"]
    assert len(hits) == 1
    assert hits[0].file == ".env"
    assert "re-included" in hits[0].snippet


def test_negation_of_benign_no_finding(tmp_path):
    make_tree(tmp_path, {"keep.log": "fine\n",
                         ".dockerignore": "*.log\n!keep.log\n"})
    res = dc.scan_context(str(tmp_path), None)
    assert not [f for f in res.findings if f.rule in ("DK-CTX-001",
                                                      "DK-CTX-004")]


# --------------------------------------------------------------------------
# DK-CTX-002 secret content scan
# --------------------------------------------------------------------------
def test_content_scan_finds_private_key_marker(tmp_path):
    marker = "-----BEGIN " + "ROBOT " + "PRIVATE KEY-----\nnotarealkey\n"
    make_tree(tmp_path, {"notes.md": marker, "app.py": "x\n"})
    res = dc.scan_context(str(tmp_path), None)
    hits = [f for f in res.findings if f.rule == "DK-CTX-002"]
    assert len(hits) == 1
    assert hits[0].file == "notes.md"
    assert hits[0].line == 1


def test_content_scan_finds_aws_pattern(tmp_path):
    token = "AK" + "IA" + "IOSFODNN" + "7EXAMPL" + "E"  # assembled at runtime
    make_tree(tmp_path, {"deploy.md": f"aws id {token}\n"})
    res = dc.scan_context(str(tmp_path), None)
    hits = [f for f in res.findings if f.rule == "DK-CTX-002"]
    assert len(hits) == 1
    assert "AWS access key id" in hits[0].why


def test_content_scan_excluded_file_not_scanned(tmp_path):
    marker = "-----BEGIN ROBOT PRIVATE KEY-----\n"
    make_tree(tmp_path, {"k.pem": marker, ".dockerignore": "*.pem\n"})
    res = dc.scan_context(str(tmp_path), None)
    assert not [f for f in res.findings if f.rule == "DK-CTX-002"]


def test_content_scan_skips_binary(tmp_path):
    make_tree(tmp_path, {"blob.bin": "raw\x00data AKIA1234\n"})
    res = dc.scan_context(str(tmp_path), None)
    assert res.content_scanned == 0  # binary skipped by NUL check


def test_content_scan_reports_line_number(tmp_path):
    marker = "-----BEGIN ROBOT PRIVATE KEY-----"
    make_tree(tmp_path, {"multi.md": "\n\n\n" + marker + "\n"})
    res = dc.scan_context(str(tmp_path), None)
    hits = [f for f in res.findings if f.rule == "DK-CTX-002"]
    assert hits[0].line == 4


def test_content_scan_oversized_file_skipped(tmp_path):
    big = "x" * (dc.MAX_CONTENT_SCAN_BYTES + 1)
    make_tree(tmp_path, {"big.txt": big})
    res = dc.scan_context(str(tmp_path), None)
    assert res.content_scanned == 0


# --------------------------------------------------------------------------
# DK-CTX-003 missing ignore + broad COPY
# --------------------------------------------------------------------------
def test_no_ignore_with_broad_copy(tmp_path):
    make_tree(tmp_path, {"app.py": "x\n"})
    pr = dc.parse_dockerfile("FROM alpine:3.20.1\nCOPY . /app\nUSER app\n")
    res = dc.scan_context(str(tmp_path), pr)
    assert [f.rule for f in res.findings] == ["DK-CTX-003"]
    assert res.findings[0].severity == "MEDIUM"


def test_ignore_present_no_ctx003(tmp_path):
    make_tree(tmp_path, {"app.py": "x\n", ".dockerignore": ".git\n"})
    pr = dc.parse_dockerfile("FROM alpine:3.20.1\nCOPY . /app\nUSER app\n")
    res = dc.scan_context(str(tmp_path), pr)
    assert not [f for f in res.findings if f.rule == "DK-CTX-003"]


def test_specific_copy_no_ctx003(tmp_path):
    make_tree(tmp_path, {"app.py": "x\n"})
    pr = dc.parse_dockerfile("FROM alpine:3.20.1\nCOPY app.py /app/\nUSER app\n")
    res = dc.scan_context(str(tmp_path), pr)
    assert not [f for f in res.findings if f.rule == "DK-CTX-003"]


# --------------------------------------------------------------------------
# hygiene: symlinks, bounds, .dockerignore itself
# --------------------------------------------------------------------------
def test_symlink_file_skipped_content_scan(tmp_path):
    make_tree(tmp_path, {"real.txt": "x\n"})
    os.symlink(os.path.join(tmp_path, "real.txt"),
               os.path.join(tmp_path, "link.txt"))
    res = dc.scan_context(str(tmp_path), None)
    assert res.skipped_symlinks == 1
    assert res.scanned_files == 2  # real.txt + link.txt counted, one skipped


def test_symlink_dir_pruned(tmp_path):
    os.makedirs(os.path.join(tmp_path, "outside"))
    make_tree(tmp_path, {"real.txt": "x\n",
                         "outside/secret.env": "p=1\n"})
    os.symlink(os.path.join(tmp_path, "outside"),
               os.path.join(tmp_path, "linked"))
    res = dc.scan_context(str(tmp_path), None)
    assert res.skipped_symlinks == 1
    assert not any(f.file and f.file.startswith("linked/")
                   for f in res.findings)


def test_dockerignore_itself_never_flagged(tmp_path):
    make_tree(tmp_path, {".dockerignore": ".env\n"})
    res = dc.scan_context(str(tmp_path), None)
    assert not [f for f in res.findings
                if f.file == ".dockerignore"]


def test_context_stats_reported(tmp_path):
    make_tree(tmp_path, {"a.txt": "1\n", "b.txt": "2\n",
                         ".dockerignore": "# nothing\nb.txt\n"})
    res = dc.scan_context(str(tmp_path), None)
    assert res.dockerignore_present is True
    assert res.dockerignore_lines == 1
    assert res.scanned_files == 3


def test_nonexistent_root_fails_closed(tmp_path):
    import pytest
    with pytest.raises(dc.ParseError):
        dc.scan_context(str(tmp_path / "nope"), None)


def test_unreadable_dockerignore_fails_closed(tmp_path):
    make_tree(tmp_path, {"a.txt": "x\n", ".dockerignore": ".env\n"})
    ig = os.path.join(tmp_path, ".dockerignore")
    os.chmod(ig, 0o000)
    try:
        res = dc.scan_context(str(tmp_path), None)
        hits = [f for f in res.findings if f.rule == "DK-CTX-ERR"]
        assert len(hits) == 1 and hits[0].severity == "HIGH"
    finally:
        os.chmod(ig, 0o644)


# --------------------------------------------------------------------------
# combined audit with context
# --------------------------------------------------------------------------
def test_audit_with_context_block(tmp_path):
    make_tree(tmp_path, {".env": "SECRET=1\n", "app.py": "x\n"})
    df = tmp_path / "Dockerfile"
    df.write_text("FROM alpine:3.20.1\nCOPY . /app\nUSER app\n")
    receipt, code = dc.audit(str(df), str(tmp_path))
    assert code == 2
    assert receipt["verdict"] == "BLOCK"
    rules = {f["rule"] for f in receipt["findings"]}
    assert "DK-CTX-001" in rules and "DK-COPY-002" in rules
    assert receipt["context"]["scanned_files"] == 3  # .env, app.py, Dockerfile


def test_audit_clean_context_pass(tmp_path):
    make_tree(tmp_path, {"app.py": "x\n", ".dockerignore": ".env\n"})
    df = tmp_path / "Dockerfile"
    df.write_text(
        "FROM alpine:3.20.1\nCOPY app.py /app/\nUSER app\n"
        "CMD [\"x\"]\nHEALTHCHECK CMD [\"/bin/true\"]\n")
    receipt, code = dc.audit(str(df), str(tmp_path))
    assert code == 0 and receipt["verdict"] == "PASS"
