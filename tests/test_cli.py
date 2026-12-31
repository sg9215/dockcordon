"""CLI surface: exit codes, formats, receipts, --fail-on."""
import json

import pytest
import dockcordon as dc


CLEAN = ("FROM alpine:3.20.1\nUSER app\nCMD [\"x\"]\n"
         "HEALTHCHECK CMD [\"/bin/true\"]\n")
VULN = ("FROM python:latest\nUSER app\n")
MED = ("FROM python:latest\nUSER app\n")   # DK-PIN-001 medium only


def write(tmp_path, name, text):
    p = tmp_path / name
    p.write_text(text)
    return str(p)


# --------------------------------------------------------------------------
# exit codes
# --------------------------------------------------------------------------
def test_exit_code_pass(tmp_path):
    _, code = dc.audit(write(tmp_path, "D", CLEAN))
    assert code == 0


def test_exit_code_warn(tmp_path):
    _, code = dc.audit(write(tmp_path, "D", MED))
    assert code == 1


def test_exit_code_block(tmp_path):
    _, code = dc.audit(write(tmp_path, "D",
                             "FROM alpine:3.20.1\nCMD [\"x\"]\n"))
    assert code == 2


def test_exit_code_error_missing_file(tmp_path):
    _, code = dc.audit(str(tmp_path / "nope"))
    assert code == 3


def test_exit_code_error_directory(tmp_path):
    _, code = dc.audit(str(tmp_path))
    assert code == 3


# --------------------------------------------------------------------------
# formats
# --------------------------------------------------------------------------
def test_json_receipt_is_valid_and_stable(tmp_path):
    receipt, _ = dc.audit(write(tmp_path, "D", VULN))
    blob = json.dumps(receipt, sort_keys=False)
    parsed = json.loads(blob)
    assert parsed["verdict"] == "WARN"
    assert parsed["tool"] == "dockcordon"
    keys = list(parsed.keys())
    assert keys == ["tool", "version", "target", "verdict", "error",
                    "counts", "findings", "context"]


def test_json_deterministic_repeat_runs(tmp_path):
    p = write(tmp_path, "D", VULN)
    r1, _ = dc.audit(p)
    r2, _ = dc.audit(p)
    assert json.dumps(r1) == json.dumps(r2)


def test_md_receipt_mentions_verdict(tmp_path):
    receipt, _ = dc.audit(write(tmp_path, "D", VULN))
    md = dc.render_markdown(receipt)
    assert "Verdict: WARN" in md
    assert "DK-PIN-001" in md


def test_error_receipt_md_fail_closed(tmp_path):
    receipt, _ = dc.audit(str(tmp_path / "missing"))
    md = dc.render_markdown(receipt)
    assert "Verdict: ERROR" in md
    assert "failed closed" in md


# --------------------------------------------------------------------------
# CLI main()
# --------------------------------------------------------------------------
def test_cli_audit_pass_exit(tmp_path, capsys):
    p = write(tmp_path, "D", CLEAN)
    assert dc.main(["audit", p]) == 0


def test_cli_audit_json_stdout(tmp_path, capsys):
    p = write(tmp_path, "D", CLEAN)
    assert dc.main(["audit", p, "--format", "json"]) == 0
    out = capsys.readouterr().out
    parsed = json.loads(out)
    assert parsed["verdict"] == "PASS"


def test_cli_audit_out_file(tmp_path):
    p = write(tmp_path, "D", VULN)
    out = tmp_path / "receipt.json"
    assert dc.main(["audit", p, "--format", "json",
                    "--out", str(out)]) == 1
    assert json.loads(out.read_text())["verdict"] == "WARN"


def test_cli_fail_on_low(tmp_path):
    p = write(tmp_path, "D",
              "FROM alpine:3.20.1\nCMD [\"x\"]\nUSER app\n"
              "HEALTHCHECK CMD [\"/bin/true\"]\n")   # no findings -> PASS
    assert dc.main(["audit", p, "--fail-on", "low"]) == 0


def test_cli_fail_on_low_warn_becomes_block(tmp_path):
    p = write(tmp_path, "D",
              "FROM alpine:3.20.1\nUSER app\nCMD [\"x\"]\n")  # LOW only
    assert dc.main(["audit", p, "--fail-on", "low"]) == 2


def test_cli_fail_on_medium(tmp_path):
    p = write(tmp_path, "D",
              "FROM python:3.12.7-slim\nUSER app\nCMD [\"x\"]\n"
              "HEALTHCHECK CMD [\"/bin/true\"]\n")  # nothing -> PASS
    assert dc.main(["audit", p, "--fail-on", "medium"]) == 0


def test_cli_fail_on_high_only(tmp_path):
    p = write(tmp_path, "D", MED)   # MEDIUM only
    assert dc.main(["audit", p, "--fail-on", "high"]) == 1


def test_cli_context_subcommand(tmp_path, capsys):
    (tmp_path / ".env").write_text("SECRET=1\n")
    (tmp_path / "app.py").write_text("x\n")
    assert dc.main(["context", str(tmp_path)]) == 2
    out = capsys.readouterr().out
    assert "DK-CTX-001" in out


def test_cli_context_json(tmp_path, capsys):
    (tmp_path / "k.pem").write_text("material\n")
    assert dc.main(["context", str(tmp_path), "--format", "json"]) == 2
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["context"]["scanned_files"] == 1


def test_cli_no_command_shows_help(capsys):
    assert dc.main([]) == 3


def test_cli_version_flag(capsys):
    with pytest.raises(SystemExit) as exc:
        dc.main(["--version"])
    assert exc.value.code == 0
    assert "dockcordon" in capsys.readouterr().out


def test_cli_selfcheck_ok():
    assert dc.selfcheck() == 0


def test_cli_demo_runs():
    assert dc.demo() == 0


# --------------------------------------------------------------------------
# audit_context_only
# --------------------------------------------------------------------------
def test_audit_context_only_verdicts(tmp_path):
    (tmp_path / ".env").write_text("S=1\n")
    receipt, code = dc.audit_context_only(str(tmp_path))
    assert code == 2 and receipt["verdict"] == "BLOCK"
    assert receipt["target"] == str(tmp_path)


def test_audit_context_only_missing_dir(tmp_path):
    receipt, code = dc.audit_context_only(str(tmp_path / "gone"))
    assert code == 3 and receipt["verdict"] == "ERROR"
