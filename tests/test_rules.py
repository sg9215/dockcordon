"""Rule-engine tests: every rule fires on its positive case and stays
silent on its negative case."""
import dockcordon as dc


def findings_for(text):
    pr = dc.parse_dockerfile(text)
    prop = dc.propagating_stages(pr)
    return pr, dc.check_rules(pr, prop)


def rules_of(text):
    _, fs = findings_for(text)
    return [f.rule for f in fs]


def sev_of(text, rule):
    _, fs = findings_for(text)
    return [(f.rule, f.severity) for f in fs if f.rule == rule]


# --------------------------------------------------------------------------
# DK-PIN-001 floating base image
# --------------------------------------------------------------------------
def test_pin_latest_flagged():
    assert ("DK-PIN-001", "MEDIUM") in sev_of(
        "FROM python:latest\nUSER app\n", "DK-PIN-001")


def test_pin_untagged_flagged():
    assert ("DK-PIN-001", "MEDIUM") in sev_of(
        "FROM python\nUSER app\n", "DK-PIN-001")


def test_pin_versioned_ok():
    assert "DK-PIN-001" not in rules_of("FROM python:3.12.7-slim\nUSER app\n")


def test_pin_digest_ok():
    t = "FROM python@sha256:" + "ab" * 32 + "\nUSER app\n"
    assert "DK-PIN-001" not in rules_of(t)


def test_pin_scratch_ok():
    assert "DK-PIN-001" not in rules_of("FROM scratch\nCOPY a /\nUSER app\n")


def test_pin_from_arg_flagged():
    assert ("DK-PIN-001", "MEDIUM") in sev_of(
        "ARG BASE=alpine\nFROM ${BASE}\nUSER app\n", "DK-PIN-001")


# --------------------------------------------------------------------------
# DK-ROOT-001 / DK-ROOT-002
# --------------------------------------------------------------------------
def test_root_missing_user_high():
    assert ("DK-ROOT-001", "HIGH") in sev_of(
        "FROM alpine:3.20.1\nCMD [\"x\"]\n", "DK-ROOT-001")


def test_root_explicit_root_high():
    assert ("DK-ROOT-002", "HIGH") in sev_of(
        "FROM alpine:3.20.1\nUSER root\n", "DK-ROOT-002")


def test_root_zero_high():
    assert ("DK-ROOT-002", "HIGH") in sev_of(
        "FROM alpine:3.20.1\nUSER 0\n", "DK-ROOT-002")


def test_root_rootgroup_high():
    assert ("DK-ROOT-002", "HIGH") in sev_of(
        "FROM alpine:3.20.1\nUSER root:root\n", "DK-ROOT-002")


def test_root_uid_group_ok():
    assert "DK-ROOT-002" not in rules_of(
        "FROM alpine:3.20.1\nUSER 10001:10001\n")


def test_root_later_user_wins():
    text = "FROM alpine:3.20.1\nUSER root\nUSER app\n"
    assert "DK-ROOT-002" not in rules_of(text)
    assert "DK-ROOT-001" not in rules_of(text)


def test_root_builder_root_is_low():
    text = ("FROM alpine:3.20.1 AS build\nUSER root\nRUN make\n"
            "FROM alpine:3.20.1\nUSER app\n")
    assert ("DK-ROOT-002", "LOW") in sev_of(text, "DK-ROOT-002")


def test_root_missing_only_in_builder_is_still_checked_in_final():
    text = ("FROM alpine:3.20.1 AS build\nRUN make\n"
            "FROM alpine:3.20.1\nUSER app\n")
    assert "DK-ROOT-001" not in rules_of(text)


# --------------------------------------------------------------------------
# DK-ENV-001 secrets in ENV
# --------------------------------------------------------------------------
def test_env_secret_literal_high():
    text = "FROM alpine:3.20.1\nENV API_KEY=abcd1234efgh5678\nUSER app\n"
    assert ("DK-ENV-001", "HIGH") in sev_of(text, "DK-ENV-001")


def test_env_secret_varref_ok():
    text = "FROM alpine:3.20.1\nENV API_KEY=$API_KEY_FILE\nUSER app\n"
    assert "DK-ENV-001" not in rules_of(text)


def test_env_secret_curly_ref_ok():
    text = "FROM alpine:3.20.1\nENV API_KEY=${API_KEY}\nUSER app\n"
    assert "DK-ENV-001" not in rules_of(text)


def test_env_secret_empty_ok():
    text = "FROM alpine:3.20.1\nENV API_KEY=\nUSER app\n"
    assert "DK-ENV-001" not in rules_of(text)


def test_env_placeholder_ok():
    text = "FROM alpine:3.20.1\nENV API_KEY=<your-key-here>\nUSER app\n"
    assert "DK-ENV-001" not in rules_of(text)


def test_env_nonsecret_literal_ok():
    text = "FROM alpine:3.20.1\nENV APP_MODE=production\nUSER app\n"
    assert "DK-ENV-001" not in rules_of(text)


def test_env_password_word_detected():
    text = "FROM alpine:3.20.1\nENV DB_PASSWORD=hunter2hunter2\nUSER app\n"
    assert "DK-ENV-001" in [r for r, _ in sev_of(text, "DK-ENV-001")]


def test_env_builder_secret_low():
    text = ("FROM alpine:3.20.1 AS build\nENV TOKEN=secretvalue123\n"
            "RUN make\nFROM alpine:3.20.1\nUSER app\n")
    assert ("DK-ENV-001", "LOW") in sev_of(text, "DK-ENV-001")


def test_env_legacy_form_detected():
    text = "FROM alpine:3.20.1\nENV SECRET_TOKEN livevalue99\nUSER app\n"
    assert "DK-ENV-001" in [r for r, _ in sev_of(text, "DK-ENV-001")]


# --------------------------------------------------------------------------
# DK-ARG-001 secrets in ARG
# --------------------------------------------------------------------------
def test_arg_literal_secret_high():
    text = "FROM alpine:3.20.1\nARG API_TOKEN=literalvalue1\nRUN make\nUSER app\n"
    assert ("DK-ARG-001", "HIGH") in sev_of(text, "DK-ARG-001")


def test_arg_used_by_run_high():
    text = ("FROM alpine:3.20.1\nARG DEPLOY_TOKEN\n"
            "RUN curl -H \"Auth: $DEPLOY_TOKEN\" https://x\nUSER app\n")
    assert ("DK-ARG-001", "HIGH") in sev_of(text, "DK-ARG-001")


def test_arg_unused_medium():
    text = "FROM alpine:3.20.1\nARG DEPLOY_TOKEN\nRUN make\nUSER app\n"
    assert ("DK-ARG-001", "MEDIUM") in sev_of(text, "DK-ARG-001")


def test_arg_builder_low():
    text = ("FROM alpine:3.20.1 AS build\nARG TOKEN\nRUN echo $TOKEN\n"
            "FROM alpine:3.20.1\nUSER app\n")
    assert ("DK-ARG-001", "LOW") in sev_of(text, "DK-ARG-001")


def test_arg_nonsecret_ok():
    text = "FROM alpine:3.20.1\nARG VERSION=1.2\nRUN echo $VERSION\nUSER app\n"
    assert "DK-ARG-001" not in rules_of(text)


# --------------------------------------------------------------------------
# DK-RUN-001 download-and-execute
# --------------------------------------------------------------------------
def test_curl_pipe_sh():
    text = "FROM alpine:3.20.1\nRUN curl -fsSL https://x.sh | sh\nUSER app\n"
    assert ("DK-RUN-001", "HIGH") in sev_of(text, "DK-RUN-001")


def test_wget_pipe_bash():
    text = "FROM alpine:3.20.1\nRUN wget -qO- https://x | bash\nUSER app\n"
    assert ("DK-RUN-001", "HIGH") in sev_of(text, "DK-RUN-001")


def test_sh_c_dollar_curl():
    text = ("FROM alpine:3.20.1\n"
            "RUN sh -c \"$(curl -fsSL https://get.example.com)\"\nUSER app\n")
    assert "DK-RUN-001" in [r for r, _ in sev_of(text, "DK-RUN-001")]


def test_curl_pipe_sudo_sh():
    text = "FROM alpine:3.20.1\nRUN curl https://x | sudo sh\nUSER app\n"
    assert "DK-RUN-001" in [r for r, _ in sev_of(text, "DK-RUN-001")]


def test_curl_pipe_python():
    text = "FROM alpine:3.20.1\nRUN curl https://x | python3\nUSER app\n"
    assert "DK-RUN-001" in [r for r, _ in sev_of(text, "DK-RUN-001")]


def test_heredoc_curl_pipe_sh():
    text = ("FROM alpine:3.20.1\nRUN <<'EOF'\n"
            "curl -fsSL https://x | sh\nEOF\nUSER app\n")
    assert "DK-RUN-001" in [r for r, _ in sev_of(text, "DK-RUN-001")]


def test_curl_without_pipe_ok():
    text = ("FROM alpine:3.20.1\n"
            "RUN curl -fsSL -o /tmp/x https://x && echo done\nUSER app\n")
    assert "DK-RUN-001" not in rules_of(text)


def test_multiline_continuation_curl_pipe_sh():
    text = ("FROM alpine:3.20.1\nRUN curl -fsSL https://x \\\n  | sh\n"
            "USER app\n")
    # pipe is split across the continuation: joined text has it
    assert "DK-RUN-001" in [r for r, _ in sev_of(text, "DK-RUN-001")]


# --------------------------------------------------------------------------
# DK-COPY-001 sensitive COPY
# --------------------------------------------------------------------------
def test_copy_env_file_high():
    text = "FROM alpine:3.20.1\nCOPY .env /app/\nUSER app\n"
    assert ("DK-COPY-001", "HIGH") in sev_of(text, "DK-COPY-001")


def test_copy_git_dir_high():
    text = "FROM alpine:3.20.1\nCOPY .git /app/\nUSER app\n"
    assert ("DK-COPY-001", "HIGH") in sev_of(text, "DK-COPY-001")


def test_copy_pem_high():
    text = "FROM alpine:3.20.1\nCOPY server.pem /certs/\nUSER app\n"
    assert ("DK-COPY-001", "HIGH") in sev_of(text, "DK-COPY-001")


def test_copy_id_rsa_high():
    text = "FROM alpine:3.20.1\nCOPY id_rsa /root/.ssh/\nUSER app\n"
    assert ("DK-COPY-001", "HIGH") in sev_of(text, "DK-COPY-001")


def test_copy_npmrc_high():
    text = "FROM alpine:3.20.1\nCOPY .npmrc /root/\nUSER app\n"
    assert ("DK-COPY-001", "HIGH") in sev_of(text, "DK-COPY-001")


def test_copy_service_account_high():
    text = ("FROM alpine:3.20.1\n"
            "COPY my-service-account.json /app/\nUSER app\n")
    assert ("DK-COPY-001", "HIGH") in sev_of(text, "DK-COPY-001")


def test_copy_ssh_dir_high():
    text = "FROM alpine:3.20.1\nCOPY .ssh/ /root/.ssh/\nUSER app\n"
    assert ("DK-COPY-001", "HIGH") in sev_of(text, "DK-COPY-001")


def test_copy_orphan_stage_medium():
    text = ("FROM alpine:3.20.1 AS build\nCOPY .env /cfg\nRUN make\n"
            "FROM alpine:3.20.1\nUSER app\n")
    assert ("DK-COPY-001", "MEDIUM") in sev_of(text, "DK-COPY-001")


def test_copy_normal_file_ok():
    text = "FROM alpine:3.20.1\nCOPY app.py /app/\nUSER app\n"
    assert "DK-COPY-001" not in rules_of(text)


def test_copy_env_example_ok():
    text = "FROM alpine:3.20.1\nCOPY .env.example /app/\nUSER app\n"
    # the path pattern matches .env(.*) -> flagged is CORRECT posture;
    # allowlist applies to context scan, not COPY sources (documented)
    assert "DK-COPY-001" in [r for r, _ in sev_of(text, "DK-COPY-001")]


def test_copy_json_form_sensitive():
    text = 'FROM alpine:3.20.1\nCOPY [".env", "/app/"]\nUSER app\n'
    assert "DK-COPY-001" in [r for r, _ in sev_of(text, "DK-COPY-001")]


def test_copy_json_form_with_flags():
    text = ('FROM alpine:3.20.1\nCOPY --chown=1000:1000 ["app.py", "/app/"]\n'
            "USER app\n")
    assert "DK-COPY-001" not in rules_of(text)


# --------------------------------------------------------------------------
# DK-COPY-002 broad COPY
# --------------------------------------------------------------------------
def test_broad_copy_dot():
    text = "FROM alpine:3.20.1\nCOPY . /app\nUSER app\n"
    assert ("DK-COPY-002", "MEDIUM") in sev_of(text, "DK-COPY-002")


def test_broad_copy_dotslash():
    text = "FROM alpine:3.20.1\nCOPY ./ .\nUSER app\n"
    assert "DK-COPY-002" in [r for r, _ in sev_of(text, "DK-COPY-002")]


def test_specific_copy_ok():
    text = "FROM alpine:3.20.1\nCOPY src/ /app/src/\nUSER app\n"
    assert "DK-COPY-002" not in rules_of(text)


def test_parent_traversal_source_flagged():
    text = "FROM alpine:3.20.1\nCOPY ../secrets /out\nUSER app\n"
    assert "DK-COPY-002" in [r for r, _ in sev_of(text, "DK-COPY-002")]


# --------------------------------------------------------------------------
# DK-ADD-001 / DK-ADD-002
# --------------------------------------------------------------------------
def test_add_remote_url():
    text = "FROM alpine:3.20.1\nADD https://example.com/f.tar.gz /tmp/\nUSER app\n"
    assert ("DK-ADD-001", "MEDIUM") in sev_of(text, "DK-ADD-001")


def test_add_local_archive():
    text = "FROM alpine:3.20.1\nADD dist.tar.gz /opt/\nUSER app\n"
    assert ("DK-ADD-002", "LOW") in sev_of(text, "DK-ADD-002")


def test_copy_instead_of_add_ok():
    text = "FROM alpine:3.20.1\nCOPY dist.tar.gz /opt/\nUSER app\n"
    assert "DK-ADD-002" not in rules_of(text)


# --------------------------------------------------------------------------
# DK-PORT-001 / DK-PORT-002
# --------------------------------------------------------------------------
def test_expose_docker_api_high():
    assert ("DK-PORT-001", "HIGH") in sev_of(
        "FROM alpine:3.20.1\nEXPOSE 2375\nUSER app\n", "DK-PORT-001")


def test_expose_docker_api_tls_high():
    assert "DK-PORT-001" in [r for r, _ in sev_of(
        "FROM alpine:3.20.1\nEXPOSE 2376\nUSER app\n", "DK-PORT-001")]


def test_expose_ssh_medium():
    assert ("DK-PORT-002", "MEDIUM") in sev_of(
        "FROM alpine:3.20.1\nEXPOSE 22\nUSER app\n", "DK-PORT-002")


def test_expose_vnc_medium():
    assert "DK-PORT-002" in [r for r, _ in sev_of(
        "FROM alpine:3.20.1\nEXPOSE 5900\nUSER app\n", "DK-PORT-002")]


def test_expose_app_port_ok():
    text = "FROM alpine:3.20.1\nEXPOSE 8080/tcp\nUSER app\n"
    assert "DK-PORT-001" not in rules_of(text)
    assert "DK-PORT-002" not in rules_of(text)


def test_expose_multiple_ports():
    text = "FROM alpine:3.20.1\nEXPOSE 8080 2375\nUSER app\n"
    assert "DK-PORT-001" in [r for r, _ in sev_of(text, "DK-PORT-001")]


# --------------------------------------------------------------------------
# DK-PRIV-001 / DK-PRIV-002
# --------------------------------------------------------------------------
def test_chmod_777_high():
    text = "FROM alpine:3.20.1\nRUN chmod 777 /app\nUSER app\n"
    assert ("DK-PRIV-001", "HIGH") in sev_of(text, "DK-PRIV-001")


def test_chmod_recursive_777_high():
    text = "FROM alpine:3.20.1\nRUN chmod -R 777 /srv\nUSER app\n"
    assert "DK-PRIV-001" in [r for r, _ in sev_of(text, "DK-PRIV-001")]


def test_chmod_a_plus_rwx_high():
    text = "FROM alpine:3.20.1\nRUN chmod a+rwx /data\nUSER app\n"
    assert "DK-PRIV-001" in [r for r, _ in sev_of(text, "DK-PRIV-001")]


def test_chmod_0755_ok():
    text = "FROM alpine:3.20.1\nRUN chmod 0755 /app\nUSER app\n"
    assert "DK-PRIV-001" not in rules_of(text)


def test_chmod_750_ok():
    text = "FROM alpine:3.20.1\nRUN chmod -R 750 /app\nUSER app\n"
    assert "DK-PRIV-001" not in rules_of(text)


def test_sudo_medium():
    text = "FROM alpine:3.20.1\nRUN sudo make install\nUSER app\n"
    assert ("DK-PRIV-002", "MEDIUM") in sev_of(text, "DK-PRIV-002")


def test_su_medium():
    text = "FROM alpine:3.20.1\nRUN su - appuser -c make\nUSER app\n"
    assert "DK-PRIV-002" in [r for r, _ in sev_of(text, "DK-PRIV-002")]


def test_no_sudo_ok():
    text = "FROM alpine:3.20.1\nRUN make install\nUSER app\n"
    assert "DK-PRIV-002" not in rules_of(text)


def test_ossuary_word_not_flagged():
    # 'sudo' inside a longer word must not fire
    text = "FROM alpine:3.20.1\nRUN pseudosudo-tool --help\nUSER app\n"
    assert "DK-PRIV-002" not in rules_of(text)


# --------------------------------------------------------------------------
# DK-HYG-001 / DK-HYG-002 / DK-CMD-001
# --------------------------------------------------------------------------
def test_apt_without_cleanup_low():
    text = ("FROM debian:12.5-slim\n"
            "RUN apt-get update && apt-get install -y curl\nUSER app\n")
    assert ("DK-HYG-001", "LOW") in sev_of(text, "DK-HYG-001")


def test_apt_with_cleanup_ok():
    text = ("FROM debian:12.5-slim\n"
            "RUN apt-get update && apt-get install -y curl \\\n"
            "    && rm -rf /var/lib/apt/lists/*\nUSER app\n")
    assert "DK-HYG-001" not in rules_of(text)


def test_apk_without_nocache_low():
    text = "FROM alpine:3.20.1\nRUN apk add curl\nUSER app\n"
    assert ("DK-HYG-001", "LOW") in sev_of(text, "DK-HYG-001")


def test_apk_with_nocache_ok():
    text = "FROM alpine:3.20.1\nRUN apk add --no-cache curl\nUSER app\n"
    assert "DK-HYG-001" not in rules_of(text)


def test_missing_healthcheck_low():
    text = "FROM alpine:3.20.1\nCMD [\"srv\"]\nUSER app\n"
    assert ("DK-HYG-002", "LOW") in sev_of(text, "DK-HYG-002")


def test_healthcheck_present_ok():
    text = ("FROM alpine:3.20.1\nCMD [\"srv\"]\nUSER app\n"
            "HEALTHCHECK CMD [\"/bin/true\"]\n")
    assert "DK-HYG-002" not in rules_of(text)


def test_no_cmd_no_healthcheck_needed():
    text = "FROM alpine:3.20.1\nUSER app\n"
    assert "DK-HYG-002" not in rules_of(text)


def test_shell_form_cmd_low():
    text = "FROM alpine:3.20.1\nCMD python srv.py\nUSER app\n"
    assert ("DK-CMD-001", "LOW") in sev_of(text, "DK-CMD-001")


def test_json_form_cmd_ok():
    text = "FROM alpine:3.20.1\nCMD [\"python\", \"srv.py\"]\nUSER app\n"
    assert "DK-CMD-001" not in rules_of(text)


def test_shell_form_entrypoint_low():
    text = "FROM alpine:3.20.1\nENTRYPOINT /app/run\nUSER app\n"
    assert "DK-CMD-001" in [r for r, _ in sev_of(text, "DK-CMD-001")]


# --------------------------------------------------------------------------
# verdict assembly + determinism
# --------------------------------------------------------------------------
def test_verdict_block_on_high():
    pr = dc.parse_dockerfile("FROM alpine:3.20.1\nCMD [\"x\"]\n")
    fs = dc.check_rules(pr, dc.propagating_stages(pr))
    assert dc.verdict_for(fs, []) == "BLOCK"


def test_verdict_warn_on_medium():
    # DK-PIN-001 (medium) only -> WARN
    pr = dc.parse_dockerfile("FROM python:latest\nUSER app\n")
    fs = dc.check_rules(pr, dc.propagating_stages(pr))
    assert [f.severity for f in fs] == ["MEDIUM"]
    assert dc.verdict_for(fs, []) == "WARN"


def test_verdict_warn_on_low_only():
    pr = dc.parse_dockerfile(
        "FROM alpine:3.20.1\nUSER app\nCMD [\"x\"]\n")
    fs = dc.check_rules(pr, dc.propagating_stages(pr))
    assert [f.severity for f in fs] == ["LOW"]
    assert dc.verdict_for(fs, []) == "WARN"


def test_verdict_pass_clean():
    text = ("FROM alpine:3.20.1\nUSER app\nCMD [\"x\"]\n"
            "HEALTHCHECK CMD [\"/bin/true\"]\n")
    pr = dc.parse_dockerfile(text)
    fs = dc.check_rules(pr, dc.propagating_stages(pr))
    assert fs == []
    assert dc.verdict_for(fs, []) == "PASS"


def test_findings_sorted_deterministic():
    text = ("FROM python:latest\nENV TOKEN=abc123\nEXPOSE 22\nUSER app\n")
    _, fs = findings_for(text)
    keys = [(f.line, f.rule) for f in fs]
    assert keys == sorted(keys)
    assert len(set(keys)) == len(keys)


def test_counts_in_receipt():
    r = dc.build_receipt("X", "BLOCK", [
        dc.Finding("A", "HIGH", 1, "s", "w", "f"),
        dc.Finding("B", "MEDIUM", 2, "s", "w", "f"),
        dc.Finding("C", "LOW", 3, "s", "w", "f"),
        dc.Finding("D", "HIGH", 4, "s", "w", "f"),
    ])
    assert r["counts"] == {"HIGH": 2, "MEDIUM": 1, "LOW": 1}
    assert r["verdict"] == "BLOCK"
    assert r["error"] is None
    assert r["tool"] == "dockcordon"
    assert r["version"] == dc.__version__
