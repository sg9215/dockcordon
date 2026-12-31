"""Parser tests: continuations, directives, heredocs, JSON form, stage graph."""
import pytest

import dockcordon as dc


def parse(text):
    return dc.parse_dockerfile(text)


# --------------------------------------------------------------------------
# basic structure
# --------------------------------------------------------------------------
def test_single_stage_basic():
    pr = parse("FROM alpine:3.20.1\nRUN echo hi\n")
    assert len(pr.stages) == 1
    assert pr.stages[0].name == "stage0"
    assert pr.stages[0].tagged == "3.20.1"
    assert [i.verb for i in pr.instructions] == ["FROM", "RUN"]


def test_no_from_raises():
    with pytest.raises(dc.ParseError):
        parse("RUN echo hi\n")


def test_empty_raises():
    with pytest.raises(dc.ParseError):
        parse("")


def test_comment_only_raises():
    with pytest.raises(dc.ParseError):
        parse("# just a comment\n# another\n")


def test_unknown_instruction_is_error_not_crash():
    pr = parse("FROM alpine:3.20.1\nFROBNICATE x\n")
    assert any("unknown instruction" in e for e in pr.errors)


def test_binary_content_rejected():
    with pytest.raises(dc.ParseError):
        parse("FROM alpine\x00\n")


def test_bom_tolerated():
    pr = parse("\ufeffFROM alpine:3.20.1\n")
    assert len(pr.stages) == 1


def test_crlf_line_endings():
    pr = parse("FROM alpine:3.20.1\r\nRUN echo hi\r\n")
    assert [i.verb for i in pr.instructions] == ["FROM", "RUN"]


def test_cr_only_line_endings():
    pr = parse("FROM alpine:3.20.1\rRUN echo hi\r")
    assert [i.verb for i in pr.instructions] == ["FROM", "RUN"]


# --------------------------------------------------------------------------
# line continuations
# --------------------------------------------------------------------------
def test_continuation_joins_args():
    pr = parse("FROM alpine:3.20.1\nRUN apt-get update && \\\n    apt-get install -y curl\n")
    run = [i for i in pr.instructions if i.verb == "RUN"][0]
    assert "apt-get install" in run.args
    assert run.start == 2 and run.end == 3


def test_continuation_evidence_spans():
    pr = parse("FROM alpine:3.20.1\nRUN echo a \\\n       b \\\n       c\n")
    run = pr.instructions[1]
    assert run.start == 2 and run.end == 4
    assert "a" in run.args and "c" in run.args


def test_unterminated_continuation_raises():
    with pytest.raises(dc.ParseError):
        parse("FROM alpine:3.20.1\nRUN echo \\")


def test_double_backslash_not_continuation():
    pr = parse("FROM alpine:3.20.1\nRUN echo c:\\\\path\nRUN echo next\n")
    runs = [i for i in pr.instructions if i.verb == "RUN"]
    assert len(runs) == 2


def test_comment_lines_are_skipped():
    pr = parse("# header\n\nFROM alpine:3.20.1\n# mid comment\nRUN echo hi\n")
    assert [i.verb for i in pr.instructions] == ["FROM", "RUN"]


# --------------------------------------------------------------------------
# parser directives
# --------------------------------------------------------------------------
def test_syntax_directive_recorded():
    pr = parse("# syntax=docker/dockerfile:1\nFROM alpine:3.20.1\n")
    assert pr.directives.get("syntax") == "docker/dockerfile:1"


def test_escape_directive_backtick():
    pr = parse("# escape=`\nFROM alpine:3.20.1\nRUN echo hello`\nworld\n"
               "USER nobody\n")
    run = [i for i in pr.instructions if i.verb == "RUN"][0]
    assert "hello" in run.args and "world" in run.args
    assert run.start == 3 and run.end == 4


def test_invalid_escape_directive_recorded():
    pr = parse("# escape=x\nFROM alpine:3.20.1\n")
    assert any("invalid escape" in e for e in pr.errors)


def test_directive_after_instruction_is_comment():
    pr = parse("FROM alpine:3.20.1\n# syntax=docker/dockerfile:1\nRUN echo x\n")
    assert pr.directives == {}
    assert [i.verb for i in pr.instructions] == ["FROM", "RUN"]


# --------------------------------------------------------------------------
# heredocs
# --------------------------------------------------------------------------
def test_run_heredoc_body_captured():
    text = (
        "FROM alpine:3.20.1\n"
        "RUN <<'EOF'\n"
        "echo one\n"
        "echo two\n"
        "EOF\n"
        "USER nobody\n"
    )
    pr = parse(text)
    run = [i for i in pr.instructions if i.verb == "RUN"][0]
    assert run.heredoc_body == ["echo one", "echo two"]
    # instructions after the heredoc still parse
    assert any(i.verb == "USER" for i in pr.instructions)


def test_copy_heredoc():
    text = (
        "FROM alpine:3.20.1\n"
        "COPY <<EOF /app/conf\n"
        "key=value\n"
        "EOF\n"
    )
    pr = parse(text)
    copy = [i for i in pr.instructions if i.verb == "COPY"][0]
    assert copy.heredoc_body == ["key=value"]


def test_heredoc_dash_form():
    text = (
        "FROM alpine:3.20.1\n"
        "RUN <<-EOF\n"
        "echo indented\n"
        "       EOF\n"
    )
    pr = parse(text)
    run = pr.instructions[1]
    assert "echo indented" in run.heredoc_body


def test_unterminated_heredoc_raises():
    with pytest.raises(dc.ParseError):
        parse("FROM alpine:3.20.1\nRUN <<'EOF'\necho never-closed\n")


def test_instruction_after_heredoc_gets_correct_lines():
    text = (
        "FROM alpine:3.20.1\n"
        "RUN <<EOF\n"
        "echo body\n"
        "EOF\n"
        "CMD [\"true\"]\n"
    )
    pr = parse(text)
    cmd = pr.instructions[-1]
    assert cmd.start == 5


# --------------------------------------------------------------------------
# JSON exec form
# --------------------------------------------------------------------------
def test_cmd_json_form_detected():
    pr = parse('FROM alpine:3.20.1\nCMD ["python", "srv.py"]\n')
    cmd = pr.instructions[1]
    assert cmd.json_form is True


def test_cmd_shell_form_detected():
    pr = parse("FROM alpine:3.20.1\nCMD python srv.py\n")
    cmd = pr.instructions[1]
    assert cmd.json_form is False


def test_broken_json_is_shell_form():
    pr = parse('FROM alpine:3.20.1\nCMD ["python", srv.py]\n')
    cmd = pr.instructions[1]
    assert cmd.json_form is False


def test_entrypoint_json_form():
    pr = parse('FROM alpine:3.20.1\nENTRYPOINT ["/app/run", "--flag"]\n')
    assert pr.instructions[1].json_form is True


# --------------------------------------------------------------------------
# stage graph
# --------------------------------------------------------------------------
def test_named_stages():
    text = "FROM alpine:3.20.1 AS build\nRUN make\nFROM alpine:3.20.1 AS ship\nRUN echo\n"
    pr = parse(text)
    assert [s.name for s in pr.stages] == ["build", "ship"]
    assert len(pr.stages) == 2


def test_duplicate_stage_name_is_error():
    text = "FROM a:1 AS build\nFROM b:1 AS build\n"
    pr = parse(text)
    assert any("duplicate stage name" in e for e in pr.errors)


def test_copy_from_by_name_edge():
    text = ("FROM alpine:3.20.1 AS build\nRUN make\n"
            "FROM alpine:3.20.1\nCOPY --from=build /out /app\n")
    pr = parse(text)
    assert pr.copy_from_edges == [(0, 1)]


def test_copy_from_by_index_edge():
    text = ("FROM alpine:3.20.1\nRUN make\n"
            "FROM alpine:3.20.1\nCOPY --from=0 /out /app\n")
    pr = parse(text)
    assert pr.copy_from_edges == [(0, 1)]


def test_copy_from_unknown_stage_error():
    text = ("FROM alpine:3.20.1\n"
            "COPY --from=ghost /out /app\n")
    pr = parse(text)
    assert any("unknown stage" in e for e in pr.errors)


def test_forward_reference_resolves():
    text = ("FROM alpine:3.20.1\nCOPY --from=late /out /app\n"
            "FROM alpine:3.20.1 AS late\nRUN make\n")
    pr = parse(text)
    assert (1, 0) in pr.copy_from_edges


def test_propagating_stages_final_only():
    text = ("FROM a:1 AS build\nRUN x\nFROM b:1 AS mid\nRUN y\n"
            "FROM c:1\nRUN z\n")
    pr = parse(text)
    assert dc.propagating_stages(pr) == {2}


def test_propagating_transitive():
    text = ("FROM a:1 AS base\nRUN x\n"
            "FROM b:1 AS mid\nCOPY --from=base /l /m\n"
            "FROM c:1\nCOPY --from=mid /m /n\n")
    pr = parse(text)
    assert dc.propagating_stages(pr) == {0, 1, 2}


def test_from_with_platform_flag():
    text = "FROM --platform=$BUILDPLATFORM alpine:3.20.1 AS build\nRUN x\n"
    pr = parse(text)
    assert pr.stages[0].image == "alpine:3.20.1"


def test_from_without_image_error():
    with pytest.raises(dc.ParseError):
        parse("FROM\n")


def test_scratch_stage():
    pr = parse("FROM scratch\nCOPY x /\n")
    assert pr.stages[0].image.lower() == "scratch"


def test_registry_port_image_not_mistaken_as_tagged():
    # img:5000/data has NO tag -> floating
    pr = parse("FROM img:5000/data\nUSER app\n")
    assert pr.stages[0].tagged is None


def test_registry_port_with_tag():
    pr = parse("FROM img:5000/data:1.2\nUSER app\n")
    assert pr.stages[0].tagged == "1.2"


def test_global_args_before_first_from():
    pr = parse("ARG VERSION=1.2\nFROM alpine:${VERSION}\nUSER app\n")
    assert pr.stages[0].from_arg is True


def test_digest_pin_detected():
    pr = parse("FROM alpine:3.20.1@sha256:" + "ab" * 32 + "\nUSER app\n")
    assert pr.stages[0].pinned_digest is True


def test_line_number_evidence():
    pr = parse("FROM alpine:3.20.1\nUSER nobody\nEXPOSE 8080\n")
    assert pr.instructions[1].start == 2
    assert pr.instructions[2].start == 3


def test_env_value_and_pair_forms():
    pr = parse("FROM alpine:3.20.1\nENV A=1 B=two\nENV C three four\n")
    envs = [i for i in pr.instructions if i.verb == "ENV"]
    pairs1 = dc._parse_env_pairs(envs[0].args)
    pairs2 = dc._parse_env_pairs(envs[1].args)
    assert ("A", "1") in pairs1 and ("B", "two") in pairs1
    assert pairs2 == [("C", "three four")]


def test_env_quoted_value():
    pr = parse('FROM alpine:3.20.1\nENV GREETING="hello world"\n')
    env = pr.instructions[1]
    pairs = dc._parse_env_pairs(env.args)
    assert pairs == [("GREETING", "hello world")]
