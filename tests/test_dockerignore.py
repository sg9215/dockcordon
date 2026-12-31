"""Dockerignore semantics tests (documented subset of Docker's behavior)."""
import dockcordon as dc


def dec(patterns_text, rel):
    pats = dc.compile_ignore(patterns_text)
    return dc.ignore_decision(pats, rel)


def compile(patterns_text):
    return dc.compile_ignore(patterns_text)


# --------------------------------------------------------------------------
# compile basics
# --------------------------------------------------------------------------
def test_blank_and_comment_lines_skipped():
    pats = compile("# comment\n\n.env\n")
    assert len(pats) == 1
    assert pats[0].raw == ".env"


def test_negation_flag():
    pats = compile("!keep\n")
    assert pats[0].negate is True


def test_anchored_normalized_away():
    # a leading / is normalized away (root-relative either way)
    pats = compile("/.git\n")
    assert pats[0].pattern == ".git"


def test_dir_only_flag():
    pats = compile("build/\n")
    assert pats[0].dir_only is True


def test_negation_with_leading_slash():
    pats = compile("!/keep/me\n")
    assert pats[0].negate is True
    assert pats[0].pattern == "keep/me"


# --------------------------------------------------------------------------
# single-star semantics
# --------------------------------------------------------------------------
def test_star_matches_within_segment_only():
    # Docker matches the FULL root-relative path: `*.log` is root-level only
    assert dec("*.log\n", "debug.log")["included"] is False
    assert dec("*.log\n", "logs/debug.log")["included"] is True
    # nested exclusion needs **
    assert dec("**/*.log\n", "logs/debug.log")["included"] is False


def test_literal_match():
    assert dec(".env\n", ".env")["included"] is False
    assert dec(".env\n", ".env.local")["included"] is True


def test_dir_exclusion_cascades():
    assert dec("secrets\n", "secrets/api.key")["included"] is False


def test_dir_pattern_matches_file_too_when_no_slash():
    assert dec("secrets\n", "secrets")["included"] is False


def test_dir_only_pattern_not_matching_file():
    # `build/` must NOT exclude a FILE named build
    assert dec("build/\n", "build")["included"] is True


def test_dir_only_excludes_contents():
    assert dec("build/\n", "build/out.o")["included"] is False


def test_dir_only_nested_contents():
    assert dec("**/build/\n", "a/b/build/out.o")["included"] is False


def test_question_mark():
    assert dec("file?.txt\n", "file1.txt")["included"] is False
    assert dec("file?.txt\n", "file10.txt")["included"] is True


def test_char_class():
    assert dec("data[0-4].bin\n", "data2.bin")["included"] is False
    assert dec("data[0-4].bin\n", "data7.bin")["included"] is True


def test_negated_class():
    assert dec("data[!0-4].bin\n", "data7.bin")["included"] is False
    assert dec("data[!0-4].bin\n", "data2.bin")["included"] is True


# --------------------------------------------------------------------------
# double-star semantics
# --------------------------------------------------------------------------
def test_doublestar_zero_segments():
    assert dec("**/cache\n", "cache")["included"] is False
    assert dec("**/cache\n", "a/b/cache")["included"] is False


def test_doublestar_trailing():
    assert dec("dist/**\n", "dist")["included"] is False
    assert dec("dist/**\n", "dist/a/b.js")["included"] is False


def test_doublestar_middle():
    assert dec("a/**/b\n", "a/b")["included"] is False
    assert dec("a/**/b\n", "a/x/y/b")["included"] is False
    assert dec("a/**/b\n", "a/x")["included"] is True


# --------------------------------------------------------------------------
# anchoring
# --------------------------------------------------------------------------
def test_anchored_pattern_root_only():
    # a leading / normalizes away: both match root-relative full path
    assert dec("/.env\n", ".env")["included"] is False
    assert dec("/.env\n", "sub/.env")["included"] is True


def test_unanchored_still_root_relative():
    assert dec(".env\n", "sub/.env")["included"] is True
    assert dec("**/.env\n", "sub/.env")["included"] is False


# --------------------------------------------------------------------------
# negation (last match wins)
# --------------------------------------------------------------------------
def test_negation_re_includes():
    assert dec("*.log\n!keep.log\n", "keep.log")["included"] is True


def test_negation_last_one_wins():
    text = "*.log\n!keep.log\nkeep.log\n"
    assert dec(text, "keep.log")["included"] is False


def test_negation_order_reversed():
    text = "keep.log\n!keep.log\n"
    assert dec(text, "keep.log")["included"] is True


def test_file_negation_cannot_escape_excluded_parent():
    # Docker rule: cannot re-include a file whose parent dir is excluded
    text = "secrets\n!secrets/api.key\n"
    assert dec(text, "secrets/api.key")["included"] is False


def test_parent_negated_then_file_negated_works():
    text = "secrets\n!secrets/\n!secrets/api.key\n"
    assert dec(text, "secrets/api.key")["included"] is True


def test_no_patterns_means_included():
    assert dec("", "anything.txt")["included"] is True
    assert dec("", "deep/nested/file.key")["included"] is True


# --------------------------------------------------------------------------
# decision evidence fields
# --------------------------------------------------------------------------
def test_decision_winning_line_evidence():
    d = dec("# c\n.env\n!other\n", ".env")
    assert d["included"] is False
    assert d["winning_line"] == 2
    assert d["winning_raw"] == ".env"


def test_decision_negation_evidence_has_excluder():
    d = dec("*.key\n!public.key\n", "public.key")
    assert d["included"] is True
    assert d["negated"] is True
    assert d["excluded_by_line"] == 1


# --------------------------------------------------------------------------
# sensitive path patterns (unit level)
# --------------------------------------------------------------------------
def test_sensitive_path_examples():
    hits = [
        ".git/config", "proj/.git/HEAD", ".env", ".env.production",
        "id_rsa", "keys/id_ed25519", "cert.pem", "server.key",
        "bundle.p12", "keystore.jks", ".npmrc", "home/.netrc",
        ".pgpass", ".git-credentials", ".htpasswd", ".aws/credentials",
        ".ssh/known_hosts", ".kube/config", ".docker/config.json",
        ".gnupg/pubring.kbx", "svc/service-account.json", "credentials.json",
        "tunnel.ovpn", "state.tfstate", "private.gpg",
    ]
    for path in hits:
        matched = [lbl for lbl, rx in dc.SENSITIVE_PATH_RES if rx.search(path)]
        assert matched, f"expected {path} to be flagged as sensitive"


def test_benign_paths_not_flagged():
    benign = [
        "app.py", "src/main.go", "id_rsa.pub",
        "docs/readme.md", "package.json",
        "config.sample.json", "Dockerfile", "requirements.txt",
        "publickey.gpg", "README",
    ]
    for path in benign:
        matched = [lbl for lbl, rx in dc.SENSITIVE_PATH_RES if rx.search(path)]
        assert not matched, f"{path} should be benign, matched {matched}"


def test_allowlist_covers_examples_and_pub():
    # raw patterns intentionally match .env* / *.pem; the context scan
    # allowlists example/sample/template/.pub names
    for path in (".env.example", "config.sample.json", "id_rsa.pub",
                 "settings.template", "bundle.dist"):
        assert dc.ALLOWLIST_NAME_RE.search(path), path
    # but public.pem is NOT allowlisted: .pem is sensitive by name
    assert not dc.ALLOWLIST_NAME_RE.search("public.pem")


def test_secret_key_re_matches_names():
    for name in ("API_KEY", "db_password", "AUTH_TOKEN", "client_secret",
                 "AWS_SECRET_ACCESS_KEY", "keystore_pass", "access_key"):
        assert dc.SECRET_KEY_RE.search(name), name


def test_literal_secret_detector():
    assert dc._is_literal_secret("hunter2real")
    assert not dc._is_literal_secret("$VAR")
    assert not dc._is_literal_secret("${VAR}")
    assert not dc._is_literal_secret("<placeholder>")
    assert not dc._is_literal_secret("")
    assert not dc._is_literal_secret("changeme")
