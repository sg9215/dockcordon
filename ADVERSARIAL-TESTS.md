# ADVERSARIAL-TESTS.md

dockcordon is tested as if someone is actively trying to make it fail
dangerously: silently pass a hostile build, hang, crash, leak secrets,
or touch the network. Every case below is an automated test in
`tests/`; the outcome column reflects the current suite (271 tests,
all passing). This file records what was tested, expected vs actual,
and remaining limitations - it is kept honest by the suite that backs it.

| # | Adversarial case | Expected | Actual | Test |
|---|---|---|---|---|
| A01 | Dockerfile over 10,000 lines | ERROR (exit 3), no hang | PASS as expected | `test_huge_file_fails_closed` |
| A02 | Dockerfile over 2 MB | ERROR (exit 3) | PASS as expected | `test_oversized_bytes_fail_closed` |
| A03 | NUL byte / binary junk as Dockerfile | ERROR, no crash | PASS as expected | `test_nul_byte_binary_rejected` |
| A04 | Emoji/UTF-8 noise in ENV values | parsed, no crash | PASS as expected | `test_utf16_replacement_chars_not_crash` |
| A05 | Bidi override char (U+202E) inside secret value | DK-ENV-001 still fires | PASS as expected | `test_bidi_override_chars_handled` |
| A06 | Zero-width char (U+200B) inside secret value | DK-ENV-001 still fires | PASS as expected | `test_zero_width_chars_in_value_still_literal` |
| A07 | Unterminated heredoc at EOF | ERROR citing heredoc | PASS as expected | `test_unterminated_heredoc_at_eof` |
| A08 | Unterminated continuation at true EOF | ERROR citing continuation | PASS as expected | `test_unterminated_continuation_at_eof` |
| A09 | 4000-deep nested JSON array in CMD | bounded return, no hang | PASS as expected | `test_deeply_nested_json_cmd_no_hang` |
| A10 | curl-pipe-sh split across continuation lines | DK-RUN-001 fires on joined text | PASS as expected | `test_continuation_hiding_curl_pipe` |
| A11 | lowercase verbs (`from`, `env`, `user`) | rules still fire | PASS as expected | `test_case_variation_verbs` |
| A12 | tab-indented instructions | parsed normally | PASS as expected | `test_tab_indentation` |
| A13 | unknown instruction (Docker rejects) | ERROR, never silent pass | PASS as expected | `test_unknown_instruction_fail_closed` |
| A14 | no FROM at all | ERROR | PASS as expected | `test_no_from_fail_closed` |
| A15 | duplicate stage name | ERROR (Docker rejects) | PASS as expected | `test_duplicate_stage_name_fail_closed` |
| A16 | stage-name case tricks (`AS BUILD` vs `--from=build`) | resolved, propagation holds | PASS as expected | `test_stage_name_case_insensitive` |
| A17 | ONBUILD with hostile RUN | parsed without crash | PASS as expected | `test_onbuild_instructions_parsed` |
| A18 | empty EXPOSE | no crash | PASS as expected | `test_empty_expose_no_crash` |
| A19 | `FROM:LATEST` uppercase tag | DK-PIN-001 fires | PASS as expected | `test_from_latest_uppercase` |
| A20 | `#!` shebang-like first line | treated as comment, no directive confusion | PASS as expected | `test_shebang_like_first_line` |
| A21 | `escape=\`` directive with backtick continuations | parsed per Docker rule | PASS as expected | `test_escape_directive_backtick_full` |
| A22 | `\\` at EOL (escaped escape) | not a continuation | PASS as expected | `test_double_backslash_not_continuation` |
| A23 | ARG named like secret, used only in builder stage | LOW, marked "not shipped" | PASS as expected | `test_arg_builder_low` |
| A24 | secret COPY in orphaned builder stage | MEDIUM with "not shipped" evidence | PASS as expected | `test_copy_orphan_stage_medium` |
| A25 | secret COPY propagated via `COPY --from` chain | HIGH | PASS as expected | selfcheck + `test_stage_name_case_insensitive` |
| A26 | forward `COPY --from` to a later stage | edge resolves (BuildKit behavior) | PASS as expected | `test_forward_reference_resolves` |
| A27 | 300-file context | all enumerated, no perf cliff | PASS as expected | `test_context_with_thousands_of_files_bounded` |
| A28 | context over the file bound | DK-CTX-005 fail-closed note | PASS as expected | `test_context_truncation_reported` |
| A29 | deep nested directory with secret | DK-CTX-001 cites correct rel path | PASS as expected | `test_context_deep_nesting_no_crash` |
| A30 | unicode filename (`ключ.pem`) | DK-CTX-001 fires | PASS as expected | `test_context_unicode_filename` |
| A31 | `.dockerignore` full of malformed/hostile patterns (`[`, `**`, `*`, `!`) | no crash, last-match decides | PASS as expected | `test_context_dockerignore_weird_patterns` |
| A32 | negation re-including a sensitive file | DK-CTX-004 with both line numbers | PASS as expected | `test_negation_re_includes_sensitive` |
| A33 | negation under an excluded parent | stays excluded (Docker rule) | PASS as expected | `test_file_negation_cannot_escape_excluded_parent` |
| A34 | empty context / ignore-only context | zero findings, no crash | PASS as expected | `test_context_empty_directory` |
| A35 | unreadable `.dockerignore` | DK-CTX-ERR HIGH, fail closed | PASS as expected | `test_unreadable_dockerignore_fails_closed` |
| A36 | symlinked directory into the context | pruned, contents not reported as shipping | PASS as expected | `test_symlink_dir_pruned` |
| A37 | symlinked file | counted, not content-scanned | PASS as expected | `test_symlink_file_skipped_content_scan` |
| A38 | binary file containing AKIA-shaped bytes | content scan skipped (NUL probe) | PASS as expected | `test_content_scan_skips_binary` |
| A39 | oversized text file | content scan skipped | PASS as expected | `test_content_scan_oversized_file_skipped` |
| A40 | secret marker on line 4 | receipt cites line 4 | PASS as expected | `test_content_scan_reports_line_number` |
| A41 | network monkeypatched to raise during audit | audit completes offline | PASS as expected | `test_engine_offline_socket_blocked` |
| A42 | network monkeypatched during context scan | scan completes offline | PASS as expected | `test_engine_offline_context` |
| A43 | engine source greps for subprocess/eval/exec/shell=True | none present | PASS as expected | `test_engine_no_subprocess_import` |
| A44 | repo-wide scan for credential-shaped literals | none committed | PASS as expected | `test_repo_files_free_of_token_patterns` |
| A45 | directory passed as Dockerfile target | ERROR | PASS as expected | `test_exit_code_error_directory` |
| A46 | missing file | ERROR with clear message | PASS as expected | `test_exit_code_error_missing_file` |
| A47 | `.env.example` / `*.pub` allowlist | not flagged in context scan | PASS as expected | `test_env_example_allowlisted` |
| A48 | public key material (`.pub`) vs private (`id_rsa`) | only private flagged | PASS as expected | `test_benign_paths_not_flagged` |
| A49 | hostile `.dockerignore` with exponential-backtracking pattern shape (16x `a*a` + 60-char name) | completes < 5s, linear DP | PASS as expected (the original regex version hung > 120s; fixed before release) | `test_hostile_ignore_pattern_no_hang` |
| A50 | ENV/ARG literal secret value in receipt | value NEVER echoed; `KEY=<redacted:N chars>` | PASS as expected (fixed before release) | `test_env_secret_value_redacted_in_receipt`, `test_arg_literal_secret_value_redacted` |
| A51 | standalone context audit past the 20k-file bound | DK-CTX-005 reported, never silent PASS | PASS as expected (fixed before release) | `test_context_only_truncation_reported` |
| A52 | content-scan cap hit with files remaining | DK-CTX-006 MEDIUM coverage statement | PASS as expected (added before release) | `test_content_scan_cap_reported` |
| A53 | two secrets on one ENV line | both reported after dedupe fix | PASS as expected (fixed before release) | `test_two_env_secrets_same_line_both_reported` |
| A54 | `--out` to an unwritable path | exit 3, honest stderr, no traceback | PASS as expected (fixed before release) | `test_out_write_failure_exit_3` |
| A55 | `apt-get install sudo` (installing, not running) | DK-PRIV-002 does NOT fire; command-boundary sudo does | PASS as expected | `test_apt_install_sudo_not_flagged` |
| A56 | non-ARG instruction before first FROM | ERROR (Docker rejects) | PASS as expected | `test_non_arg_before_from_is_error` |
| A57 | global (pre-FROM) secret-shaped ARG | DK-ARG-001 MEDIUM, stage blank | PASS as expected | `test_global_secret_arg_medium` |
| A58 | oversized `.dockerignore` (bound lowered for test) | DK-CTX-ERR fail closed | PASS as expected | `test_ignore_file_too_large_fails_closed` |
| A59 | FIFO as the Dockerfile target | ERROR "not a regular file", no block | PASS as expected | `test_fifo_target_fails_closed` |

## Remaining limitations (not fixed, by design or scope)

- Comment lines inside a continuation are joined into the instruction
  instead of dropped (Docker's parser drops them). Outcome differences
  are cosmetic; recorded in DESIGN.md.
- Go pattern `\\` escapes and unterminated `[` classes inside
  `.dockerignore` are treated as literals, not Go-exact semantics.
- Secret heuristics are name/shape based: semantic secrets in innocuous
  variables are out of scope by design.
- A PASS receipt is not proof of security; it is the absence of
  known-shape findings. Documented in SECURITY.md.

## Regression policy

Every bug found during development got a test before the fix landed;
tests are never weakened to make the suite pass (CONTRIBUTING.md).
