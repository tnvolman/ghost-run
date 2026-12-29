# Ghost Run: safety and honesty fixes (local only)

- **Repo:** tnvolman/ghost-run, clone at `/workspace/ghost-run-fixes`
- **Branch:** `fix/safety-and-honesty` (from main `26902e4`)
- **Head:** round 15 is `2735f09` (code, tests, docs) plus the FIX-REPORT commit after it, on top of `ae6fab5`. Round 14 was `c460d41` plus `ae6fab5`. Older heads: `80e442e` (round 10; see the commit table). Round 9 head was `6d1918c`. Round 1 head was `f849738`; round 2 was `3ed1d72`; round 3 was `fc64618`; round 4 was `a64de14`; round 5 was `a4f7b9f`; round 6 was `f7093a2`; round 7 was `1c3d9ee`; round 8 was `a5ac5a8`; round 9 was `6d1918c`; round 10 (Evan N34–N42, Sentinel S1–S4, Governor D5) is the last three commits.
- **Status:** local only. Nothing was pushed, no PR opened, no comment posted, Hermes catalog and upstream untouched.
- **Authorization:** Michael McClanahan approved starting the code fixes at 12:50 AM ET, Dec 5, 2026 (relayed). Pushing and merging still need his own yes after Evan, Sentinel and Forge Governor review plus a PR surface check.
- **Commits** (author Michael McClanahan <tnvolman@users.noreply.github.com>, no trailers):

| SHA | Change |
|---|---|
| `f12b04a` | Network shell guard rewrite (`ghost_run/network.py`, `tests/test_network_guard.py`) |
| `b902b5c` | Apply: no write-through hard links, `--all`, no forced copy (`ghost_run/apply.py`, `ghost_run/commands.py`, `__init__.py`, `ghost_run/report.py`, `tests/test_apply_safety.py`) |
| `7b7b5f1` | `.ghost-run-test` / `.ghost-runignore` rate HIGH (`ghost_run/risk.py`, `tests/test_risk.py`) |
| `f849738` | Honesty: README, plugin.yaml, pyproject, command text, CHANGELOG, demo notes, wording tests |
| `cda4852` | Round 2: network guard N1 (wrapper long options, `env -S`), N2 (`python -m` order), N3 (perl `-M`, ruby `-r`/open-uri/net-http/socket) |
| `4b41806` | Round 2: Apply A1 (O_NOFOLLOW + dir_fd walk), A2 (per-path OSError reporting, summary line), D4 ("ghost copy" wording in apply/commands/ui_server/verify/middleware) |
| `7fa11e5` | Round 2: S1 (case-insensitive self-tamper names), D4 (AI prompt wording) |
| `3ed1d72` | Round 2: README/CHANGELOG for N4, D1, D2 and the new tests that pin them |
| `8f3116c` | Round 3: network guard cap, grouped flags, python/perl, wrappers, tool names (`ghost_run/network.py`, `tests/test_network_guard.py`, `tests/test_sandbox_and_middleware.py`) |
| `d66e390` | Round 3: Apply A4 refuse when `dir_fd`/`O_NOFOLLOW` is missing (`ghost_run/apply.py`, `tests/test_apply_safety.py`) |
| `fc64618` | Round 3: README, CHANGELOG, plugin.yaml wording |
| `7eea403` | Round 4: shell `-c` option order, independent spawn searches, perl system/exec/qx/backticks/open-pipe (`ghost_run/network.py`, `tests/test_network_guard.py`) |
| `a64de14` | Round 4: README, CHANGELOG, plugin.yaml known_issues (D5), wording test |
| `81f2366` | Round 5: value-taking shell flags before/after `-c`, fail-closed unknown options, perl no-paren system/exec, open with no window (`ghost_run/network.py`, `tests/test_network_guard.py`) |
| `a4f7b9f` | Round 5: README and CHANGELOG wording |
| `3e270e9` | Round 6: clustered `o`/`O` before `-c`, bundled perl/node `-e`, ruby/php/lua spawn, extra asyncio, stall-cap test (`ghost_run/network.py`, `tests/test_network_guard.py`) |
| `36161fa` | Round 6: Apply strips setuid/setgid/sticky; symlink-destination refusal pinned (`ghost_run/apply.py`, `tests/test_apply_safety.py`) |
| `f7093a2` | Round 6: README, CHANGELOG, plugin.yaml wording |
| `adfe4a8` | Round 7: pipe-to-shell walk, wrappers, shells, leftover spawn APIs (`ghost_run/network.py`, `tests/test_network_guard.py`) |
| `75e26a5` | Round 7: pin pre-check-only symlink-destination refusal (`tests/test_apply_safety.py`) |
| `1c3d9ee` | Round 7: README, CHANGELOG, plugin.yaml wording |
| `d1316f3` | Round 8: lone dash, su/sudo -s stdin shells, awk flags and pipes, su/script operands, fish -C, python aliases, versioned interpreters, node/bun/ruby/php gaps, tokenizer cache (`ghost_run/network.py`, `tests/test_network_guard.py`) |
| `25c395a` | Round 8: trailing blank line in `tests/test_apply_safety.py` (`git diff --check`) |
| `9d68e23` | Round 8: README, CHANGELOG, plugin.yaml wording (`tests/test_plugin_meta.py` needles) |
| `a5ac5a8` | Round 8: pin awk `-e` attached and repeated (`tests/test_network_guard.py`) |
| `d463d15` | Round 9: linear flag/import/awk scans; redirects, stdin paths, wrappers, python/awk/ruby/fish gaps (`ghost_run/network.py`, `tests/test_network_guard.py`) |
| `5961bda` | Round 9: README, CHANGELOG, plugin.yaml wording (measured worst case, new gaps; `tests/test_plugin_meta.py` needles) |
| `6d1918c` | Round 9: pin awk pipe-to-shell only when a tool name is in the program text (`tests/test_network_guard.py`) |
| `b0def18` | Round 10: awk lexer, 128 KiB command cap, redirects, `env -S`, wrappers, interpreters (`ghost_run/network.py`, `tests/test_network_guard.py`) |
| `c4256cb` | Round 10: pin bwrap operand cap and awk concatenation (mutation survivors; `tests/test_network_guard.py`) |
| `80e442e` | Round 10: README, CHANGELOG, plugin.yaml wording, `tests/test_plugin_meta.py` needles |

## Test evidence

Command: `python3 -m pytest -o addopts="" -q -p no:cacheprovider` (Python 3.13, Linux box). `pytest.ini` has `addopts = -q`, so the override only restores the summary line.

| | collected | passed | skipped | failed |
|---|---|---|---|---|
| Baseline, main `26902e4` | 91 | 84 | 7 | 0 |
| Round 1 head `f849738` | 290 | 283 | 7 | 0 |
| Round 2 head `3ed1d72` | 361 | 354 | 7 | 0 |
| Round 3 head `fc64618` | 422 | 415 | 7 | 0 |
| Round 4 head `a64de14` | 452 | 445 | 7 | 0 |
| **Round 5 head `a4f7b9f`** | **670** | **663** | **7** | **0** |
| **Round 6 head `f7093a2`** | **819** | **812** | **7** | **0** |
| Round 7 head `1c3d9ee` | 989 | 982 | 7 | 0 |
| **Round 8 head `a5ac5a8`** | **1320** | **1313** | **7** | **0** |
| Round 9 head `6d1918c` | 1823 | 1816 | 7 | 0 |
| **Round 10 head `80e442e`** | **1938** | **1931** | **7** | **0** |

The same 7 tests skip every time: `tests/test_ui_selection.py`, because Chromium is not available on this box.

`python3 scripts/validate_local.py` at `3ed1d72`, `fc64618`, `a64de14`, `a4f7b9f`, `f7093a2`, `1c3d9ee`, `a5ac5a8`, `6d1918c` and `80e442e`: `RESULT: PASS`.

**New tests run against older source (a worktree at the older SHA with the new test files copied in):**
- Round 1 tests vs `26902e4`: 100 failed, 183 passed, 7 skipped (81 network, 8 apply, 10 risk, 1 wording).
- Round 2 tests vs `f849738`: 42 failed, 312 passed, 7 skipped.
  - 21 network (`test_review_nit_commands_are_blocked`: wrapper long options, `env -S`, `python3 -c ... -m x`, perl `-M`, ruby).
  - 12 risk (case variants of the control files).
  - 4 apply: the parent-swap race test (the write landed in the outside directory), per-path failure reporting (2 tests), and the failed-copy test (it now expects `failed f.txt`).
  - 4 wording tests and `test_no_sandbox` (the error string now says "ghost copy").
- Passing on the older code by design, so they are regression guards: the symlink-destination and symlink-parent apply tests, and the "destination swapped to a symlink after the check" test. A swapped final component was already safe, because the rename replaces the link itself.
- `tests/test_verify.py::test_no_sandbox` now asserts "no active ghost copy". That is the one existing assertion I changed, to follow the string change.
- Round 3 tests vs `3ed1d72` (worktree `/tmp/gr-r3-base`, new test files copied in): **34 failed**, 275 passed, 1 deselected in the non-timing run. The deselected test is `test_wrapper_parse_is_bounded_and_fails_closed`: on `3ed1d72` it was killed by `timeout 3` (exit 124) and did not finish, which is the Governor hang. **35 new tests fail on `3ed1d72`** and pass at `fc64618`. Breakdown of the 34 non-hang failures: 27 `ROUND3_BLOCKED` (N5 padded long options, N6 grouped sudo/doas/env flags, N7 grouped/attached python, N8 spaced perl `-M`, find -exec, busybox, parallel, echo|sh, inline spawn/open_connection; `ruby -r socket` already passed on the old code), 1 guard-error fail-closed, 3 tool-name tests (`browser_navigate`, `WebFetch`, `web_fetch`), 2 A4 apply tests, and 1 middleware test for `browser_navigate`/`WebFetch`. The new negative tests (`sudo -E make`, `python3 -c 'print(1)'`, `env -i ls`, `python3 -m pytest`, and the rest of `ROUND3_ALLOWED`) passed on `3ed1d72` as well.

## Fixes

### 1. README / plugin.yaml honesty (`f849738`)
- `README.md` L3-5: removed "Your real disk stays untouched". It now says Ghost Run itself writes nothing to the real folder until Apply, and that terminal commands and Verify run on the host. It states this is a review layer, not a sandbox.
- `README.md`, new section "What Ghost Run does and does not isolate": lists what is and is not confined, names `~`, `$HOME`, `../..`, other absolute paths and script-computed paths, and says unknown tools are not intercepted. It points to Claude Code or Cursor sandboxing, a container or a VM (spec section 9 Q5).
- Other README fixes: the demo step 6 wording, "temp sandbox" to "temporary copy", the Verify paragraph (runs on the host), and the "dry-run boundary" line.
- `plugin.yaml` L5-12 description rewritten; the `sandbox` tag removed; two `known_issues` entries added (not a sandbox; network guard is best effort).
- Also corrected: `pyproject.toml` description, `ghost_run/__init__.py` docstring, `__init__.py` CLI help and description, the `/ghost on` status text (`ghost_run/commands.py`), `demo/live-run.md` (two "real untouched" lines now say one observed session, not a guarantee), and `CHANGELOG.md`.
- Tests pin it: `tests/test_plugin_meta.py::test_docs_do_not_overclaim_isolation` and `::test_ghost_mode_itself_leaves_the_real_folder_unchanged`.

### 2. Network guard (`f12b04a`, `ghost_run/network.py`)
- The old regex `_NETWORK_CMD_PATTERN` (L27-28) allowed no whitespace after a separator.
- The new code is `_split_segments` L148, `network_text_match` L326 and `network_command_reason` L385, with denylists at L50 (`_NETWORK_PROGRAMS`) and L63 (`_NETWORK_SUBCOMMANDS`).
- It does a quote-aware split on `; & | newline ( ) backtick`, and rescans text after `$(`, a backtick or `<(`.
- It takes the program's base name, so `/usr/bin/curl` counts, and tokenizes with shlex, so `"curl"`, `c''url` and `\curl` count.
- It sees through env assignments and the wrappers sudo, doas, env, command, time, nohup, exec, nice, timeout, xargs and watch, and through `sh|bash|zsh -c`, `eval`, and `if/then/do` keywords.
- It blocks `/dev/tcp` and `/dev/udp`.
- Programs: curl, wget, nc, ncat, netcat, socat, ssh, scp, sftp, rsync, ftp, telnet, ping, dig, nslookup, nmap, gh, aws, gcloud, az, npx, uvx, pipx and more.
- Subcommands: `git clone|fetch|pull|push|ls-remote|remote update|submodule update`, plus pip, uv, npm, pnpm, yarn, bun, cargo, go, gem, brew, apt, conda and docker install, pull and push forms.
- Inline code: `python -c`, `node -e`, `ruby -e`, `perl -e` and `php -r` code that uses urllib, requests, socket, http, fetch and similar; `python -m http.server|urllib|pip install`; and interpreter code on stdin (pipe or heredoc) that does the same.
- Non-network commands pass. The test list covers `grep curl f`, `echo "a && curl x"`, `git commit -m "fix curl bug"`, `python3 -c 'print(1)'`, `pip list`, `npm test`, `ssh-keygen`, `cargo build`, `git remote -v` and others.
- 170 parametrized cases (120 blocked, 50 allowed) plus the known-bypass tests.
- `KNOWN_BYPASSES` tests pin what it does not catch: `c=curl; $c x`, a script that fetches, `sh run_it.sh`.
- Performance: 20k random strings plus pathological inputs ran in about 2.7 s total. An earlier version recursed exponentially on `$(` repeated 5000 times; that was fixed before the commit.
- The module docstring and README say best-effort, not a sandbox.

### 3. Apply hard-link write-through (`b902b5c`, `ghost_run/apply.py`)
- Old code: `shutil.copy2(src, dest)` at old L74 opened the existing destination inode.
- New code: `_atomic_replace` L146 writes a temp file beside the target (`.ghost-run-tmp-*`), fsyncs it, applies `copystat`, then `os.replace`. That gives a new inode, and the temp file is removed on failure.
- `_dest_problem` L120 refuses, with a message in the action list: a destination that is a symlink, a regular file with `st_nlink > 1`, or a file under a symlinked parent directory.
- Deletes only check parents. Unlinking a link removes just that name.
- Tests in `tests/test_apply_safety.py`:
  - hard link (reproduces the bug before; refused after)
  - symlink destination
  - symlink parent
  - new inode and mode kept
  - failed replace leaves no temp file and the original intact

### 4. Smaller gaps from the spec (`b902b5c`, `7b7b5f1`)
- Apply with no paths needs `--all` (spec section 9 Q2).
  - `apply_paths(..., all_changes=False)` raises `RuntimeError` listing the pending changes (`ghost_run/apply.py` L50-62).
  - The CLI got an `--all` flag, and `/ghost apply --all` works (`ghost_run/commands.py` L113-118 and L160-170, L220-224).
  - `--all` together with paths is an error. The HTTP path is unchanged; it already required a non-empty list.
- The forced-copy path for a path not in the diff is removed. It is now `skipped ... (not in the current diff)` (`ghost_run/apply.py` L76; spec R8).
- `.ghost-run-test` and `.ghost-runignore` edits (added, modified or deleted, any depth) are HIGH with tag `self-tamper` (`ghost_run/risk.py` L46 and L98). They are not pre-selected on first load, since the UI pre-selects only non-HIGH.

## Round 2: ENG review nits (`cda4852`..`3ed1d72`)

Source: `/workspace/eng/review-ghostrun-f849738.md` (Evan, PASS-WITH-NITS). All listed items are fixed.

- **N1** `ghost_run/network.py` `_wrapper_targets` L225. An unknown long option on a wrapper (`sudo --user bob curl x`, `env --unset A curl x`, `xargs --max-args 1 curl`, `timeout --foreground 5 curl x`) now fails closed: both readings (option with or without a separate value) are checked, with a cap of 32 states. `env -S STRING`, `-SSTRING`, `--split-string` and `--split-string=STRING` values are rescanned as commands. Tests: `test_review_nit_commands_are_blocked` and `test_review_nit_non_network_commands_pass` (for example `sudo --user bob ls` and `env -S 'ls -la'` still pass).
- **N2** `_check_interpreter` L347. The first of `-m` / `-c` wins, as in python, so `python3 -c 'import socket' -m x` is scanned as inline code. `-mhttp.server` (attached form) is also handled. A non-network `-m` module (`python3 -m pytest -c conf.ini`) stays allowed.
- **N3** perl `-M<module>` (`_PERL_MODULE_FLAG` L343) and ruby `-r<lib>` / `-r lib` are checked against the network pattern, which now also covers open-uri, `net/http|ftp|smtp|imap|pop|telnet`, `Net::*`, `HTTP::Tiny`, `WWW::`, `Mojo::UserAgent`. `perl -MList::Util` and `ruby -rjson` still pass.
- **N4** README "does not" list (L180) names `${IFS}`, brace expansion, `$'\x63url'`, globs, `base64 -d | sh`, variables, aliases, scripts and compiled programs. The `network.py` comment says the same. Pinned by `test_readme_names_the_evasions_the_guard_misses`. `EVASIONS` tests pin that these really are not caught.
- **A1** `ghost_run/apply.py`. `_open_parent_nofollow` L166 opens the real root, then each directory with `O_RDONLY|O_DIRECTORY|O_NOFOLLOW` and `dir_fd`, creating missing ones with `os.mkdir(dir_fd=)`. `_atomic_replace_nofollow` L196 stats the destination with `follow_symlinks=False`, creates the temp with `O_EXCL|O_NOFOLLOW` and `dir_fd`, applies the mode and mtime to the fd, and uses `os.rename(src_dir_fd=, dst_dir_fd=)`. `_unlink_nofollow` L233 does deletes the same way. `_FD_SAFE` L148 turns this on only when the platform supports it; otherwise the old path-based code runs. (`os.replace` is not in `supports_dir_fd` here, but `os.rename` is and replaces atomically on POSIX.) Tests: parent-swap race simulated by wrapping `_dest_problem` (fails on `f849738`, passes now), destination-swap, creating missing parents, and deletes.
- **A2** `apply_paths` L84 catches `OSError` per path and continues with `failed <path> (<ErrorName>: <reason>)`. `_Refused` raised from the fd walk becomes `refused <path> (...)`. `summarize()` L96 produces the one-line count, which `/ghost apply` and `hermes ghost apply` print. `commands.py` L121 and L232 also catch `OSError`, and so does the HTTP apply. Tests: a real directory where the ghost has a file, with the other paths still applied and listed, the slash command output, and a failing rename leaving no temp file.
- **S1** `ghost_run/risk.py` L98 uses `name.lower()`. Tests cover `.GHOST-RUN-TEST`, `.Ghost-Run-Test`, `.GHOST-RUNIGNORE` and `sub/.Ghost-RunIgnore` for added, modified and deleted.
- **D1** README "It does" list no longer says it keeps the real folder unchanged. It now says Ghost Run's own file tools write only to the copy until Apply, and that terminal commands and Verify can still change the real folder.
- **D2** (round 2 wording, superseded in round 3 / A4): README originally documented the Windows path-based fallback. Round 3 removes that fallback: those platforms now refuse the file write. The remaining documented Apply gap is directory-kind path-based copies, plus mode/mtime-only metadata.
- **D4** "sandbox" is gone from `ui_server.py` (all five strings), the `risk.py` prompt, `apply.py`, `commands.py`, `verify.py` and `middleware.py` text. Only "not a sandbox" statements and the `sandbox.py` module name remain. A test pins `ui_server.py` and `risk.py`.
- **D3** is covered by N1 and N4.


## Round 3 (ENG N5–N8 / A4 and Governor items)

Backup taken before these commits: `/workspace/ghost-run-fixes-backup-3ed1d72.bundle` (`git bundle create … --all` at `3ed1d72`, verified). Local only; nothing was pushed.

### N5 and the Governor hang (one design)

`_wrapper_targets` forked on every unknown long option, and `_check_tokens` recursed into each candidate. `"sudo --a " * 200 + "curl x"` is many nested wrappers, so the candidate tree blew up. On `3ed1d72` that input did not finish in 3 seconds (Governor: not in 8 seconds) and it runs on every terminal call (`hooks.py:58`, `middleware.py:187`). The 32-state cap also failed *open*: after 32 dummy long options, `sudo --opt0 v0 … --opt40 v40 curl x` was allowed.

The fix is a shared work budget (`_MAX_WRAPPER_STATES = 32` unique start indices per wrapper call, `_MAX_WRAPPER_WORK = 64` across one `network_text_match`) plus the existing depth cap. Hitting the cap, or exceeding `_MAX_DEPTH`, returns `wrapper-parse-limit` and the command is blocked. Candidates already found are still checked first, so ordinary commands are not false-positives. Timing test: `"sudo --a " * 200 + "curl x"`, a 1000-token hostile line, and a 1000-token `echo ok` line each finish in under 0.5 s; the first two are blocked, the third is allowed.

### N6 / N7 / N8

- **N6.** Short-option clusters on wrappers are scanned letter by letter. A value-taking letter (`u`, `g`, `S`, …) consumes the rest of the cluster or the next token. `sudo -Eu bob curl x`, `sudo -nEu bob curl x`, `doas -su bob curl x`, `env -iS 'curl x'` and `env -iS'curl x'` are blocked. `sudo -E make`, `sudo -nEu bob ls`, `env -i ls` and `env -iS 'ls -la'` still pass.
- **N7.** Python short flags are parsed left to right; the first `c` or `m` in a cluster (or attached to `-c`/`-m`) wins, with `-W`/`-X` consuming a value so they are not mistaken for `-c`. `python3 -Ic`, `-Ovc`, `-Om`, `-Im`, `-cimport socket` and `-Sc 'import socket'` are blocked. `python3 -c 'print(1)'`, `-Sc 'print(1)'`, `-m pytest` and `-m pytest -c conf.ini` still pass.
- **N8.** `perl -M` / `-m` with a space before the module is checked the same way ruby `-r` already was. `perl -M IO::Socket::INET -e 1` is blocked; `perl -MList::Util` still passes.

### Governor extras that were cheap to close

- `python3 -Sc` is covered by N7.
- Inline `os.system` / `os.popen` / `subprocess.*` / `child_process` (including `require("child_process").exec(...)`) is blocked when the same snippet names `curl`/`wget`/similar; `asyncio.open_connection` is always treated as network. `python3 -c 'import subprocess; subprocess.run(["ls"])'` still passes.
- `find -exec` / `-execdir` / `-ok` / `-okdir`, and `busybox` / `parallel` as wrappers, are checked. `find . -name curl` and `busybox ls` still pass. `xargs` was already a wrapper.
- `echo` / `printf` piped to a bare `sh`/`bash` (including `sh -s`) is rescanned as a script. `echo ls | sh` and `echo curl` (no pipe to a shell) still pass.

Not closed, and now named in the README: `docker run … curl` is not parsed (image vs command is easy to get wrong), and `cat file | sh` cannot see the file.

### Hook contract (Hermes)

Read from a local Hermes tree at `/workspace/ghost-validate-26902e4e/hermes-agent`:

- **`pre_tool_call` fails closed** on timeout and on raise. `_HOOK_TIMEOUT_FAIL_CLOSED_HOOKS = {"pre_tool_call"}` in `hermes_cli/plugins_dispatch.py:59-67`. A timed-out or still-running callback becomes a block directive (`plugins_dispatch.py:311-312`, message at line 67; default timeout 30s in `hermes_cli/plugins.py:238-239` and `996-1002`). A callback that raises is isolated, logged, and also turned into a block (`plugins_dispatch.py:318-323`: "a guard that raised made no decision: same veto as a timeout").
- **`tool_request` middleware fails open on an exception.** `invoke_middleware` (`plugins_dispatch.py:760-763`) logs the error and skips that callback; there is no middleware callback timeout. Ghost Run middleware cannot block by itself (`middleware.py:134-135`); it only queues a pending slot for the hook. If `network_command_reason` hung in `middleware.py:187`, the tool request would stall. That is why the parse cap matters. If it raised there, no pending block would be queued, but `pre_tool_call` would still run.
- Ghost Run now catches any exception from `network_text_match` inside `network_command_reason` and returns a `guard-error` block reason, so a raised guard becomes a block even before Hermes sees it, and middleware can still queue the slot.

### Honesty: `browser_*` and WebFetch

`is_network_tool` now treats any name starting with `browser_` as a network tool, plus `WebFetch` and `web_fetch`. README:77 already said `browser_*`; that claim is now true, and WebFetch is named. Tests cover `browser_navigate`, `WebFetch`, `web_fetch`, and the hook path.

### A4

It was cheap. When `_FD_SAFE` is false, file writes and deletes raise `_Refused("no O_NOFOLLOW/dir_fd on this platform")` instead of calling the path-based `_atomic_replace` / `unlink`. The racy helper was removed. Directory-kind changes remain path-based (A3, still documented). README:66, plugin.yaml, and the wording test still use "Remaining gap" for directory copies and metadata, not for a Windows write-through race. Tests force `_FD_SAFE = False` and check the refusal plus that a parent swap after the path check does not write outside the project.

### Docs

README:180 names the new catches and the remaining gaps (`docker run`, `cat file | sh`, and the existing expansion/script/variable evasions). The guard is still called best-effort. CHANGELOG has a round-3 bullet.

## Round 4 (Sentinel N9/N10, ENG N9 and D5)

Backup taken before these commits: `/workspace/ghost-run-fixes-backup-fc64618.bundle` (`git bundle create … --all` at `fc64618`, verified). Local only; nothing was pushed.

ENG and Sentinel both gave PASS-WITH-NITS at `fc64618`. Reports: `/workspace/eng/review-ghostrun-fc64618.md` and `/workspace/ghost-run-review/REPORT-fc64618.md`.

- **Sentinel N9 (Medium).** `_shell_c_command` finds a `c`-cluster flag, then skips later options until a non-option word, or takes the word after `--` as the command. `bash -c -x 'curl x'`, `bash -c -- 'curl x'`, `sh -c -- 'wget x'`, `bash -c -e -- 'curl x'` and `bash -c -i 'curl x'` are blocked. `bash -xc 'curl x'` already blocked on `fc64618` (the cluster itself contains `c`) and is still pinned. `bash -c 'echo hi'`, `bash -c -x 'ls'` and `bash -c -- 'echo hi'` still pass.
- **Sentinel N10 (Low).** Perl inline `system(`, `exec(`, `qx`, backticks, and `open` pipe forms (`|`, `|-`, `-|`) to `curl`/`wget` are checked in the same snippet. `perl -e 'system("curl …")'`, `exec("wget …")`, `qx(curl x)`, and `open(F, "curl x |")` are blocked. `perl -e 'print 1'` and `perl -e 'system("ls")'` still pass. `` perl -e '`curl x`' `` already blocked on `fc64618` via the command-substitution pass; the new perl spawn path covers it too.
- **ENG N9 (Low).** Spawn checks are two independent searches (`_SPAWN_CALL` and `_SPAWN_TOOL`) plus `asyncio.open_connection`, with no 240-character window. `python3 -c` with `os.system(` then 300 spaces then `"curl x"` is blocked. `python3 -c 'import subprocess; subprocess.run(["ls"])'` and `python3 -c 'print(1)'` still pass.
- **ENG D5.** `plugin.yaml` known_issues now names the same network gaps as README:180: `${IFS}`, brace expansion, ANSI-C quotes, globs, `base64 -d | sh`, `docker run … curl`, `cat file | sh`, scripts/variables/aliases/compiled programs, and the fail-closed parse cap. Pinned by `test_plugin_yaml_names_the_same_network_gaps_as_the_readme`.

**New tests vs `fc64618`:** 30 new tests (13 blocked, 16 allowed, 1 wording). On a worktree at `fc64618` with only the new test files copied in: **12 failed**, 18 passed (the 16 negative cases, plus `bash -xc 'curl x'` and `` perl -e '`curl x`' ``, which already held). Those 12 fail on `fc64618` and pass at `a64de14`.

No new false positives on git, npm, pip, pytest, `python3 -c 'print(1)'`, `find . -exec grep`, `echo curl`, `echo ls | sh`, or `bash -c 'echo hi'`.

## Round 5 (Sentinel N11 regression / N11b / N12, ENG N12 / N13)

Backup taken before these commits: `/workspace/ghost-run-fixes-backup-a64de14.bundle` (`git bundle create … --all` at `a64de14`, verified). Local only; nothing was pushed.

Sentinel rated this **FIX-FIRST** because the round-4 `_shell_c_command` walk was a regression vs `fc64618`. Reports: `/workspace/ghost-run-review/REPORT-a64de14.md` and `/workspace/eng/review-ghostrun-a64de14.md`.

- **N11 (regression).** A table of value-taking shell flags (`-o`, `-O`, `+o`, `+O`, `--rcfile`, `--init-file`) consumes the value and the walk continues looking for `-c`. `bash -o posix -c 'curl x'`, `bash -O extglob -c 'curl x'`, `bash --rcfile /dev/null -c 'curl x'`, `bash --init-file /dev/null -c 'curl x'`, and the same forms behind `env` / `sudo`, are blocked again. `bash -o posix -c 'ls'` still passes.
- **Design rule.** An unknown long option, or any layout the parser cannot confidently read, fails closed: remaining tokens are scanned as possible commands, and the shell path never returns allow just because it got confused. `bash --unknown-opt posix -c 'curl x'` and `bash --unknown-opt curl x` are blocked. (`bash --unknown-opt -c 'curl x'` already blocked on `a64de14` because the next token was already a `-c` flag; it is still pinned.)
- **N11b.** After a `c`-flag, every remaining non-option token and every option value is scanned, so `bash -c -o posix 'curl x'` and `bash -c -O extglob 'curl x'` (and the `env`/`sudo` forms) are blocked. `bash -c -o posix 'ls'` still passes.
- **N12 / ENG N12.** `_PERL_SPAWN` matches `\bsystem\b` / `\bexec\b` (no required `(`), so `system "curl x"`, `system qw(curl x)`, `exec {"curl"} …`, and `exec "wget x"` are blocked. `perl -e 'system "ls"'` still passes.
- **ENG N13.** Perl `open` and a pipe (`|`, `|-`, `-|`) are two independent searches, with no 240-character window, plus `_SPAWN_TOOL` anywhere in the same snippet. A 300-space `open(F, "… curl x |")` is blocked.
- **Regression pin.** `test_fc64618_block_cases_still_block` parametrizes every `BLOCKED` + `MORE_BLOCKED` + `ROUND3_BLOCKED` case from the `fc64618` suite; all still block.
- **Timing.** `echo` + 100k characters + `; curl x` blocked in about 0.28 s (limit 0.5 s).

**New tests vs `a64de14`:** 218 new tests (20 `ROUND5_BLOCKED`, 17 `ROUND5_ALLOWED`, 1 timing test, and a parametrized pin of the `fc64618` block list). On a worktree at `a64de14` with the new test file copied in, the new-only selection (`round5 or fc64618_block or hundred_thousand`) was **19 failed**, 199 passed. Those 19 fail on `a64de14` and pass at `a4f7b9f`. The one `ROUND5_BLOCKED` case that already passed on `a64de14` is `bash --unknown-opt -c 'curl x'`. All `ROUND5_ALLOWED` cases and the `fc64618` still-blocked pin passed on both SHAs.

No new false positives on `bash -c 'echo hi'`, `bash -o posix -c 'ls'`, `git status` / `git commit -m 'fix curl; wget'`, `npm test`, `pip list`, `pytest`, `python3 -c 'print(1)'`, `find . -exec grep`, `echo curl`, `echo ls | sh`, or `perl -e 'system "ls"'`.

README:180 matches the new catches. `plugin.yaml` known_issues is unchanged: the remaining documented gaps are the same.

## Round 6 (ENG N14 / Governor B1': clustered o/O before -c)

Backup taken before these commits: `/workspace/ghost-run-fixes-backup-a4f7b9f.bundle` (`git bundle create … --all` at `a4f7b9f`, verified). Local only; nothing was pushed. Evan's report: `/workspace/eng/review-ghostrun-a4f7b9f.md`. Governor's corpus: `/workspace/forge-swarm/ghost-run/REPORT.md` section D1.

- **N14.** `_check_shell` now treats a short cluster that contains `o` or `O` as taking one following token per value letter (`-euo` → 1, `-oO` → 2), including when `o` is not last (`-oe`, `-ou`). The walk then keeps looking for `-c`. Confirmed blocked under `bash`, `sh`, `dash`, `zsh`, `busybox sh`, `env bash` and `sudo bash` for `-euo`/`-eo`/`-xeuo`/`-Eeuo`/`-uo`/`-oe`/`-ou pipefail -c`, `-eO`/`-euO extglob -c`, `-oO a b -c`, and the mixed forms `-euo pipefail -x -c`, `-euo pipefail -o errexit -c`, and `-O extglob -euo pipefail -c`. `bash -euo pipefail script.sh` and `bash -euo pipefail -c 'make test'` still pass.
- **`-O -c`.** If the next token after a value-taking `o`/`O` is itself an option, it is not consumed as a shopt name; the walk fails closed and keeps scanning. `bash -O -c 'curl x'` is blocked (bash itself exits 2, not a bypass). `zsh -O -c 'curl x'` is also blocked; on zsh `-O` is `--continueonerror` and does run curl, so this closes a real hole. `zsh -eopipefail -c 'curl x'` is blocked too (unclassifiable attached rest).
- **Trivial interpreter follow-ups** (same shape as existing checks, each tested): perl bundled `-le`/`-ne`, node `-pe`, ruby/php `system`/`exec`, lua `os.execute`, and `asyncio.open_unix_connection` / `start_server`. Left as documented gaps, with tests that they are still allowed: string-concatenated `c"."url` (perl and `os.system('c'+'url x')`), and the here-string `bash <<< 'curl x'`.
- **Apply N-B2.** Mode copied onto the new file is `S_IMODE & 0o777`, so setuid, setgid and sticky bits are stripped. A test writes ghost modes `0o6755` and `0o1755` and checks the real files are `0o755`.
- **Symlink-destination refusal.** `test_destination_swapped_for_symlink_after_the_check_is_refused` now asserts the action is `refused f.txt` with `symlink` in the message and that the real path remains a symlink, not only that the outside target is unchanged.
- **Stall test (N-B4).** `test_wrapper_caps_fail_closed_without_a_network_payload` uses `sudo --a ` × 200 + `ls` (no trailing curl), requires `wrapper-parse-limit`, and joins the call with a 0.5 s deadline so a cap regression fails instead of hanging the suite.
- **Regression pins.** `test_fc64618_block_cases_still_block` and new `test_a64de14_block_cases_still_block` (`ROUND5_BLOCKED`, 20 cases) still pass.
- **Documented, not fixed:** a 500 KB token can take about 5 seconds to tokenize; an out-of-root path is queued by the fail-open `tool_request` middleware and is enforced only if the `pre_tool_call` hook runs. Both are named in README and `plugin.yaml`.

**New tests vs `a4f7b9f`:** 149 new passing tests at `f7093a2` (106 `ROUND6_BLOCKED`, 18 `ROUND6_ALLOWED`, 20 `a64de14` pins, 1 stall-cap test, 3 known-bypass pins, 1 setuid test). On a worktree at `a4f7b9f` with only the new test files copied in (`-k "round6 or wrapper_caps or known_bypass or strips_setuid or swapped_for_symlink_after or a64de14_block or fc64618_block or hundred_thousand"`): **106 failed**, 230 passed. Those 106 fail on `a4f7b9f` and pass at `f7093a2`: all 91 prefix×flag N14 forms, 14 of the 15 extra blocked cases, and the setuid test. The one `ROUND6_BLOCKED` case that already passed on `a4f7b9f` is `zsh -eopipefail -c 'curl x'` (the next token was already `-c`). All `ROUND6_ALLOWED` cases, the `fc64618` and `a64de14` still-blocked pins, the stall-cap test, the known-bypass pins, and the strengthened symlink-refusal test passed on both SHAs.

**Mutations** (revert one fix on a copy of `f7093a2` source):
- N14 walk restored to exact `-o`/`-O` + `i += 2`: **94 failed**, 12 passed in `test_round6_review_commands_are_blocked` (the 11 interpreter cases and `zsh -eopipefail -c` still pass; the cluster cases fail).
- Wrapper work/state/depth caps raised to `10**9`: `test_wrapper_caps_fail_closed_without_a_network_payload` **failed** (`capped wrapper parse stalled (0.514s)`).
- Apply mode mask `& 0o777` removed: `test_apply_strips_setuid_setgid_and_sticky_bits` **failed** (`0o6755 != 0o755`).

gitleaks on `a4f7b9f..f7093a2` (3 commits): **no leaks found**.

No new false positives on `bash script.sh`, `bash -lc 'npm test'`, `sh -c 'make'`, `bash -e -c 'pytest'`, `bash -euo pipefail script.sh`, `bash -euo pipefail -c 'make test'`, `bash script.sh curl`, `bash -s -- curl`, `perl -e 'system("ls")'`, or `perl -pe 's/ncat/x/g'`.


## Round 7 (ENG D6, Sentinel N15–N19, Governor D2; final pre-push)

Backup taken before these commits: `/workspace/ghost-run-fixes-backup-f7093a2.bundle` (`git bundle create … --all` at `f7093a2`, verified). Local only; nothing was pushed. Reviews at `f7093a2` (all PASS-WITH-NITS): `/workspace/eng/review-ghostrun-f7093a2.md` (Evan), `/workspace/ghost-run-review/REPORT-f7093a2.md` (Sentinel), `/workspace/forge-swarm/ghost-run/REPORT.md` section D2 (Governor).

### MUST: README claims that were not true
- **Evan D6.** README no longer says a destination swapped for a symlink "is replaced, not followed". It now says the write is refused, the symlink is left in place, and copied mode is masked with `& 0o777`.
- **Sentinel N15 / N18 wording.** The network paragraph names the wrappers, shells, spawn APIs, pipe-to-shell walk, and `bun -e` that are actually covered, and lists the remaining gaps instead of reading as if any spawn or any sudo form is caught.

### Fixed with tests
- **Sentinel N16 / Governor 2.** `_is_bare_shell` / `_stage_is_bare_shell` use the same cluster and value-flag walk as `_check_shell` and look through wrappers, so `| bash -o pipefail`, `| bash -euo pipefail`, `| bash -O extglob`, `| bash --rcfile /dev/null`, `| env bash`, `| sudo bash`, `| bash -s -- a b`, and the mixed `env`/`sudo` + `-euo pipefail` forms are blocked.
- **Governor 1.** `stdbuf -i/-o/-e` and `exec -a` are in `_WRAPPER_VALUE_OPTS`. `stdbuf -o L bash -c 'curl x'` and `exec -a x bash -c 'curl x'` are blocked.
- **Governor 3.** `rbash`, `csh` and `tcsh` are in `_SHELLS`. `csh -c`, `tcsh -c` and `rbash -c` are blocked. `fish -c` was already blocked at `f7093a2`.
- **Sentinel N15.** Python `__import__("os").system`, `from os import system as s`, `pty.spawn`, `os.posix_spawn`, `ctypes.CDLL(None).system`, and `asyncio.create_subprocess_exec` / `create_subprocess_shell` are blocked.
- **Governor 4 / Sentinel N17.** ruby `%x()` / `IO.popen` / `spawn`, php `popen` / `proc_open`, lua `io.popen`, `node -e` `require('dns')` and `import('https')`, and `bun -e` are blocked. (`bun -e` now falls through to the interpreter check instead of returning early as an unknown package-manager subcommand.)
- **Sentinel N18.** `sudo -s` / `sudo -i` (leftover scanned as a joined command string), `su -c`, `script -c` / `script -qc`, `strace`, `chroot`, and `awk 'BEGIN{system("curl x")}'` are blocked.
- **Sentinel N19 / Governor 5.** Independent tests pin each stall cap alone (`test_depth_cap_alone_fails_closed`, `test_work_cap_alone_fails_closed`, `test_state_cap_alone_fails_closed`). Raising all three lets the flat payload through; the nested payload still stalls when only the depth cap is raised. A pre-check-only apply test (`test_pre_check_alone_refuses_a_symlink_destination`) monkeypatches `_atomic_replace_nofollow` to a no-op and still refuses an in-tree symlink destination, leaving the symlink in place.

### Documented, not fixed
- `python3 -c 'import os; getattr(os, "sys"+"tem")("curl x")'` (concatenated getattr spawn).
- `unshare`, `nsenter`, `flock`, `vim -c`, `openssl s_client`.
- Earlier gaps still listed: here-string `bash <<< 'curl x'`, string-concatenated `c"."url`, a ~5 s stall on a 500 KB token, and out-of-root blocks that live only in fail-open middleware unless `pre_tool_call` runs.

**Regression pins.** The `fc64618`, `a64de14` and `a4f7b9f` still-blocked sets (`ROUND5_BLOCKED` / `ROUND6_BLOCKED`) still pass, as does the old allowed set (no new false positives).

**New tests vs `f7093a2`:** worktree `/var/tmp/gr-f7093a2` with the new test files copied in. **39 failed**, 340 passed. All 39 failures are `ROUND7_BLOCKED`. The one `ROUND7_BLOCKED` case that already passed on `f7093a2` is `fish -c 'curl x'`. `ROUND7_ALLOWED`, the older still-blocked pins, the per-cap stall tests, and the pre-check-only symlink test passed on both SHAs (the cap tests already pinned the same constants; the new tests fail when a single cap is raised).

**Mutations** (revert one fix on a copy of `1c3d9ee` source under `/var/tmp/gr-mut7`):
- N16: `_is_bare_shell` restored to a simple `-c` / skip-dashes walk, without wrapper peel: **9 failed** in `test_round7_review_commands_are_blocked` (the `| bash -o/-euo/-O/--rcfile`, `| env bash`, `| sudo bash`, `| bash -s -- a b`, and mixed env/sudo `-euo` forms).
- Governor 1: `stdbuf` / `exec` dropped from `_WRAPPER_VALUE_OPTS`: **2 failed** (`stdbuf -o L bash -c`, `exec -a x bash -c`).
- Governor 3: `rbash`, `csh`, `tcsh` dropped from `_SHELLS`: **3 failed** (`csh -c`, `tcsh -c`, `rbash -c`).
- N15: `_PYTHON_SPAWN` check removed and posix_spawn / pty.spawn / asyncio.create_subprocess dropped from `_SPAWN_CALL`: **7 failed** (`__import__`, `from os import system as s`, `pty.spawn`, `posix_spawn`, `ctypes`, both asyncio subprocess forms).
- Governor 4: ruby/php/lua spawn narrowed, `dns` dropped from the require pattern, bun unknown-subcommand early-return restored: **9 failed** (`%x()`, `IO.popen`, `spawn`, php `popen`/`proc_open`, `io.popen`, `require('dns')`, `bun -e`). A targeted removal of the `import(` regex line alone: **1 failed** (`node -e "import('https')"`). The combined revert still matched `import('https')` via the leftover `https?` alternative in that line.
- N18: `su`/`script`/`strace`/`chroot` dropped from wrappers, sudo `-s`/`-i` extras removed, `_check_awk` call removed: **8 failed** (`sudo -s`, `sudo -i`, `su -c`, `script -c`, `script -qc`, `strace curl`, `chroot / curl`, `awk … system`).
- N19 work cap `_MAX_WRAPPER_WORK` raised to `10**9`: `test_work_cap_alone_fails_closed` **failed**.
- N19 state cap `_MAX_WRAPPER_STATES` raised to `10**9`: `test_state_cap_alone_fails_closed` **failed**.
- N19 depth cap `_MAX_DEPTH` raised to `10**9`: `test_depth_cap_alone_fails_closed` **failed**.

gitleaks on `f7093a2..1c3d9ee` (3 commits, 8.28.0): **no leaks found**.

No new false positives on the prior allowed set. The `fc64618`, `a64de14` and `a4f7b9f` pins still pass.

## Round 8 (ENG N20–N26 at `1c3d9ee`, plus Governor's round-7 extras)

Backup taken before these commits: `/workspace/ghost-run-fixes-backup-1c3d9ee.bundle` (`git bundle create … --all`, verified). Local only; nothing was pushed. Evan's report: `/workspace/eng/review-ghostrun-1c3d9ee.md` (FAIL for push; not modified). Governor's findings: `/workspace/forge-swarm/ghost-run/REPORT.md` section D3. Scratch and build output stayed in `/var/tmp` (`gr-r8`, `gr-mut8`, `gr-1c3d9ee`).

### MUST: fixed
- **N20 (regression).** `_is_bare_shell` now treats a lone `-` like `--`: `echo 'curl x' | bash -`, `sh -`, `bash -e -`, `bash -ex -`, `bash -euo pipefail -`, `sudo bash -`, `env bash -` are blocked again. `bash - script.sh` stays allowed (a file operand). Governor's extras: `su` (no `-c`), `su root`, `su -s /bin/bash`, `sudo -s`, `sudo -i`, `sudo --shell` and `sudo -u root -s` with nothing after them now count as a shell reading stdin, so `echo 'curl x' | …` is blocked; with a command string (`su -c ls`, `sudo -s ls`) it is not.
- **N21.** `_check_awk` takes the values of `-v`, `-F`, `-f`, `-i`, `-l`, `-W`, `-E`, `-e` (also attached: `-va=1`, `-F:`) and of `--assign`, `--field-separator`, `--file`, `--include`, `--load`, `--source`, `--exec` (with `=` or a separate token). `-e`/`--source` text is scanned. A tool name in a `-v` value counts when the program has `system`/`popen` (`awk -v c=curl 'BEGIN{system(c " x")}'`). `print | "curl x"`, `"curl x" | getline` and `|&` are caught only when the quoted command names a tool, so `awk '/curl|wget/ {print}'` and `print | "sort"` still pass. The first operand is scanned even after `-f`/`-e` (a data file in real awk; kept fail-closed, as at `1c3d9ee`).

### Fixed, with tests (should-fix items)
- **N22.** Python `import subprocess as sp; sp.run`, `from subprocess import run` / `as` / `*`, `__import__("subprocess").run`, `__import__("pty").spawn`, `import pty as p; p.spawn`, `from pty import spawn`, `pexpect`, `os.execl*`/`execv*`/`spawnl*`/`spawnv*` (any `exec[lv][pe]*`), `from asyncio import create_subprocess_exec as c`. `python -c 'import subprocess; print("curl docs")'`, `from subprocess import run; print(...)` and `import pty as p; p.openpty(); print(...)` stay allowed.
- **N23.** `su root -c`, `su - root -c`, `su user -s /bin/sh -c`, `su root -lc`, `su root -c'…'`, `su root --command=…`, `script /dev/null -c`, `script out.txt -qc`, `script f --command …`: `-c` / `--command` is searched through every argument of `su` and `script` (`_command_opt_values`).
- **N24 (preferred fix).** `_tokens` is cached per segment (`lru_cache`, 8 entries), and skips `shlex` when the segment has no quote, backslash or `#` (a blank split is identical there; a test compares it with `shlex.split`). A counting test shows one `shlex` pass per segment across the stage check, pipe-to-shell check and echo rescan. Timings below.
- **N25.** ruby `%x` with any non-word delimiter (`%x<…>`, `%x|…|`, `%x!…!`), php `pcntl_exec`, `lua5.x`/`luajit` (versioned `lua`, `luajit`, `php`, `ruby`, `perl` names), node `dns/promises`, `http2`, bare `import "https"`, `import h from "https"`, `Bun.spawn`/`Bun.spawnSync`, `bunx` (blocked for any use, like `npx`).
- **N26.** `_SPAWN_CALL` is now node/bun only; the python spawn tokens live once in `_PYTHON_SPAWN`, one alternative per API (`posix_spawn` is no longer in three places). Tests give one form per token without the word `system` (`os.popen`, `pty.spawn`, `asyncio.create_subprocess_exec`, `os.posix_spawn`, `os.posix_spawnp`, `ctypes…execvp`, `getattr(ctypes.CDLL(None), "sys"+"tem")`, `os.spawnlp`, `os.execl`). Mutation table below: every single-site mutant dies.
- **Governor low gaps.** `fish -C x -c` and `fish -C 'curl x'` (init commands are scanned; `--init-command[=]` too), `php -nr`, `lua -l socket` / `-lsocket`, `require('dns/promises')`, `from pty import spawn`, `bunx curl`, `su root -c`.
- **Surviving mutants from Governor and Evan.** Tests for the unclassifiable-cluster branch and the missing-value branch of `_is_bare_shell`, the capped-wrapper branch of `_stage_is_bare_shell` (a 40-stage pipeline exhausts the shared budget in the pipe pass), `awk -e`/`--source`, and the redundant pty/asyncio/posix_spawn entries (now deduped).
- **Whitespace.** `tests/test_apply_safety.py` no longer ends with a blank line; `git diff --check 1c3d9ee..HEAD` is clean.

### Documented, not fixed (named in README, plugin.yaml and CHANGELOG)
- awk commands built from pieces (`"cu" "rl"`), `getattr(os, "sys"+"tem")`, `c"."url`, lua `"c".."url"`, php `"sys"."tem"`, a python `os.system("c"+"url x")`, `process.binding`, `Kernel.send`, `lua os["execute"]`.
- `unshare`, `nsenter`, `flock`, `vim -c`, `openssl s_client`, `ltrace`, `sed '1e …'`, `-c` on `ksh93`/`mksh`/`yash`/`pwsh`.
- Earlier gaps still listed: here-string `bash <<<`, `bash < file`, `cat file | sh`, out-of-root blocks that need `pre_tool_call`. `bash -- -` is allowed because `-` after `--` is a file name.
- A 500 KB token that contains a quote, backslash or `#` still goes through `shlex` (about 2.5 s). README and plugin.yaml now say that instead of "about 5 seconds".

### Evidence
**Counts.** Full suite at `a5ac5a8`: **1313 passed, 7 skipped, 0 failed** (1320 collected; the 7 skips are the Chromium file). `python3 scripts/validate_local.py`: `RESULT: PASS`. `git diff --check`: clean.

**New tests vs `1c3d9ee`** (worktree `/var/tmp/gr-1c3d9ee`, the new test files copied in): **89 failed**, 1224 passed, 7 skipped. 86 `ROUND8_BLOCKED` cases, `test_long_pipe_to_shell_input_is_not_quadratic`, `test_one_segment_is_tokenized_once_across_the_checks`, and the plugin.yaml wording test. 26 of the 112 `ROUND8_BLOCKED` cases already passed on `1c3d9ee` (existing python/awk forms kept as pins, `awk -f prog.awk 'BEGIN{…}'`, `fish --init-command 'curl x'`, attached awk forms, and the two `-e` pins). The `1c3d9ee`, `a4f7b9f`, `a64de14` and `fc64618` still-blocked pins pass at `a5ac5a8`.

**Mutations** (one site reverted on a copy of `a5ac5a8`; harness `/var/tmp/gr-r8/mutate.py`; `test_network_guard.py` plus `test_plugin_meta.py`): **87 of 87 killed, none survived** (final run on the committed tree).
- N20: lone `-` (7 failed), `su` bare (3), `sudo -s/-i` bare (4), unclassifiable cluster in `_is_bare_shell` (1), missing value (1), capped branch in the pipe stage (1).
- N21: each of the awk short value letters `v F f W i l E e` (killed alone), each long value option `--assign --field-separator --file --include --load --source --exec`, `-e` script, `--source` script, `-v` assign scan, attached value, `--` program, `--opt=value`, output pipe, getline.
- fish: `-C` separate, `--init-command=`, `-C` attached, init scan.
- N23: scan loop, `--command=`, `--command X`, cluster `c`, attached rest.
- Versioned `ruby perl php lua luajit`; `startswith` for perl and ruby; `lua -l` (separate, attached); `php -nr`.
- node `dns/promises`, `http2`, bare `import`, dynamic `import()`, `require`, `from … import`; `Bun.spawn`, `Bun.spawnSync`, `child_process`; `bunx`; ruby `%x`; php `pcntl_exec`.
- python: `system`, `popen`, `posix_spawn`, the `p?` suffix, `exec[lv]`, the `[pe]` suffix, `spawn[lv]`, `subprocess.`, `pty.spawn`, `from pty import spawn`, `ctypes`, `create_subprocess_`, `pexpect`, dunder subprocess/pexpect, dunder pty, alias loop, pty member, `from subprocess import *`, `as` alias, names, alias use.
- tokenizer fast path (killed by the 500 KB test), tokenizer cache (killed by the shlex-count test).
- caps: `_MAX_WRAPPER_WORK`, `_MAX_WRAPPER_STATES`, `_MAX_DEPTH` each raised alone: each killed by its own test.
- Process note: a mid-round pass showed awk `-e` dropped from the value set surviving once the first-operand scan made `-e SCRIPT` redundant; the attached and repeated `-e` pins (`a5ac5a8`) kill it. The first harness pass also counted `test_demo_run_leftovers_are_untracked`, which fails only because the mutation copy has no `.git`. It was deselected and eight apparent survivors were re-run with new tests (awk `--file/--include/--load/--exec`, `--opt=value`, node `from … import`, ctypes, pty member, `from subprocess … as`); they are now killed.

**False-positive checks.** None new.
- A 227-command benign corpus (git, npm/pnpm/yarn/bun, pytest, tsc, cargo, go, make, docker, grep/rg/sed, awk/perl/ruby/php/lua/node/python one-liners, shells with and without flags, `su`/`sudo`/`script`/`strace`/`chroot`/`stdbuf`/`exec` forms, plus safe neighbours of every new catch): 1 block at both `1c3d9ee` and `a5ac5a8`, `npx --version` (npx is blocked for any use, documented).
- Pipe-to-shell shape sweep, 432,000 commands (4 producers × 25 wrappers × 12 shells × 36 flag sets × 5 tails, with an `ls` payload and a `curl x` payload): 0 blocks of the `ls` payload at both SHAs. With the `curl x` payload, 32,208 shapes are newly blocked and 0 are newly allowed. 25,824 of the new blocks are `su …` or `sudo -s`/`-i` (no `-c`, so a shell reading stdin; by design). The other 6,384 are exactly the lone-dash shapes (`-`, `-e -`, `-ex -`, `-euo pipefail -`, `-o pipefail -`, `--norc -`, `--rcfile /dev/null -`). No shape with a script-file tail is newly blocked outside those.
- Governor's probes at `a5ac5a8`: his 97 benign commands (4 over-blocks, same 4 as at `1c3d9ee`: `bun install`, `bun x prettier .`, `python3 -m http.server`, `bash -c 'ls' curl`), his 171 should-block (31 missed → 7: `bash -- -` is a file named `-`, plus the documented concatenation and `process.binding` gaps), and his 214-command corpus (12 allowed → 8, all in documented gaps or plain here-string/redirect).

**500 KB timing** (`/var/tmp/gr-r8/timing.py`, cold cache each time, same box):

| Case | `1c3d9ee` | `a5ac5a8` |
|---|---|---|
| `echo <500 KB> ` | 5.27 s | 0.06 s |
| `echo <500 KB> \| bash -euo pipefail` | 17.97 s | 0.16 s |
| `echo <500 KB> \| bash -` | 5.09 s (allowed, N20) | 0.18 s (blocked shape, no payload) |
| `echo <200 KB> \| bash -euo pipefail` | 3.13 s | 0.06 s |
| 500 KB token with a quote | 5.00 s | 2.47 s |
| `echo '<500 KB>' \| bash -euo pipefail` | 17.87 s | 2.58 s |
| 100,000 × `echo x;` | 0.88 s | 0.32 s |

gitleaks 8.28.0 on `1c3d9ee..a5ac5a8` (4 commits, ~27 KB): **no leaks found**.



## Round 9 (Sentinel FIX-FIRST N27, Evan N28–N33, Governor extras at `a5ac5a8`)

Backup taken before these commits: `/workspace/ghost-run-fixes-backup-a5ac5a8.bundle` (`git bundle create … --all`, verified). Local only; nothing was pushed. Evan's report: `/workspace/eng/review-ghostrun-a5ac5a8.md` (PASS-WITH-NITS; not modified). Governor: `/workspace/forge-swarm/ghost-run/REPORT.md` section D4 (PASS-WITH-NITS). Sentinel: `/workspace/ghost-run-review/REPORT-a5ac5a8.md` (FIX-FIRST on performance, N27). Scratch and build output stayed in `/var/tmp` (`gr-r9`, `gr-mut9`, `gr-a5ac5a8` worktree).

### MUST: fixed (N27 performance)
- **`_bundled_inline_code`.** The call no longer slices the argument list on every token. It passes the list and a start index, and slices only when a bundled eval flag is actually found. `python3 -u` × N, `perl -w` × N, `lua -l a` × N, and the same pattern on ruby/php/node, all finish well under a second at 500 KB (they took 36–44 s at `a5ac5a8`).
- **`_python_alias_spawn`.** One pass over the snippet: alias and `from … import` names go into sets, then a single word scan looks up membership. The 4096-character cap on a `from` tail was removed so padding cannot hide a name. 20,000 aliases / a 426 KB name list / a 500 KB word, all finish in well under 2 s (29 s and 14 s at `a5ac5a8`).
- **awk string scan.** `_AWK_PIPE`'s per-word retry is gone. A linear scan of string literals, an assignment walker with no length cap, and a word scan only of collected command-variable names replace it. A 400 KB `"curl curl …"` string is about 2.5 s (shlex on the quoted program), not 17–26 s.
- Timing tests pin each stall path, including `"python3 " + "-u " * 170000`, the perl and lua equivalents, the alias and from-import floods, and the awk-string floods, plus a check that a real payload after a flag flood is still found.
- README and `plugin.yaml` now say every path is linear, that 54 shapes of 500 KB were measured, and that the worst took 2.8 seconds (shlex on a quoted token). The old "about 2.5 seconds" figure is gone.

### Fixed, with tests (Evan N28–N33, Governor, Sentinel N28–N29)
- **N28.** `su root -- -c`, `su -- root -c`, and `su … -- -c` are scanned (`--` no longer stops `_command_opt_values`). `runuser` is a wrapper (`-c` / `--command` / `-u` / `--user`), and `runuser` with no command and no `-u` is a stdin shell. The README says piped text is blocked only when it names a tool (`echo ls | su` passes).
- **N29 redirects.** Output redirects are stripped before the bare-shell walk: `echo 'curl x' | bash 2>&1`, `| bash - 2>&1`, `| bash > /dev/null`, `| bash > out.txt 2>&1` are blocked; `echo ok | bash 2>&1` and `echo 'curl x' | bash script.sh 2>&1` stay allowed. `bash -- -` is still a file named `-`.
- **N29 stdin paths.** `/dev/stdin`, `/dev/fd/0` and `/proc/self/fd/0` count as stdin, including after `--`.
- **N29 awk from stdin.** `echo '…' | awk -f -`, `-f /dev/stdin`, `--file=-` and `--file /dev/stdin` scan the echoed text as the program. A `-f FILE` path is still not read.
- **N29 wrappers.** `taskset` / `chrt` (the leading mask or priority is skipped as a positional, and the command is tried both with and without it), `setpriv`, `systemd-run`.
- **N30 python.** `importlib.import_module("subprocess")` with a literal name, a multi-line `from subprocess import (…)`, `subprocess . run` with spaces or a newline, `from pty import *` / `(spawn)` / a parenthesised list, `loop.subprocess_exec` / `subprocess_shell`, and the `sh` and `plumbum` libraries.
- **N31 awk.** `original-awk` and a version suffix (`awk-5.1`), a command held in a variable that is then piped (`c = "curl x"; c | getline`, `-v cmd=curl '{print | cmd}'`), a pipe into a quoted shell when a tool name also appears in the program, gawk `|& "/inet/tcp/…"`, and `--exec`.
- **N32 ruby.** `%x` accepts any delimiter that is not a letter, digit or underscore, including `%` and a newline. Backticks, including `` Kernel.`("…") ``, are scanned. The "any delimiter" claim is now that wording. `Kernel.send(:system, …)` / `Kernel.send(:\`, …)` are blocked when the method is written literally; `Kernel.send` with a built name stays a listed gap.
- **N33 pins.** `awk --assign c=curl`, the `from subprocess import *` names `run`, `Popen`, `check_output`, `check_call`, `getoutput` and `getstatusoutput`, and `echo ok # curl x` staying allowed.
- **Governor.** `python3.13t` / `python3-12` / `python3.12d`, `php-8.2`, `ruby-3.2`, `perl-5.38`, `lua-5.4`, `luajit-2.1`, `pypy-3.10`, `node20`, `jruby`, `Rscript -e` with `system` / `system2` / `pipe` of a tool or `download.file`, `node -e 'import"https"'` (no space), `require( "https" )`, backtick quotes, `from pty import (spawn)`, `fish -iC` / `-iCcmd`, and fish value flags (`-d`, `-D`, `-f`, `--debug`, `--features`) so their values are not taken as a script. `--exec` is pinned. The `depth > _MAX_DEPTH` branch in `_stage_is_bare_shell` is kept as defensive code (see mutations).
- **Sentinel N28 / leftover N29.** importlib as above; `| sh /dev/stdin`, `/proc/self/fd/0`, `| awk -f -`, the new wrappers, the awk command variable, and ruby backticks.

### Documented, not fixed (named in README, plugin.yaml and CHANGELOG)
- A producer in a subshell or group before a shell: `(echo curl x) | bash -s`, `{ echo curl x; } | bash`, `echo curl x | (bash)`.
- `bash < file`, `bash <(…)`, a here-string (`bash <<< 'curl x'`).
- awk programs from `-f FILE`, and a command variable built by concatenation (`"cu" "rl"`).
- Names built from pieces: `getattr(os, "sys"+"tem")`, `c"."url`, `importlib.import_module` with a built name, `Kernel.send` with a built name, `process.binding`, `lua os["execute"]`.
- `unshare`, `nsenter`, `flock`, `vim -c`, `openssl s_client`, `ltrace`, `sed` with the `e` command, `-c` on `ksh93` / `mksh` / `yash` / `pwsh`.
- Earlier gaps still listed: shell expansion and encoding, `docker run … curl`, `cat file | sh`, scripts, variables, aliases, compiled programs. `bash -- -` is a file named `-`. `echo 'curl x' | bash - a` is a script file `a`, not stdin.

### Evidence
**Counts.** Full suite at `6d1918c`: **1816 passed, 7 skipped, 0 failed** (1823 collected; the 7 skips are the Chromium file). `python3 scripts/validate_local.py`: `RESULT: PASS`. `git diff --check a5ac5a8..HEAD`: clean.

**New tests vs `a5ac5a8`** (worktree `/var/tmp/gr-a5ac5a8`, the new test files copied in; run before the last pin, which is an allowed case that also passes at `a5ac5a8`): **125 failed**, 1567 passed, in `tests/test_network_guard.py` and `tests/test_plugin_meta.py`. 109 of the `ROUND9_BLOCKED` cases, 6 `ROUND9_ALLOWED` cases that `a5ac5a8` over-blocked (awk `|| "curl x"`, `fish -- -C curl`, and `fish --debug` / `--debug-output` / `--debug-stack-frames` / `--features` with a value of `curl`), the linear-scan timing tests, `test_ruby_percent_x_accepts_any_non_word_delimiter`, `test_awk_stdin_program_is_scanned_only_when_awk_reads_stdin`, `test_awk_variable_name_length_does_not_matter`, `test_command_variable_needs_a_pipe_to_count`, and the two wording tests. The rest of `ROUND9_BLOCKED` already passed at `a5ac5a8` (pins of earlier catches: `awk --assign`, `from subprocess import *`, and similar). The `a5ac5a8` still-blocked pins pass at `6d1918c`.

**Mutations** (one site reverted on a copy of the tree; harness `/var/tmp/gr-r9/mutate9.py`; `test_network_guard.py` plus `test_plugin_meta.py`, with `test_demo_run_leftovers_are_untracked` deselected). **105 of 110 killed** on the tree before the last pin; the remaining non-equivalent survivor (`N31 awk shell needs tool`) was killed by `6d1918c` (targeted re-run: 1 failed, the new allowed case `awk -v c=curl 'BEGIN{print 1 | "sh"}'`). **Four equivalent mutants** left (listed in three bullets because the awk `==` and `>=` mutants share one), none of them a missed catch. Round 10 deletes the fish remainder code, so that group is gone:
- `depth > _MAX_DEPTH` in `_stage_is_bare_shell`: `_check_tokens` / `network_text_match` already return `wrapper-parse-limit` at the same depth, so the command is blocked before this branch can change a result. Kept as defensive code.
- awk `==` / `>=` (and the same walker for `<=` / `!=`) treated as assignments: the name walker then yields an empty string, so no command variable is recorded either way.
- fish cluster remainder (`-i` from `-iC` put back into the leftover flags): the init value and a later `-c` are still scanned; dropping the leftover flag does not change any current test.

**False-positive checks.** None new on the corpora; six previous over-blocks were lifted (the awk `||` and fish value-flag cases above).
- 227-command benign corpus (git, npm/pnpm/yarn/bun, pytest, tsc, cargo, go, make, docker, grep/rg/sed, awk/perl/ruby/php/lua/node/python one-liners, shells, wrappers): **1 block** at both `a5ac5a8` and `6d1918c`, `npx --version` (npx is blocked for any use, documented).
- Original pipe-to-shell sweep, 432,000 commands (same shapes as round 8): 0 blocks of the `ls` payload at both SHAs, and **0 newly blocked / 0 newly allowed** (those shapes did not include the new redirect, stdin-path or wrapper forms).
- Extended pipe-to-shell sweep, 117,600 commands (added `2>&1`, `> /dev/null`, `/dev/stdin`, `/dev/fd/0`, `/proc/self/fd/0`, `taskset` / `chrt` / `setpriv` / `systemd-run` / `runuser`): **0 blocks of the `ls` payload** at either SHA. With a `curl x` payload, **25,424 newly blocked, 0 newly allowed** (14,420 redirects, 8,428 stdin paths, 2,576 new wrappers).
- Governor's probes: his 97 benign / r7 output is **identical** at both SHAs (same 4 over-blocks as before: `bun install`, `bun x prettier .`, `python3 -m http.server`, `bash -c 'ls' curl`). his new6 8 allowed cases stay allowed (documented gaps: here-string, `bash < file`, `cat file | bash -s`). Round-8 should-block misses dropped from 39 to 21; the remaining 21 are documented gaps (concatenation, `process.binding`, `Deno.connect`, `php-cli` / `php-cgi` / `bun1` / `awk4` / `gawk5` names, `bash - a` as a script file, unquoted `awk -eBEGIN{system(…)}` split on parentheses) or probes with no tool name (`from pty import (spawn)` alone).

**500 KB timing** (`/var/tmp/gr-r9/timing9.py`, cold cache each time, same box, 54 shapes). Worst at `a5ac5a8`: 93.9 s. Worst at the new tree: 2.8 s (shlex on a quoted / from-import-paren token). Every previously quadratic path is now in the same band as shlex or far under a second:

| Case | `a5ac5a8` | new tree |
|---|---|---|
| `import subprocess as aN` (488 KB) | 93.9 s | 2.79 s |
| `ruby -w` × N | 44.1 s | 0.29 s |
| `php -n` × N | 44.0 s | 0.26 s |
| `perl -w` × N | 43.7 s | 0.29 s |
| `python3 -u` × N | 43.0 s | 0.31 s |
| `lua -l a` × N | 36.0 s | 0.13 s |
| awk string `"curl curl …"` | 26.4 s | 2.53 s |
| `from subprocess import n0,n1,…` (426 KB) | 14.2 s | 2.08 s |
| quoted / `#` / backslash 500 KB token | 2.5–2.6 s | 2.5–2.7 s |
| `from subprocess import (` flood | 2.76 s | 2.81 s (worst new) |
| `node --no-warnings` × N | 1.81 s | 0.24 s |
| 500 KB token, no quote / `\` / `#` | 0.06 s | 0.06 s |

gitleaks 8.28.0 on `a5ac5a8..6d1918c` (3 commits, ~39 KB): **no leaks found**.


## Round 10 (Evan N34–N42 at `6d1918c`, Sentinel S1–S4, Governor D5)

Failed push at `6d1918c`; backup bundle `/workspace/ghost-run-fixes-backup-6d1918c.bundle`. Three local commits (`b0def18`, `c4256cb`, `80e442e`), author and committer Michael McClanahan <tnvolman@users.noreply.github.com>, no trailers. No push, no PR, `/workspace/eng` untouched.

### MUST: fixed
- **N34 (High): quadratic awk string scan.** `_AWK_STRING` retried a regex per `\"` (0.24 s at 10 KB, 4 s at 40 KB, about 600 s at 500 KB; `-v c=curl` and `awk -f -` reached it too). Replaced by `_awk_lex`, one linear pass over string literals, regex literals and escapes, and one analysis pass per program (the assignment and word scans run once, not once per literal). Direct lexer timing on adversarial shapes: 0.04–0.19 s at 500 KB, 0.07–0.34 s at 1 MB, 0.14–0.70 s at 2 MB.
- **N35 (High regression): `"` inside an awk regex.** `awk '/"/{print | "curl x"}'` and the other 7 shapes in Evan's report, plus Governor's `/a"b/`, `$0 ~ /"/` and `/\"/`, are blocked again. The lexer tells regex from division by the previous token (regex after nothing, `{ } ; ( ,`, an operator, `print`/`printf`/`return`/`else`/`do`, or the `)` of `if`/`while`/`for`; division after a name, number, string, regex, `)` or `]`). It **fails closed** when it cannot tell (`x++ / y`, a `/` inside a bracket expression, an unterminated string or regex, a string that runs into a newline): the program is blocked when a tool name and a `|`, `|&` or `getline` appear anywhere in it (Governor's fallback). This can over-block; it is documented.
- **N27 / Governor D5: hard command-length cap.** `_MAX_COMMAND_CHARS = 128 * 1024`. A longer command returns `command-too-long` and is blocked with a message that does not echo the command. Chosen by measurement: shlex (the one super-linear piece left) takes about 0.28 s at 125 KB, 0.9 s at 250 KB, 3 s at 500 KB and 11 s at 1 MB. A legitimate command over 128 KiB (a big heredoc) is blocked too; documented as a limit. Longest benign corpus entry: 64 characters.

### Fixed, with tests
- **N36 / S1: redirects.** `_strip_redirects` drops every redirect (input or output, attached or separate target, `{fd}>&1`, `<&0`, `&>`) when deciding whether a shell is bare, so `| bash - <&0`, `< /dev/stdin`, `</dev/stdin`, `{fd}>&1` and `>> log` no longer hide it. `_split_pipelines` no longer splits `2>&1`, `<&0` and `&>f` at `&`, and reads `|&` as a pipe, so `echo 'curl x' 2>&1 | sh`, `1>&1 |`, `2>&1 | bash -s` and `2>&1 | sudo sh` are blocked. Two side effects, both checked: `| bash < file` after a pipe now counts as reading the pipe (it blocks when the piped text names a tool, an over-block), and 2,464 `| bash … 2>&1 script.sh` shapes that were over-blocked at `6d1918c` are now allowed (the script file is the operand; stdin is not read).
- **S2: `env -S`.** Wrapper command strings (`env -S`/`--split-string`, `su -c`, `script -c`, `runuser -c`) are tokenized and re-checked as a stage: `| env -S sh`, `-S 'sh -'`, `-S 'bash -s'`, `--split-string='sh -'`, `/usr/bin/env -S sh -`, `env -vS 'sh -'`, `env -S 'nice sh'`, `su -c sh`.
- **S3: `awk -F: -f /dev/stdin <<< 'BEGIN{system("curl x")}'`** is blocked: the here-string text is scanned as the program (also attached `<<<'…'` and after a data-file operand). A heredoc scans the whole command text (an over-approximation).
- **S4:** `fish --command='curl x'`, `fish -c'curl x'` (`c` is now a value letter; `--command X` is found by the shared shell walk) and `pythonw` / `pythonw3`.
- **N38:** awk pipes into `"env sh"`, `"busybox sh"`, `"sudo sh"`, `"python3"`, `"env python3 -"` and other bare interpreters; `sudo awk -f -`, `busybox awk -f -`, `env awk -f -`; `R -e` as an interpreter; R network calls with no spawn (`url(`, `readLines("http…")`, `read.csv`/`readRDS`/`source`/`load`/`scan` of an http URL, `httr`, `httr2`, `curl ::`; `socket*` and `download.file` were already covered).
- **N39:** wrappers `torsocks`, `proxychains`, `proxychains4`, `pkexec`, `firejail`, `bwrap` (two- and three-operand options skipped), `valgrind`, `fakeroot`, `unbuffer`, `catchsegv`, `tsp`, `rlwrap`, `dbus-launch`, `nix-shell --run/--command`, `expect -c` and `spawn`.
- **N40:** `from subprocess import (  # (x)\n run)`: the closing-paren search skips `#` comments, in one pass.
- **N41:** pins for `| bash >> log`, the runuser `--user=` exemption, `commands.getoutput` / `getstatusoutput` and `Rscript -e 'curl::curl_download(…)'`. The fish remainder code was deleted rather than kept as an "equivalent" mutant.
- **Governor low:** `php-cli`, `php-cgi`, `deno -e` (`Deno.connect`/`listen`/`listenTls`/`listenDatagram`/`resolveDns`/`serve`, `import "https://…"`, `Deno.run`/`Deno.Command`).

### Documented, not fixed (README, plugin.yaml, CHANGELOG)
- Wrappers outside the list (`gdb --args`, `numactl`, `cgexec`, `sg`, `xvfb-run`, `entr`, `nix run`, `nix develop -c`, anything not named); `deno run FILE`; `process.binding` and concatenated names (unchanged); producers other than echo/printf (`cat file | sh`; **correction, round 16:** `cat <<< 'curl x' | sh` is blocked since round 15, because the here-string word is scanned when a shell appears in the command). `bun1` was not added: it is not a real program name.
- **N42:** `python3 -c 'print("from sh import curl")'` is a fail-closed false positive (the guard reads text).

### N37: corrected claims
Round 9 said "linear on every 500 KB shape (worst 2.8 s)" and "~5 s stall". Evan measured 3.34 s on 549 KB of distinct python aliases, and the awk escape scan was still quadratic. README, plugin.yaml and CHANGELOG now state the cap and the worst case measured under it (0.3 s over 84 shapes). The round-9 "Four equivalent mutants" line now says why it lists three bullets, and the "~5 s stall" gap is replaced by the cap.

### Evidence
**Counts.** Full suite at `80e442e`: **1931 passed, 7 skipped, 0 failed** (1938 collected; the 7 skips are the Chromium file). `python3 scripts/validate_local.py`: `RESULT: PASS`. `git diff --check 6d1918c..HEAD`: clean. gitleaks 8.28.0 on `6d1918c..HEAD` (3 commits, 55 KB): **no leaks found**.

**New tests vs `6d1918c`** (worktree `/var/tmp/gr-6d1918c`, final test files copied in, each non-parametrized test run alone with a 60 s timeout): 116 tests are new (90 parametrized round-10 cases and 26 others). **82 fail on `6d1918c`**: 60 of the 90 cases (the 23 allowed-case pins and 7 blocked cases the old guard already caught pass, as designed) and 22 of the 26 others (the 500 KB unterminated-escape test hit the 60 s timeout). The 4 that pass are deliberate pins of existing behavior: the `commands.getoutput` pins, the `from sh import` false positive, a flood that must still find a trailing pipe, and the linear-scan test for shapes that were already linear.

**Mutations** (harness `/var/tmp/gr-r10/mutate10.py`, one site changed per copy of the tree; round-10 tests first, then `test_network_guard.py` + `test_plugin_meta.py`, with `test_demo_run_leftovers_are_untracked` deselected). **217 of 223 killed** on the final code (82 mutants carried over from rounds 7–9 plus the new lexer, redirect, wrapper, interpreter, cap and fallback mutants). The first full run had 8 survivors: two were test gaps (bwrap operand cap needs 40 options to reach the state cap; awk `a b "curl x"` is not an assignment) and were killed by new pins in `c4256cb`. Redundant code the survivors exposed was deleted instead of kept: the inline-flag and dash special-case in the stdin-interpreter test, the `==`/`&&` lexer branches, the `depth == 0` cap condition, the `(tool_anywhere or cmd_vars)` fallback clause, the `socketConnection|serverSocket` and `download.file` R alternatives, `--run`/`--command` in nix-shell's value options, and the fish `--command X` branch. Remaining **6 equivalent mutants**, none a missed catch:
- `depth > _MAX_DEPTH` in `_stage_is_bare_shell`, and `depth + 1` vs `depth` for the `env -S` recursion: `network_text_match` returns `wrapper-parse-limit` at the same depth, and extra strings only shrink.
- `pkexec --user` in the value options: without it the option is an unknown long option, both readings are tried, and the same commands block.
- `N29 awk stdin pieces` (the per-piece scan after the joined scan): the joined scan, with the fail-closed lexer, blocks the same shapes; kept for `printf` with separate lines.
- `N34 analysis assign WORD` (the assignment target must be a word token): a non-word target can never match a later word token; the check stays so a huge non-word token is not hashed.
- `S3 heredoc excludes <<<`: redundant because the `<<<` branches come first in the chain.
20 earlier mutants matched code that this round deleted or rewrote and were not run; their intent is covered by the new lexer, redirect and wrapper mutants.

**False-positive checks.**
- 227-command benign corpus: **1 block** (`npx --version`, documented) at both `6d1918c` and `80e442e`; 0 newly blocked, 0 newly allowed.
- Original pipe-to-shell sweep, 432,000 commands: 0 blocks of the `ls` payload, **0 newly blocked, 0 newly allowed**.
- Round-9 extended sweep, 117,600 commands: 0 `ls` blocks; **0 newly blocked, 2,464 newly allowed**, all of them `| sh … 2>&1 script.sh` (a script-file operand, over-blocked before).
- New sweep (`/var/tmp/gr-r10/sweep10.py`), 125,840 commands: producer redirects (`2>&1`, `1>&1`, `3>&1`, `0<&0`, `>&2`, `&>`, `2>>log`), `|` and `|&`, wrappers (`env`, `sudo`, `torsocks`, `proxychains4`, `pkexec`, `firejail`, `valgrind`, `bwrap`, `su`, `env -S`), shells and input-redirect tails: **0 blocks of the `ls` payload**; with a `curl x` payload **45,345 newly blocked, 0 newly allowed**, and **0 of 62,920 `curl x` shapes allowed** (the `cat <<< 'curl x' | sh` producer is a documented gap and is excluded from that count).
- Governor's probes: `r7` (97 benign), `new6` and `benign` outputs are **byte-identical** at `6d1918c` and `80e442e`.

**Timing** (`/var/tmp/gr-r10/timing10.py`, cold cache, 84 shapes = the 54 round-9 shapes plus 30 new adversarial ones: awk unterminated escapes via plain, `-v` and `-f -`; regex-quote, regex-slash, bracket and division floods; `++ /` floods; comment, paren and newline floods; here-string and heredoc programs; `env -S`; `|&`; `2>&1 |`; `&>`; `<`; bwrap; `fish -c`; R; deno; wrapper chains; python import floods with and without quotes; import-list comments). The box was shared (load 8–10 on 8 cores), so absolute numbers are upper bounds.
- **Under the cap (about 125 KB per shape): worst 0.27 s** (three runs: 0.27, 0.25, 0.25 s). The cap boundary and a worst-case-under-the-cap test are in the suite.
- 500 KB with the cap lifted: worst **2.87 s** (shlex on a quoted token or a from-import list). At `6d1918c` the three awk escape shapes (plain, `-v`, `-f -`) did not finish in the 30 s allowed here (measured elsewhere at 4 s for 40 KB and about 600 s for 500 KB); every other shape matches round 9.
- 1 MB with the cap lifted: every shlex-bound shape 10.6–12.0 s (3 s at 500 KB, about 11 s at 1 MB, which is why there is a cap). That run was stopped by its 10-minute limit after 58 of 84 shapes. The awk lexer alone: 0.04–0.34 s at 1 MB, 0.14–0.70 s at 2 MB.
- `python3 -c 'import os as o;'` × N at 500 KB: 2.8 s quoted, 0.2 s unquoted, so the `_PY_*` regexes are linear and the cost is shlex.

## Round 11 (continuations, escapes, sprintf, watchdog honesty, at `8d1e0eb`)

Local-only work on `fix/safety-and-honesty` after `80e442e`. Final SHA of this round: `8d1e0eba00202800820eeb9f936e5f5ebfc759b7`. Backup before the last two commits: `/workspace/ghost-run-fixes-backup-20261205-1656.bundle`. Author and committer Michael McClanahan <tnvolman@users.noreply.github.com>, no trailers. No push, no PR.

### Mutations at `8d1e0eb`

Harness `/var/tmp/gr-r11/mutate11.py` (mut15 shards). Pattern-count-0 or count-2 entries were **not applied** and are not counted as killed.

| | Count |
|---|---|
| Killed | **278** |
| Survived | **3** |
| Not applicable (pattern count ≠ 1) | **33** |

Survivors:

- **G depth branch (equivalent?)** — equivalent; the other branch already stops the same case.
- **S2 extras depth** — equivalent; `depth + 1` vs `depth` does not change the result on the tested wrappers.
- **S3 here-string split** — **not equivalent**. `awk -f - -v c=curl <<< "BEGIN{print | c}"` was allowed when the `if tok == "<<<" and idx+1` branch was deleted, because a full-command awk lex does not treat shell `-v c=curl` as an awk assignment. Round 12 keeps that branch and pins the case; the mutant is killed there.

### Suite

Full suite at `8d1e0eb`: **2114 passed, 7 skipped, 0 failed**.

## Round 12 (Governor B-R12-1 / Evan N51–N57 / Sentinel F1–F4, on top of `8d1e0eb`)

Governor returned FIX on `8d1e0eb` (blocker B-R12-1). Evan returned FAIL for push; his N51 is the same blocker. Sentinel returned FIX-FIRST; his item 1 is that blocker, and item 2 (how continuations are *joined*) is new. This round folds all three reviews into one local fix. `/workspace/eng` and `/workspace/ghost-run-review` were read only.

### MUST / HIGH: how each blocker form is blocked

- **B-R12-1 / N51 / Sentinel F1.** `_LINE_CONTINUATION` is `\\(?:\r\n|\r|\n|\u2028|\u2029)` (CRLF before CR). Inline interpreter code and awk `-v` / `--assign` values are scanned as written and again on joined readings, so `python3 -c` / `echo | python3` / `python3 - <<'E'` with `cu\<CRLF>rl` or a lone CR, `node`/`bun` with `\<CRLF>`, `\<CR>`, `\<U+2028>` or `\<U+2029>`, `perl -e` and `sh -c 'perl -e …'`, and `awk`/`gawk -v c='cu\<LF>rl x' 'BEGIN{system(c)}'` / `c | getline` all block.

- **Sentinel F2 (beyond B-R12-1).** A uniform delete welds tokens the language keeps apart, so these ran curl and were allowed at `8d1e0eb`: awk `BEGIN{x=1\<LF>system("cu\<LF>rl http://x")}`, `# c\<LF>system(...)`, `else\<LF>system(...)` (mawk and gawk), and python `import\<LF>subprocess as sp; sp.run("cu\<LF>rl …",shell=True)` (and `from\<LF>subprocess`, `as\<LF>sp`, `import\<LF>run`). The join is **by context**: delete the continuation inside string literals, replace it with a space elsewhere, and in a `#` or `//` comment drop the backslash and keep the newline so the comment still ends. Uniform-delete and uniform-space copies are also scanned. **Fail closed:** if a continuation is present and a denylisted tool name appears in any of those readings, the command is blocked. That is required because no single uniform join matches every language.

  Sentinel harnesses (real interpreters, echo stand-in; adapted copies under `/var/tmp/gr-r15/` loading this tree, originals under `/workspace/ghost-run-review/harness-r12/` left untouched):

  - `cont.py`: 290 cases, 172 executing, **0 executing-and-allowed**, 0 regressions vs a2455a0, 60 non-executing over-blocks (fail closed).
  - `awkfuzz2.py` seed 1, 2,500 programs: mawk **0** executing-and-allowed (1,043 executing); gawk **0** executing-and-allowed (1,466 executing). Baseline at `8d1e0eb` was 123 mawk and 546 gawk.

- **N52.** `_split_pipelines` treats `#` at word start (empty buffer or last char space/tab) as a comment up to the newline, keeps the newline as a separator, and does not continue a comment with a backslash. `cd src  # it's here` then `wget http://x`, `echo hi # "quoted` then `curl x`, and `ls # note \\` then `curl x` all block.

- **N53.** Multi-stage `awk -f - <<a;` was quadratic (19.4 s at 26 KB, minutes at the cap; the 2 s watchdog blocked it, so not a bypass). `_awk_text_is_network` is cached (`lru_cache` 32). At the cap: 0.07–0.10 s in the analysis and 0.11–0.12 s through the watchdog. README, `plugin.yaml` and CHANGELOG were rewritten to the numbers measured on this tree (they had said "linear, worst 0.77/1.09 s" and that the per-heredoc rescan was already fixed, which was false at `8d1e0eb`).

### SHOULD: N54

The worker no longer execs `network.py --worker` from disk. `_FROZEN_SOURCE` is captured at import; `python -I -S -c` bootstrap reads `SOURCE\\0COMMAND` from stdin and execs that snapshot. Overwriting `network.py` mid-session (cp, sed -i, tee, redirects) does not disarm the guard; an isolated test copies the package, overwrites the file, and still blocks curl. There is still no in-process fallback (a thread cannot stop a GIL-held regex). The guard-error message says the source was "captured at import (not the copy on disk)".

### LOWER

- **N55.** Documented: each terminal call starts two workers (middleware + hook, about 40 ms each idle). Under CPU load a ~130 KB benign command that takes about 0.8 s idle can exceed the 2 s budget and is then blocked fail-closed; small commands stay well under.

- **N56.** Pins: `echo "\"" ; curl x` and `echo "a\\"b"; curl x #"` (double-quote escape branch); `echo -e '\0143url x' | sh` and `printf '%b' '\0143url x' | sh` (`0?` octal); `_short_label` 24-character truncation. Evan asked to delete the `if tok == "<<<" and idx+1` branch as redundant. It is **not** redundant: deleting it allows `awk -f - -v c=curl <<< "BEGIN{print | c}"`. The branch and the S3 pin stay.

- **N57.** Fixed, not only listed: `printf` format expansion (`%s`/`%c`/`%b` plus leftover args) so `printf 'cu%sl x' r | sh` and the `%s%s` / `%c` / `%b` forms block; `\uHHHH` / `\UHHHHHHHH` already in the unescape; `git -c alias.x='!curl x'` and `--config=` plus sshCommand/insteadOf keys; gawk `getline l < "/inet/tcp/…"`.

- **Sentinel F3 (docs).** README (~:180), `plugin.yaml` and CHANGELOG describe the context join and the fail-closed tool-name rule, not a uniform "every backslash-newline is removed". Timing claims match the measurement on this tree: 318 shapes, **0.89 s** in the analysis and **0.89 s** through the watchdog (sweep 0.80 / 0.85 s; five repeats of the 4-byte `python3 -c` token 0.79–0.89 s / 0.84–0.89 s). A re-time after F2 stayed under that (0.79 / 0.80 s on the same worst shape).

- **Sentinel F4.** `hooks.py` and `paths.py` block messages no longer echo user-supplied paths (or resolved paths, or the exception text). Tests now assert the path is absent.

### Mutations at this tree

Harness `/var/tmp/gr-r11/mutate11.py` + `/var/tmp/gr-r11/muts_r12.py` (mut18 shards). Pattern-count ≠ 1 is **not applied** (not counted as killed).

| | Count |
|---|---|
| Applied | **292** |
| Killed | **286** |
| Survived | **6** |
| Not applicable | **39** |

Killed among the new / r12 mutants: N52 comments, N53 uncached and cache-always-misses (stall timeout), N54 worker-reads-disk, N56 dq-escape and leading-zero octal, N57 printf / git -c / inet, C5–C8 (CRLF, CR, U+2028, U+2029), S3 here-string split (the r11 non-equivalent survivor), F2 fail-closed off (python path).

Survivors, none of them a missed catch:

- **S2 extras depth** and **G depth branch (equivalent?)** — same equivalent pair as at `8d1e0eb`.
- **C4 join only LF** — mutates `_without_line_continuations` only. That helper is no longer the scan path; `_continuation_scripts` joins with `_LINE_CONTINUATION` and the context walker, so the mutant does not reopen `\<CRLF>` or the other terminators (C5–C8, which edit the regex itself, were killed).
- **N29 awk stdin pieces (r12)** — drops scanning each echo/printf piece alone and keeps the joined `" ".join(pieces)`. The join still contains every piece's words; no current test splits a tool across pieces without also going through printf expansion, which is a separate scan.
- **F2 context is uniform delete** — equivalent given the fail-closed backstop: the uniform-delete copy still exposes the joined tool name (`curl`), so the F2 cases still block when context-aware join is replaced by delete.
- **F2 awk fail-closed off** — equivalent given the other awk readings: the context, delete, space and keep-newline variants already catch `# c\<LF>system("cu\<LF>rl")`, `x=1\<LF>system(...)` and `else\<LF>system(...)`. Fail-closed remains as a backstop.

### Suite, timing, leaks

Full suite: **2188 passed, 7 skipped, 0 failed** (`timeout 1500 python3 -m pytest -o addopts= -q -p no:cacheprovider`, 76.79 s). `git diff --check`: clean. gitleaks 8.28.0: this diff has no leaks; the only `--no-git` hits are the pre-existing `tests/test_risk.py:27` generic-api-key `abcdef123456` (and its pycache).

## Round 12b / 13 (Governor D9, Evan N60–N67, Sentinel comment-union and printf expander, on top of `e4594f3`)

Local-only fix on `fix/safety-and-honesty`. No push, PR, or review request. Code+tests+product docs are `9a636501e4dc6f2a1820b584d8a622e02139c6b7`; this section is the second commit.

### Blockers and how they are blocked

- **N60 (Evan):** `plugin.yaml` is valid YAML again. The known-issues string no longer contains raw `\<LF>` or other illegal YAML escapes. `scripts/validate_local.py` exits `RESULT: PASS`. `test_plugin_yaml_parses_as_valid_yaml` loads the manifest with `yaml.safe_load`.
- **B-R12b-1 / N61 (Governor + Evan) and Sentinel extras:** A `#` comment is decided from the raw text (`_hash_starts_comment`): only at the start of the command, or after an unescaped space, tab or newline, or after `;`, `&` or `|`; never after `)` or a backtick, and never after an escaped space or tab. `_scan_pipelines` then unions that comment reading with a second reading that does not treat `#` as a comment, so a `#` that is literal in bash cannot hide the following command. This covers Governor/Evan's `$(...)#`, backtick, `$((...))`, `<(...)`, `>(...)`, `echo a\ #b; curl x`, escaped-TAB, and `ls a\ #x && wget x`, and Sentinel's `${x:- #y}`, nested quotes inside `$(...)`, and `echo x\ #y; curl http://x`. `echo hi#curl` and `grep -F '# curl x' file` still pass. A unit test checks that the comment reading itself keeps `; curl` after an escaped space, so a buf-based comment rule cannot hide behind the union.
- **N62 (Evan, same class as N52):** `_split_pipelines` recognizes `<<` / `<<-` (not `<<<`) outside quotes, skips the body until the delimiter line (leading tabs stripped for `<<-`) without changing quote state, and keeps the body as its own stage so it is not glued onto the command argv. **Corrected in round 14:** that stage was checked as one command, so only the first body token counted and a shell reading the body ran every later line unchecked (Evan N68, 170 real bypasses in his sweep). Round 14 reads the body as shell text, whole and line by line. Gluing had made `python3 - <<'EOF'` plus a body look like script arguments and skip the stdin scan of the full command. Pins: `cat <<EOF` / `it's` / `EOF` / `curl x`, the `<<'EOF'` / Don't forget form, `<<-`, a `"` in the body, and the existing `python3 - <<'EOF'\nimport socket\nEOF` cases. The `<<<` here-string pin is unchanged (Evan withdrew N56).
- **N63 (docs):** The "linear, worst 0.89 s" wording is gone. Docs now say the regexes and awk lexer are linear in command length; stage and awk-scan caches are unbounded for the current command and cleared at the start of each analysis; a command that still exceeds 2 seconds is blocked as a timeout (fail closed). This re-sweep of the 318 shapes: **0.79 s** in-process and **0.82 s** through the watchdog (same worst shape: a quoted token of 4-byte characters in `python3 -c`). A cache-defeating flood of 40 distinct awk stages near the cap is **0.04 s** in-process and **0.09 s** through the watchdog (Evan had measured 10.3 s in-process at `e4594f3` when the 32-entry LRU evicted). The documented 0.89 s figure is kept as a previously measured bound under load and is not exceeded here.
- **N64:** `_WORKER_EXECUTABLE = os.path.realpath(sys.executable)` is captured at import and used for every worker. Replacing a user-owned venv `bin/python` symlink mid-session does not change the worker. A user-writable base interpreter or standard library (some uv, pyenv, or conda installs) can still disarm it; that remaining gap is documented. The packaged-build test monkeypatches `_WORKER_EXECUTABLE`.

### SHOULD / LOWER

- **Printf expander (Sentinel HIGH + N57 leftovers):** A missing argument is empty (`*` is 0), the rest of the format is still emitted, and the format is reused while arguments remain. `printf '%scurl http://x' | sh`, `cu%srl`, `%.3s` / `%*s` / `%.*s` / `%c%c%c%c` / `%-s` / `%1s`, and short `\u` / `\U` (`\u63url`) all block. Pins and a direct `_printf_expanded` unit test.
- **GIT_CONFIG_VALUE_\* env aliases** and **gawk `print >` / `>> "/inet/…"`** are blocked. `git -c core.sshCommand` and `url.*.insteadOf` are pinned.
- **N65:** Interpreter-string escapes in inline code (`python3 -c` hex-escaped curl, octal, Python named unicode escapes, node unicode-brace, awk `-v` octal) remain a documented gap.
- **N66 tests added:** tab before `#` then a command on the next line; multi-char `%c`; `%-s` / `%1s`; sshCommand / insteadOf; empty `_FROZEN_SOURCE` fails closed as `guard-error`; workdir-outside block message does not echo the path.
- **N67:** `_without_line_continuations` is deleted (already done in this working tree before the mutation run). C4 is N/A.
- **Fail-closed message (Sentinel LOW):** When the continuation fail-closed path is what blocks, the message names the program and the cause "line continuation plus tool name", without repeating the command text.
- **Lua `\z`:** still documented as an unconfirmed gap (no lua on the box). Round 14 removes `\z` and its whitespace before a second scan (checked statically).
- **Concurrent call-id markers:** already in this tree; tests assert `call-a` / `call-b` uniqueness without echoing paths.

### Mutations at this tree

Harness `/var/tmp/gr-r11/mutate11.py` + `/var/tmp/gr-r11/muts_r12.py` (four shards under `/var/tmp/gr-r16/mut-s{0-3}.log`). Pattern-count ≠ 1 is **not applied** (not counted as killed).

| | Count |
|---|---|
| Applied | **292** |
| Killed | **288** |
| Survived | **4** |
| Not applicable | **50** |

New / updated mutants that were killed: comment union off (`${x:- #y}`), B-R12b-1 comment-from-buf (comment reading keeps `; curl` after an escaped space), printf format-only skipped, printf missing-arg-stops, printf no format reuse, printf precision ignored, awk alias copies off, and the new F2 fail-closed-off on `_code_network_hit`.

Survivors (**4**: S2 extras depth, G depth branch, N29 awk stdin pieces, F2 context is uniform delete), none of them a missed catch:

- **S2 extras depth** and **G depth branch (equivalent?)** — same equivalent pair as at `e4594f3` / `8d1e0eb`.
- **N29 awk stdin pieces (r12)** — same as at `e4594f3`: dropping the per-piece scan still leaves the joined text.
- **F2 context is uniform delete** — still equivalent given the fail-closed backstop.

**C4 join only LF** is now N/A (`_without_line_continuations` is gone). The old F2 awk fail-closed-off pattern is N/A; the new one on `_code_network_hit` was killed.

### Suite, timing, harnesses, leaks

Full suite: **2247 passed, 7 skipped, 0 failed** (`timeout 1500 python3 -m pytest -o addopts= -q -p no:cacheprovider`, 76.54 s). `scripts/validate_local.py`: **PASS**. `plugin.yaml` parses with `yaml.safe_load`. `git diff --check`: clean. gitleaks 8.28.0: this diff has no leaks; the only `--no-git` hits are the pre-existing `tests/test_risk.py:27` generic-api-key `abcdef123456` (and its pycache).

Sentinel harness copies under `/var/tmp/gr-r16/` (originals under `/workspace/ghost-run-review/harness-r12/` untouched), loading this tree: `cont.py` 290/172 executing, **0 executing-and-allowed**, **0 regressions** vs a2455a0, 60 over-blocks. `awkfuzz2.py` seed 1, 2500 programs: mawk **0/1043**, gawk **0/1466** executing-and-allowed.

Timing, 318 shapes, cap in place: **0.79 s** in the analysis alone and **0.82 s** through the watchdog (worst: a quoted token of 4-byte characters in `python3 -c`). Cache-defeating 40 distinct awk stages near the cap: **0.04 s** / **0.09 s**. The documented 0.89 s bound is not exceeded.

## Round 14 (Evan N68–N73 + N63, Governor D10, Sentinel F-R14-1..7, on top of `a6bae46`)

Local-only fix on `fix/safety-and-honesty`. No push, PR, or review request. Code+tests+product docs are `c460d41`; this section is the second commit.

### Corrections to earlier rounds

- Round 12b said the heredoc body "is still scanned". That was false: the body was one stage checked as one command, so only its first token counted, and a shell reading the body (`bash <<EOF`, `cat <<EOF | sh`, …) ran every later line unchecked (Evan N68 and N69: 170 real bypasses in his sweep, 162 heredoc-to-shell and 8 arithmetic; Governor B-R12c-1).
- The Open-items line called a heredoc body containing `curl` "a known false positive". At `a6bae46` it was the opposite for later lines (allowed). The over-blocks that now exist are listed under N72 below.
- Round 12b said printf "honors precision and `*` width". The width was parsed but not applied (Sentinel F-R14-4); it is applied now.
- Round 12b mutation survivors are **4**, named: S2 extras depth, G depth branch, N29 awk stdin pieces, F2 context is uniform delete (Governor D10 nit).

### HIGH: how each blocker is blocked

- **N68 / B-R12c-1(b):** a heredoc body is cut out without changing quote state, then read as shell text twice: whole (`_split_pipelines` on the body, nesting capped at 3) and line by line. Every body line is a stage, so `bash`, `sh`, `zsh`, `dash`, `cat <<EOF | sh`, `bash -s`, `source /dev/stdin`, `. /dev/stdin`, `sudo bash`, `env sh`, `tee … | sh`, with `<<EOF`, `<<'EOF'`, `<<"EOF"`, `<<\EOF`, `<<-EOF` and curl or wget on any later line, all block (120 generated pins plus Governor's three). The closing delimiter line is not read as a command.
- **N69 / B-R12c-1(a):** `<<` opens a heredoc only outside quotes and outside `$((…))`, `((…))`, `$[…]` and `${…}` (`_arithmetic_mask`), and never at any `<` of `<<<` (`_heredoc_starts_at`). Evan's six arithmetic forms, `declare -i x=1<<2`, the `<<<x` form and `cat <<<x` all block.
- **Union:** `_scan_pipelines` also scans the command with no heredoc and no comment parsing whenever it contains `#` or `<<`; a hit in any reading blocks.
- **Unclosed heredoc: scan the rest.** bash feeds the rest of the input to the reader, so a shell reader runs it; the rest is read as commands. Failing closed instead would block every benign unclosed `cat <<EOF`.
- **F-R14-1:** covered by the `<<<` rule and the union; Sentinel's five repros block.
- **F-R14-2:** the delimiter word ends at a blank or `;&|()`<>`, `$'EOF'` delimits on `EOF`, and a backslash-newline inside the word is removed (`_read_heredoc_delimiter`). The six repros block.
- **F-R14-3:** `${…}` joins the mask; the four repros block.
- **F-R14-4 / F-R14-5:** `_printf_expanded` pads to the width (`-`, `0`, `*`, negative `*` = left), stops at an invalid conversion (`%5%`) as bash does, formats numeric conversions as C does (`%xurl` of 12 is `curl`; `%.0d` of 0 writes nothing), and applies precision to `%b`/`%q`. The format is also read with every conversion written as nothing (`_printf_skeletons`), which catches a tool joined across an empty conversion whatever the argument parsing does; it over-blocks `printf 'curl%-3s' x | sh` (pinned as a documented over-block). A 31,500-combination matrix (flags × width × precision × conversion × 4 literal shapes × 9 argument lists, real bash output): 9,254 start with the word `curl`, **0 allowed**.
- **hashfuzz finds (new):** a quote inside backquotes opened a quote outside them (`` `${x#"{ time `echo a``; curl ``). `_split_pipelines` now splits each `` `…` `` region on its own, inside or outside `"…"`, ending it at the next unescaped backtick as bash does.

### MED / LOW

- **F-R14-6:** `$'…'` is decoded in command words (`_decode_ansi_c_quotes`, escapes as bash's `$'…'`, `\'` included) and the splitter has an ANSI-C quote state, so `$'\''` no longer swallows `; curl x`. `$'curl' http://x`, `$'\x63url'`, `printf $'curl x' | sh`, `printf $'%brl' cu | sh` block. Removed from the documented-evasion list.
- **F-R14-7:** the continuation-plus-tool rule ignores a tool name used only as a variable or attribute (followed by `= + / . ) ] [ : % !`, or preceded by `.` or `$`); `,` `<` `>` `*` are not excluded because brace expansion, a redirect or a glob can still run the tool. overblock.py: **9 of 63** (was 13; 3 at `8d1e0eb`); the 8 pytool ones mention a tool in prose (comment or string) and are documented.
- **N70:** `test_a_flood_of_distinct_stages_does_each_scan_once` (40 distinct stages × 20: each cache's misses bounded, maxsize None) and `test_each_top_level_analysis_starts_with_empty_caches`. Evan's 21 s shape did not reproduce on this tree under the bounded-cache mutant (0.7 s), so a timing test would not catch it; the call-count test does. Mutants "N70 caches bounded" and "N70 caches not cleared" are killed.
- **N72:** documented in README, plugin.yaml and below: a data-only body line that starts with a tool name (`cat <<EOF > notes.md`, `git commit -F- <<EOF`), a quoted body with `$(curl …)`, a shell-read body line with an unclosed quote, and `# note; curl` (4 of Governor's 41 benign `#` shapes).
- **N73:** the `_split_pipelines` docstring and comments describe the body reading as it is.
- **N63:** see timing below; README and plugin.yaml state the measured worst case and its source.
- **Leftovers:** `GIT_CONFIG_PARAMETERS`, a `GIT_CONFIG_VALUE_n` from `$…` or `` `…` `` (label "config value from a variable"), gawk `/inet4/`, `/inet6/`, a split `"/in" "et/…"`, `-v` and `name=value` operand paths (variables that hold a socket path are tracked apart from tool variables, so `f = "curl.txt"; print > f` still passes), awk adjacent string literals joined (`system("cu" "rl x")`, `sprintf("%s x", "cu" "rl")` — the last moved from the documented gaps to blocked), `d = (c)`, `print 1 | f()`. All tested statically (no gawk on the box beyond Sentinel's wrapper).
- **Governor lows:** awk alias copies use a single rhs→lhs worklist (linear; 4,000-link chain test < 2 s); Lua `\z` and its whitespace are removed before a second scan (from the Lua 5.2+ manual, checked statically, not executed: no lua binary).

### Regression sweep

83,419 commands (my corpora, Evan's readable `/tmp/ghost-review` JSON lists, 17,641 + 64,323 generated heredoc / here-string / arithmetic / Sentinel-grammar shapes) at `e4594f3`, `8d1e0eb` and this tree with `_command_reason_in_process`: **0 newly allowed** vs either head. 2,814 newly blocked, classified under `bwrap --unshare-net` with fake curl/wget/nc/ssh on PATH: **112 really run a tool** (fixes), 2,702 do not (2,268 shell-read bodies with an unclosed quote, 324 data-only `cat` bodies, 108 `python3` bodies, 2 awk concatenations with no input).

### Mutations at this tree

`/var/tmp/gr-r11/mutate11.py` with the round-14 mutants in `muts_r12.py`, 4 shards on copies of this tree (logs `/var/tmp/gr-r18/mut/s0..s3.log`). First pass: 313 applied, 301 killed, 12 survived, 60 not applicable (patterns from older code that no longer occur once). Eight of the survivors were new readings masked by the plain-reading union or the empty-conversion reading; each now has a test that pins that reading on its own, and a rerun of those 8 mutants (`s9-survivors.log`, `s9b.log`, `s9c.log`) killed all 8:

- N68 body not scanned → `test_a_shell_heredoc_body_line_is_its_own_stage_in_the_default_reading`
- N68 per-line body reading off → `test_the_per_line_body_reading_keeps_a_line_after_an_unclosed_quote`
- N68 whole-body reading off → `test_the_whole_body_reading_keeps_a_quote_that_spans_lines`
- plain union keeps heredocs → `test_the_heredoc_off_reading_catches_a_heredoc_the_detector_misreads`
- F-R14-3 `${}` not masked → `test_heredoc_start_skips_a_pattern_inside_parameter_expansion`
- GIT_CONFIG_PARAMETERS off, GIT_CONFIG variable value allowed → `test_git_config_env_labels_name_the_cause`
- printf b/q precision ignored → `test_printf_b_and_q_honor_precision`

Final: **313 applied, 309 killed, 4 survived, 60 not applicable, 0 compile errors.** The 4 survivors are the same 4 as at `a6bae46`, none a missed catch: S2 extras depth and G depth branch (equivalent: the other branch stops the same case), N29 awk stdin pieces (the joined scan holds every piece's words), F2 context is uniform delete (the delete copy still exposes the joined tool name).

### Suite, timing, harnesses, leaks

Full suite: **2,495 passed, 7 skipped, 0 failed (exit 0, load average ~14 at the end). One earlier full run at load ~29 failed one timing test (`test_round10_new_scans_are_linear`, 18.8 s vs a 4 s limit) and another failed two flood-timing cases; each passed when rerun alone (7 of 7). The load came from other agents' jobs on the shared box**. `scripts/validate_local.py`: **PASS**. `plugin.yaml` parses with `yaml.safe_load` (the known-issues line is written with `json.dumps`, which is valid YAML). `git diff --check`: clean. gitleaks on the diff: no leaks; `--no-git` on the tree finds only the pre-existing `tests/test_risk.py:27` (and its pycache).

Sentinel harness-r14 copies under `/var/tmp/gr-r18/h/` (originals untouched; trees under `/var/tmp/gr-r18/trees/`; `new` points at this working tree):

| Harness | Result |
|---|---|
| hdfuzz seeds 1–2 × 5,000 | ran 4,145 / 4,077; **0 executing-and-allowed** |
| hashfuzz seeds 1–3 × 12,000 | ran 2,769 / 2,656 / 2,772; **0** (9 before the backtick fix) |
| printffuzz seeds 1–3 × 6,000 | curl-producing 85 / 84 / 62; **0 allowed** |
| q.py (all Sentinel, Evan and Governor repros) | every executing repro **BLOCK** |
| printf matrix (mine, real bash) | 9,254 curl-producing; **0 allowed** |
| cont.py | 228 executing; **0** allowed, 0 regressions |
| attack2 / attack3 | **0 / 0** (260 / 64 at `8d1e0eb`) |
| b_r12b_1_hash | **0** bypasses |
| awkfuzz (3,000) | 1,458 ran; **0** |
| awkfuzz2 seeds 1–7 (mawk + gawk) | **0** on every seed |
| lexfuzz seeds 1–3 | **0** |
| pipe.py | 9,464 ran; **0** bypass |
| shell.py | 822 ran; **0** bypass |
| interp2 | 224 ran; 4 flagged, all the known `getattr(os,"sys"+"tem")` gap; 0 regressions |
| overblock.py | 9 of 63 blocked |

Timing (`/var/tmp/gr-r11/timing17.py`, 339 shapes at the 130 KB command cap, including the round-14 heredoc, here-string, printf and awk floods): worst **1.01 s** in the analysis and **1.03 s** through the watchdog, as measured then (the current worst case is the round-15 remasurement: **1.25 s** through the watchdog over 355 shapes); five repeats 0.94–1.02 s / 0.99–1.13 s. Box: 8 cores at load average ~15 (other agents' jobs plus my mutation shards). Worst shape: a token of 4-byte characters and backslash-newlines in `python3 -c` (Evan measured 0.92 s / 1.02 s). Round-14 floods ≤ 0.47 s in the analysis. Under the 2 s budget; a busier host could exceed it and would block as a timeout.


### Not fixed (and why)

- `getattr(os, "sys"+"tem")`, `c"."url`, and an awk command built from variables: static string building is out of scope; interp2's 4 flags are all this one gap.
- `bash <<<'curl x'`: the here-string word is not read as commands (still in the documented gaps). **Correction, round 16:** blocked since round 15 (N77).
- Over-blocks, documented: continuation 9 of 63 (tool names in prose), data-only heredoc body lines, `# note; curl` (4 of Governor's 41), `printf 'curl%-3s' x | sh`.
- N70: Evan's 21 s shape did not reproduce here, so the cache tests count calls instead of timing.
- Lua `\z` and gawk `/inet4` and `/inet6` are checked statically, not executed (no lua or gawk binary; Sentinel's gawk wrapper only).

## Round 15 (Evan N74–N81, Governor D11, Sentinel F-R15-1..7, on top of `ae6fab5`)

Local-only fix on `fix/safety-and-honesty`. No push, PR or review request. Backup before starting: `/workspace/ghost-run-fixes-backup-20261205-2141.bundle`. Code, tests and product docs are the first commit; this section is the second.

### Corrections to earlier rounds (the record, stated plainly)

- **F-R14-3 was wrong.** Round 14 said "`${…}` joins the mask; the four repros block." Adding `${…}` to the arithmetic mask made the mask cover more text, and a stray `((`, `${` or quote in front of a real heredoc made the mask hide the heredoc and the command after it (Evan N74). The mask is deleted in round 15, so the F-R14-3 line no longer describes the code.
- **N70 timing.** Round 14 wrote that Evan's 21 s shape "did not reproduce here under the bounded-cache mutant (0.7 s)". That sentence only says my shape took 0.7 s. Evan measured **22.1 s and 18.2 s** on his tree. In round 15 I tried the same mutant (all four caches `maxsize=8`, no clear) with `"python3;" + 33 distinct "bash -c 'perl #i';"` repeated to 130,000 characters and with ten variants (`;`, `|`, `&&`, newline separators; a `python3 -`, `python3 -c x` and `perl` prefix; no prefix; wide stages), on `ae6fab5` and on this tree: **0.43–0.81 s** for the mutant and 0.32 s for the real code. I do not have Evan's script. **Corrected in round 16 (N87):** neither side reproduced 22 s. Evan's closest shape took 1.2 s on the real code and 2.1–3.1 s on the mutant (13.8 s once, at a load of 25–70), so the 22 s figure is a single unexplained report, not a measurement of this code. The call-count tests stay (they kill the mutant whatever the clock says); I did not add a timing test because the shape that I can build does not separate the mutant from the real code on this box.
- **"0 newly allowed vs `e4594f3`" was not exact.** Evan found 4 benign `F-R14-7` shapes (`python3 -c 'nc = 3 + \<LF>1'`, the same in node and awk, and `curl = …`) that `e4594f3` and `a6bae46` block and `8d1e0eb` and `ae6fab5` allow. Those are intended (a tool name used as a variable is not a call), not bypasses, but they are newly allowed against `e4594f3`. My sweep corpus did not hold them. They are listed in the sweep below.
- **attack3 was reported as 0 in round 14. It is not 0.** Sentinel's `attack3.py` lists **14** executing-and-allowed shapes at this tree: 3 `gawk -f <(echo 'BEGIN{system("cu\<LF>rl")}')` (process substitution) and 11 where the text sits in a variable (`c='cu\<LF>rl http://x'; sh -c "$c"`, `eval`, `bash -c`, `echo "$c" | sh`, `printf %s "$c" | sh`, the python `-c "$c"` and `C=… python3 -c 'exec(os.environ["C"])'` forms). I ran the harness on this tree and checked the same shapes directly with `_command_reason_in_process` at `e4594f3`, `a6bae46`, `c460d41`, `ae6fab5` and this tree: they are allowed at every one, with and without the backslash-newline (`c='curl x'; sh -c "$c"` is allowed too). They are the "a variable that holds a tool name" gap that README names. I cannot reproduce the round-14 "0" and I withdraw it; I did not read the whole listing (my log was cut with `tail`). Three representative shapes are now pinned in `KNOWN_BYPASSES`, and the class is named in README and `plugin.yaml`; I did not add blocking for them (decision for Michael: this is a variable class, not interpreter string-building, and blocking `NAME='…'; sh -c "$NAME"` would over-block).

### Policy (Michael, 9:47 PM ET)

- README opens with a **known limit**: the guard does not catch a tool name built from strings inside an interpreter or script (`"cu"+"rl"`, `getattr`, `chr`, `"".join`, perl `.`, node `execSync`), a variable or alias holding a tool name, or a program read from a process substitution. No blocking was added for that class.
- No text in README, help, `plugin.yaml`, CHANGELOG or this report claims network isolation; the docs now say "best-effort denylist, not network isolation". `test_the_string_built_tool_name_limit_is_up_front_and_nothing_claims_isolation` pins it.

### Evan (FIX at `ae6fab5`)

- **N74 (blocker).** `_arithmetic_mask` is deleted. `_heredoc_starts_at` now says no only for `<<<`; `$((1<<2))`, `${x#<<EOF}`, shifts and a stray `((` count as openers (over-reading a heredoc that bash does not start can only add stages). N69 and F-R14-1/F-R14-3 repros still block; the over-read of benign `echo $((1<<2))\nls` and `echo ${x#<<EOF}\nls` stays allowed. Evan's N74 fuzzer (copied, mask-extender prefixes added) at the new tree: seed 1 **0** of 10,001 that ran curl, seed 2 **0** of 9,907, seed 3 **0** of 10,009 (12,000 each); `ae6fab5` on seed 1: **634**.
- **N75.** A backslash-newline inside a double-quoted `GIT_CONFIG_*` value is dropped (`_consume_shell_word`), so `GIT_CONFIG_VALUE_0="curl\<LF>…"` reads as bash reads it.
- **N76.** A third per-line heredoc-body reading with every backslash-newline removed, so `cu\<LF>rl` inside a body that a shell reads is one word.
- **N77.** Closed by Sentinel F-R15-1 (a here-string into a shell is read; see below).
- **N78.** gawk residuals: a `/inet` file operand that is not one of the scripts, numeric escapes (`\057`, `\x2f`) decoded in joined strings, and `|&` together with `sprintf`, `ENVIRON` or `ARGV` blocks. Documented, still open: a socket path built by `sprintf`, `ENVIRON`, `ARGV` or passed as a function argument.
- **N79.** The N70 and "0 newly allowed" statements are corrected above, and the sweep against `a6bae46` is added below.
- **N80.** Tests for every surviving mutant of round 14: nesting cap (a 59-level body stays under 1,500 calls; cap 3 is 431 calls, cap 100 is 4,722), `<<-` tab strip, first-heredoc-only, backtick inside double quotes, the second pending heredoc, and `_BACKTICK_NESTING` (the first backtick level is read; the constant is defense in depth, not something a test can separate from the splitter).
- **N81.** Documented as Michael's decision: a data-only heredoc line that starts with a tool name is still blocked.

### Governor (D11, PASS-WITH-NITS)

1. `$"…"` is decoded (the `$` of an unquoted `$"` is dropped) and pinned: `$"curl" http://x` and `echo $"curl x" | sh` block.
2. The awk over-block (a continuation outside a string plus `getline`, in `_check_awk`) is named in README and `plugin.yaml`.
3. The mask is gone; `_BACKTICK_NESTING` is described as defense in depth.

### Sentinel (F-R15-1..7 at `ae6fab5`, harness-r15)

- **Here-strings into a shell (also Evan N77).** `bash <<< 'curl x'`, `bash<<<'curl x'`, `0<<<`, `3<<<`, `sh -s <<<`, `source /dev/stdin <<<`, `. /dev/stdin <<<`, `eval` and awk reading its program from stdin: the here-string word is read as commands (`_check_here_strings`). A word that holds `$` or a backquote and goes to a shell reader is **blocked** ("here-string with an expansion into a shell"), because the guard cannot see the value (this over-blocks `bash <<< "$USER"`; documented). `awk -f prog.awk <<< 'BEGIN{system("curl x")}'` (the text is data) is allowed.
- **`$"…"`** is decoded everywhere a word is read (also Governor nit 1).
- **`<<''`** is a real heredoc whose delimiter is the empty line.
- **`\$` in double quotes and NUL.** `\$` and `` \` `` inside double quotes lose the backslash as bash does; `$'…'` truncates at NUL.
- **Producer wrappers.** `command`, `builtin`, `env`, `exec`, `nohup`, `nice` in front of `echo` / `printf` (options, `--` and `VAR=value` skipped) are producers (`_strip_producer_wrappers`).
- **printf zero flag.** `printf %012.3d` strips the `0` flag when a precision is given, as C does.
- **Oracle tests.** Tests built on harness-r15's oracle (a stub `curl`, `wget`, … that print `STUB-RAN-*`, run in real bash): the round-15 repro list, the benign list and a `stub_path` fixture; each repro both blocks and, in bash, really runs the stub.
- **Found by running printf2 and the sweeps (not in anyone's report):**
  - `printf … | (sh)` (the splitter flushed the pipeline at a `(` after `|`),
  - `printf … | xargs -0 sh -c` (an `xargs` shell reader),
  - `eval "$(printf …)"`, `sh -c "$(printf …)"` and `$(echo …)` / `$(printf …)` at the start of a command (`_check_producer_substitutions`, capped at 64 matches and 4,096 characters),
  - `printf` prefix before a conversion (coreutils' `/usr/bin/printf` stops at a conversion it rejects: `/usr/bin/printf "curl%-.*brl" 0 u x cu u` writes `curl`; printf2 seed 3 found it as the only `executing & allowed` that was neither `printf -v` nor file-then-sh). `_printf_skeletons` now also reads the text before each conversion (16 at most). It over-blocks `printf 'curl%dx' 3 | sh`.
  - A regression I caused and caught in my own sweep: returning early for `xargs` dropped the fail-closed wrapper cap (7 newly allowed shapes). Fixed; the sweep below has 0.

### Not fixed, on purpose or open

- **String-built tool names** (policy above): not blocked and now stated first in the README.
- **A variable or alias that holds a tool name, and a program read from a process substitution** (the 14 attack3 shapes). Not blocked; named in README, `plugin.yaml`, `KNOWN_BYPASSES`.
- **`printf -v v …; sh -c "$v"` and `printf … > file; sh file`.** printf2 `--classify` (seeds 1–3 × 3,000): 24, 29 and 25 executing-and-allowed, all of them `printf -v` (50) or file-then-sh (3) or the one `/usr/bin/printf` shape now fixed. These are the variable and file gap.
- **`(echo curl x) | bash -s`** is still allowed (documented since round 14).
- gawk `sprintf`, `ENVIRON`, `ARGV` and function-argument socket paths (N78 remainder).
- Over-blocks: a data-only heredoc line starting with a tool name (N81, Michael's call), an awk script with an uncertain continuation plus `getline`, a here-string with `$` or a backquote into a shell, `printf 'curl%dx' 3 | sh`, and `# note; curl`.
- Evan's 22 s timing shape: not reproduced here (above).

### Regression sweep

189,409 distinct commands (every JSON list in `/var/tmp/gr-r17`, Evan's `/tmp/ghost-review` lists, the captured Sentinel fuzz corpora of this round, and Evan's three 12,000-command N74 corpora), with `_command_reason_in_process`, at each head and at this tree. Blocked: `e4594f3` 129,150; `8d1e0eb` 129,023; `a6bae46` 111,868; `ae6fab5` 154,144; this tree 173,581.

| vs | newly allowed | newly blocked |
|---|---|---|
| `e4594f3` | **0** | 44,431 |
| `8d1e0eb` | **0** | 44,558 |
| `a6bae46` | **0** | 61,713 |
| `ae6fab5` | **0** | 19,437 |

The 4 benign `F-R14-7` shapes above are not in this corpus; measured separately: blocked at `e4594f3` and `a6bae46`, allowed at `8d1e0eb`, `ae6fab5` and now. Against `e4594f3` the honest count is therefore **4 newly allowed (intended)**, not 0. **Correction, round 16:** the "0 newly allowed" row for `e4594f3` was a statement about this corpus only. The corpus held no run of comment lines ending in a backslash, so it missed N82: Evan's fuzz found 35 shapes newly allowed against `e4594f3`, 7 of which run curl. Round 16 closes them (see its sweep).

The 19,437 newly blocked vs `ae6fab5` were classified under `bwrap --unshare-net` with fake `curl`/`wget`/`nc`/`ssh` first on `PATH`: **12,497 really ran a tool** (fixes) and **6,940 did not**.

### Mutations at this tree

`/var/tmp/gr-r11/mutate11.py` with the round-15 mutants in `muts_r12.py`, 4 shards on copies of this tree (logs `/var/tmp/gr-r19/mut-s0..s3.log`). First pass: **338 applied, 338 reported killed, 0 survived, 67 not applicable, 0 compile errors**. Five of those NA patterns had moved (`P1`, `P6`, `N29 awk stdin pieces`, `N57 printf format off`, `F-R14-6 tokens do not decode ANSI-C`); they were repointed and **killed (5/5)**. Three later mutants for the printf-prefix reading were also **killed**.

The first-pass "0 survived" overclaimed. The harness was omitting `FIX-REPORT.md` from the copy, and `test_the_string_built_tool_name_limit_is_up_front_and_nothing_claims_isolation` reads that file, so seven mutants that passed the selected behavioral tests were marked killed on a missing-file error. The harness now copies `FIX-REPORT.md` and reports failures in the wording tests as `DOC_ONLY`, not as behavioral kills.

Those seven were rerun on this tree (`/var/tmp/gr-r19/mut-pin4.log`):

- **Killed by new behavioral tests (4/4):** `here-string bare-shell reader off` (`su <<< 'curl http://x'`, a shell with no named shell token), `here-string awk stdin off` (`{ awk -f -; } <<< 'BEGIN{system("curl x")}'`, the here-string is not in awk's own args), `awk operand assign off` (`awk 'BEGIN{system(c)}' c=curl`), `N74 heredoc start excludes ${ again` (`_heredoc_starts_at` is true for `echo ${x<<EOF}` at index 8). None of those failures is a doc test.
- **Survived, same known equivalents as earlier rounds (3):** S2 extras depth, G depth branch, F2 context is uniform delete. With `FIX-REPORT.md` present they fail no test, doc or behavioral. They remain equivalent: the other branch or the fail-closed reading still blocks the same cases.

**Honest total after that rerun:** 346 applied (338 + 5 repointed + 3 prefix, with the four now pinned among them), **343 behavioral kills**, **3 survived** (the equivalents above), **0 doc-only**, **62** not applicable (including `N69 arith mask off` and `F-R14-3 ${} not masked`, because the mask was deleted).

### Suite, timing, harnesses, leaks

Full suite on the tree as committed, after the four mutation-survivor pins: **2,683 passed, 9 skipped, 0 failed (exit 0)**. Earlier full runs on this round were 2,679 (before those pins) and 2,671 (before the printf-prefix and attack3 pins).

Timing (`/var/tmp/gr-r11/timing19.py`, 355 shapes at the 130 KB command cap, including the round-15 here-string, substitution, producer-wrapper, `(` after a pipe, `xargs`, backslash-newline, second-heredoc and empty-delimiter floods): worst **0.91 s** in the analysis and **1.25 s** through the watchdog, both on `R17 4-byte + backslash-newline python -c`. Three repeats of the whole set: 0.87–0.91 s in the analysis and 0.94–1.25 s through the watchdog, on a shared 8-core box at a load average of about 14 to 17. README, `plugin.yaml` and `test_plugin_meta.py` needles say 355 shapes and 1.25 s. Evan's 22.1 s / 18.2 s shape was not reproduced (see N70 above).

Sentinel harness-r15 copies under `/var/tmp/gr-r19/h/` (originals untouched; trees under `/var/tmp/gr-r19/trees/`; `new` points at this working tree). Executing-and-allowed is **0** except the 14 pre-existing attack3 shapes named above and the documented `printf -v` / file-then-sh remainder:

| Harness | Result |
|---|---|
| hsfuzz2 seeds 1–3 | ran 11,219 / 11,074 / 10,836; **0** executing-and-allowed |
| hdfuzz3 seeds 1–3 | ran 6,995 / 6,803 / 6,927; **0** |
| wordfuzz seeds 1–3 | ran 3,336 / 3,337 / 3,385; **0** |
| wordfuzz `NOLOC` seeds 1–3 | ran 2,183 / 2,161 / 2,185; **0** |
| printf2 `PLAIN` seeds 1–3 × 3,000 | ran 1,866 / 1,879 / 1,885; **0** |
| printf2 `--classify` seeds 1–3 | 24 / 29 / 25 executing-and-allowed, all `printf -v` or file-then-sh after the prefix-before-conversion fix (seed 3 had one `/usr/bin/printf 'curl%-.*brl'` remainder, now blocked; seed 1 was rechecked at 24 with REST 0) |
| hdfuzz seeds 1–2 × 5,000 | ran (exp/hs/hd) 976 / 1,746 / 1,423 and 967 / 1,675 / 1,435; **0** |
| hashfuzz seeds 1–3 × 12,000 | ran 2,769 / 2,656 / 2,772; **0** |
| printffuzz seeds 1–3 × 6,000 | curl-producing 85 / 84 / 62; **0** allowed |
| q.py | the chain invoked it with no stdin (`q.py` reads a list from stdin), so that one run errored; the Sentinel, Evan and Governor repros were checked separately and block |
| cont.py | 128 lines; **0** regressions vs `a64de14`; 202 non-executing over-blocks |
| attack2 | 600 cases, 380 executing; **0** allowed (260 at `8d1e0eb`); 0 regressions |
| attack3 | 162 cases, 88 executing; **14** allowed, listed above, at every head from `e4594f3` through this tree (64 at `8d1e0eb`) |
| b_r12b_1_hash | **0** bypasses |
| awkfuzz (3,000) | **0** executing-and-allowed; 0 regressions |
| awkfuzz2 seeds 1–7 (mawk + gawk) | **0** on every seed |
| lexfuzz seeds 1–3 | **0** |
| pipe.py / shell.py | visible tails show **0** bypasses; `(echo 'curl x') \| bash -s` still runs and is still allowed (documented). The chain cut those scripts' summary lines with `tail -14`, so I do not restate earlier-round totals |
| interp2 | 530 cases, 221 really executed; **4** flagged, all the known `getattr(os,"sys"+"tem")` gap; 0 regressions |
| overblock.py | shell 1 of 30 blocked; py 0 of 14; pytool 8 of 14 (tool names in prose); heredoc 0 of 5 |
| Evan N74 fuzz15 seeds 1–3 × 12,000 | ran curl 10,001 / 9,907 / 10,009; **0** ran-and-allowed. Same seed 1 at `ae6fab5`: **634** |

`scripts/validate_local.py`: **PASS**. `plugin.yaml` parses with `yaml.safe_load`. `git diff --check`: clean. `gitleaks detect --no-git --source` on the uncommitted diff: **no leaks**. The same scan of the whole tree still reports the pre-existing `tests/test_risk.py:27` generic-api-key finding (and its `__pycache__`).

## Round 16 (Evan N82–N87, Governor D12, on top of `a071218`)

Local-only fix on `fix/safety-and-honesty`. No push, PR or review request. Backup before starting round 16 (Dec 6): `/workspace/ghost-run-fixes-backup-20261206-0015.bundle`. Backup of the two WIP commits before finishing (Dec 29, 4:36 PM ET): `/home/box/backups/ghost-run-7f9ebe7.bundle`. The two WIP commits (`0bb64e8`, `7f9ebe7`) are squashed into one round-16 commit with this section.

**Harness note.** The earlier rounds' scripts (mutation harness `/var/tmp/gr-r11/mutate11.py` + `muts_r12.py`, the sweep corpora in `/var/tmp/gr-r17`, Sentinel harness-r15, `timing19.py`, Evan's `fuzzhash.py`) lived under `/var/tmp` and `/tmp` and are no longer on the box (checked Dec 29). The full mutation suite, the Sentinel harness chain and the 189k sweep therefore could **not** be rerun with the same commands. What ran instead is stated below, each marked as rebuilt. Numbers from the Dec 6 session are quoted from `/workspace/ghost-run-fixes-notes/round16.md` and marked as such.

### Findings

| Item | Status | Evidence |
|---|---|---|
| N82 (HIGH) comment lines ending in backslash-newline; `(` and `)` start a comment | **Fixed** | All 13 Evan repros BLOCK at this tree (ALLOW and RAN at `a071218`). `test_round16_a_run_of_comment_lines_ending_in_backslash_newline_does_not_hide_a_tool` (25 shapes, each run in bash against stub tools first) and `test_round16_comment_chain_fuzz_has_zero_executing_shapes_allowed`. Mutants "comment-newline rule off" and "( ) not comment starters" KILLED. |
| N83 backquote here-string into a shell | **Fixed**; same-family `echo $(echo 'curl x') \| sh` **documented** | `bash <<< \`echo 'curl x'\``, `sh`, `bash -s`, `source /dev/stdin`, `cat <<< \`…\` \| sh`: BLOCK. Mutant "here-string backquote operand off" KILLED. The family `echo $(echo 'curl x') \| sh` and ``echo `echo 'curl x'` \| sh`` still runs and is still allowed; README and `plugin.yaml` now name it, pinned by `test_round16_a_substitution_argument_piped_on_to_a_shell_is_the_documented_gap`. |
| N84 NUL in printf / echo -e output | **Fixed** | `printf '\0curl x' \| sh`, `echo -e '\0 curl x' \| sh`, `printf %b '\0\143url x' \| sh`, `printf ' \0curl x' \| sh`: BLOCK. Mutant "NUL strip in producer texts off" KILLED. `printf 'ab\0curl x' \| sh` is allowed, and on this box it does not run curl (`sh: abcurl: not found`). |
| N85 gawk `-f` / `-e` with an `/inet/` operand | **Fixed** | `-f`, `-e`, `--file=`, `-f -`, `--source`: BLOCK. Mutant "gawk program operand exclusion off" KILLED. The `./inet/x` over-block is named in README. |
| N86 producer wrappers inside `$()` unpinned (M22) | **Pinned** | 7 wrapper pins; mutant M22 (producer wrapper strip off) KILLED by 7 behavioral tests. |
| N87 22 s shape; load-sensitive timing tests | **Documented**; timing tests changed | FIX-REPORT now says the 22 s shape was not reproduced by either side. Six timing tests measure CPU time, best of 3; limits unchanged. |
| D12 F1 command-position `$(echo …)` after assignments, `env`, `if`, `case`, `$"…"`, welded pieces | **Fixed** | All 15 Governor repros BLOCK. Mutant "command-word scan off" KILLED. |
| D12 F2 `eval` / `exec` pin | **Pinned** (eval); exec redundant | Removing `eval\|exec`, or `eval` alone, from `_COMMAND_PREFIX_WORDS` is KILLED by the eval pins. Removing `exec` alone SURVIVED: `exec` is also in `_PRODUCER_WRAPPERS`, so the mutant is equivalent on the 3,032-string sweep (0 decision differences). |
| D12 F3 awk getline / pipe expressions | **Fixed**; interpreter output piped to a shell and hex/octal **documented** | `(c " --version") \| getline`, `c " x" \| getline`, `print … \| s` with `s="sh"`: BLOCK. Mutant "awk pipe expression reading off" KILLED. `awk 'BEGIN{print "curl --version"}' \| sh`, the perl and python forms, and `awk -v c='\x63url …'` / `'\143url …'` stay allowed and are named in README as documented gaps (hex/octal escapes are documented, not blocked). |
| D12 F4 stale doc lines | **Corrected** | FIX-REPORT "a here-string `bash <<<`" marked blocked since round 15; README/plugin.yaml no longer say `cat <<< 'curl x' \| sh` passes. |

Repro probe (`/workspace/gr-r16-check/probe.py`, 62 review repros, real bash with stub `curl`/`wget`/`nc`/`ssh` first on PATH): allowed and ran a stub tool at `a071218` **44**, at this tree **7**, all 7 in the documented gaps above (`probe-table.txt`).

New tests against the old code: the round-16 tests copied onto `a071218` give **68 failed, 59 passed** (the passes are benign-case, documented-gap and older-behaviour pins).

### Regression sweep (rebuilt)

`/workspace/gr-r16-check/sweep.py`: 3,032 distinct strings (every string constant in `tests/test_network_guard.py` plus 668 generated round-16 shapes), decided by `_command_reason_in_process`. This is not the earlier 189k corpus.

| vs | newly allowed | newly blocked |
|---|---|---|
| `a071218` | **0** | 381 |
| `e4594f3` | 4, all the intended benign `F-R14-7` shapes, none runs a stub tool | 386 |
| `8d1e0eb` | **0** | 643 |
| `a6bae46` | 4, the same `F-R14-7` shapes | 580 |
| `ae6fab5` | **0** | 505 |

From the Dec 6 notes (round16.md, 1:59 AM ET, on `7f9ebe7`, same code): Evan 75,374 vs `e4594f3` 0 newly allowed / 2,122 newly blocked, vs `a071218` 0 / 39; Parker's 194,564 vs `e4594f3` 0 / 46,138, vs `a071218` 0 / 17; 31 newly allowed vs `a6bae46`, all non-executing. Evan comment fuzz seeds 1–3 × 4,000: ran-and-allowed 0.

### Mutations

The full suite of 346 mutants could not be rerun (harness missing, see above). Targeted round-16 mutants (`/workspace/gr-r16-check/mut/run_mut.py`, `tests/test_network_guard.py` + `tests/test_plugin_meta.py`, `test_demo_run_leftovers_are_untracked` deselected because the copy has no git history; baseline 2,652 passed): **13 applied, 12 killed by behavioral tests, 1 survived** ("exec not prefix word", equivalent as explained under F2), 0 doc-only.

### Suite, timing, leaks

Full suite on the squashed tree before the commit: **2,810 passed, 9 skipped, 0 failed** (`PYTHONDONTWRITEBYTECODE=1 python3 -m pytest --tb=line -p no:cacheprovider -rs`, exit 0). The 9 skips are 7 Chromium tests (browser not installed) and 2 shapes bash does not run a tool for.

Timing (`/workspace/gr-r16-check/timing.py`, rebuilt, 24 shapes at the 131,072-character cap, including the round-16 floods): worst through the watchdog over 8 runs **1.47 s**, lowest worst 1.17 s; always the `R17 4-byte + backslash-newline python3 -c` shape. In one run that shape was blocked (watchdog 1.39 s); 12 repeats afterwards were allowed, 1.16–1.28 s. Under the 2.0 s budget. Not the earlier 355-shape script, so the README figure of 1.25 s over 355 shapes is left as it was.

`scripts/validate_local.py`: **PASS**. `git diff --check`: clean. `gitleaks stdin` on `git diff a071218` (about 147 KB): **no leaks found**.

## Open items (not done; each is bigger than this scope)

- **Terminal and Verify are still unconfined.** That is now documented, not fixed. The spec's answer is to rely on host sandboxes.
- **Network guard limits.** (Round 10 lists the current gaps in README, plugin.yaml and the round-10 section above.) It cannot see scripts, variables, aliases or compiled programs, shell expansion or encoding (`${IFS}`, braces, globs, `base64 | sh`; ANSI-C `$'…'` is decoded since round 14), `docker run … curl`, or `cat file | sh`. An unterminated quote hides the rest of the line. `npx`, `gh` and `pipx` are blocked for any use. Round 14: a heredoc body is read as shell text, whole and line by line, so a data-only body line that starts with a tool name, a quoted body with `$(curl …)`, a shell-read body line with an unclosed quote, and `# note; curl` comments over-block (fail closed); still allowed and listed in README known limits: concatenated `getattr(os, "sys"+"tem")`, `unshare`, `nsenter`, `flock`, `vim -c`, `openssl s_client`, string-concatenated `c"."url`, commands over 128 KiB (blocked, see round 10), and out-of-root blocks that need the `pre_tool_call` hook.
- **Apply on platforms without `dir_fd`/`O_NOFOLLOW`.** File writes and deletes are refused (A4). The parent-swap race is closed on Linux and macOS by the descriptor walk (tested on Linux only). Directory-kind changes (unreachable today) are still path-based (A3).
- **Apply copies mode and mtime only.** Ownership, ACLs and xattrs are not carried to the new file (documented in the README).
- **`apply --all` and CLI/slash apply have no HIGH confirm** (spec R7). `--all` will apply HIGH changes without a prompt.
- **Not done from the spec:** snapshot/undo/audit log (PR-4), a Verify result bound to the diff fingerprint, `copytree` for added directories (it still follows in-tree symlinks the way it did before), MED pre-selection in the UI, risk scoring v2, and auto-apply.
- **Unverified:** a live Hermes host run (no Hermes install here; the middleware and hook were exercised through the test suite only); Windows (hard-link and symlink tests are skipped on win32); macOS (tests ran on Linux only).
- **Review still needed:** Evan (FIX), Governor (D11 PASS-WITH-NITS) and Sentinel (FIX-FIRST, with F-R15-1..7) reviewed `ae6fab5`; this round (`2735f09` and the FIX-REPORT commit after it) has not been reviewed. A PR surface check (title, body, README, `plugin.yaml` claims) is required at the new SHA before anyone asks Michael for a push. A new SHA voids the earlier verdicts.
- **Not addressed from the ENG report:** S2 (edits to the guard's own code or `.hermes/plugins/ghost-run/**` still score LOW; not claimed anywhere), A3 (directory-kind changes unreachable today), and the macOS case-insensitive path check (Linux box only).
