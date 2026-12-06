# Ghost Run

**Dry-run mode for [Hermes Agent](https://hermes-agent.nousresearch.com).** While Ghost Mode is on, Hermes file tools (`write_file`, `patch`, `read_file`, `search_files`) are pointed at a temporary copy of your working folder, and terminal commands start in that copy. Known network tools and a denylist of network shell commands are blocked. Review the diff, then apply only the paths you want — or discard everything. Ghost Run itself writes nothing to your real folder until you press Apply or run `/ghost apply`.

**This is a review layer, not a sandbox.** Terminal commands and Verify still run on your machine as you, and can read or change files outside the copy (including your real folder) and reach the network. See [What Ghost Run does and does not isolate](#what-ghost-run-does-and-does-not-isolate). For real isolation, run Hermes inside a Claude Code or Cursor sandbox, a container or a VM, and use Ghost Run on top for the diff review.

**Opt-in outbound.** With `GHOST_RUN_AI` unset, Ghost Run does not send file contents anywhere. Set `GHOST_RUN_AI=1` and advisory notes are requested. Inside Hermes they go through `ctx.llm.complete` (your current provider; the plugin never sees the key). Otherwise the only read is `agent.secret_scope.get_secret("OPENROUTER_API_KEY")`. If that module is missing, notes stay off. The main model key is never sent.

> Local scaffold for the Nous Research Hermes plugin hackathon (entries due **Wed Nov 11, 2026, 5:00 PM America/New_York**). This repo is **local-only** until Michael says yes to publish.

## 90-second demo script

Automated (deterministic) runner:

```bash
# Does not source ~/.hermes/.env and does not run a live agent.
# Opt in with GHOST_RUN_AGENT=1 (and your own OPENROUTER_API_KEY).
# GHOST_SKIP_AGENT=1 forces the agent beat off.
./demo/run_demo.sh
# Writes a temp work directory (printed at the end): demo-run.log,
# pane.png, and copy-timing.json. The log records Verify Fail, then Apply.
```

Committed review-page shots from macOS Chrome, opened by Hermes Desktop v0.23.1 at 54badf24 (`hermes ghost ui` on `/tmp/ghost-risk`):

- [First load](demo/screenshots/desktop-macos-01-review-load.png) — `.env` (HIGH) unticked; MED and LOW ticked.
- [HIGH confirm](demo/screenshots/desktop-macos-02-high-confirm.png) — "Apply high-risk change(s): .env?".
- [After Cancel](demo/screenshots/desktop-macos-03-after-cancel.png) — Cancel left all three files pending; nothing was applied to the real folder.

Older headless Chrome shots on Linux, against the same loopback page, not from Hermes Desktop:

- [Load, diff list](demo/screenshots/review-page-load.png)
- [After Apply](demo/screenshots/review-page-after-apply.png)

Manual beats:

1. `cd` into `demo/fixture` (small web project with obvious unused files).
2. `/ghost on` — Hermes copies the tree into a temporary copy (copy-on-write reflink when the filesystem supports it, otherwise a real copy; never a hard link). Skips `.git`, `node_modules`, venvs, build dirs; configurable via `.ghost-runignore` / `GHOST_RUN_IGNORE`.
3. Ask the agent: **"delete unused files"** (or have it `write_file` / `rm` via `terminal`).
4. `hermes ghost ui` — interactive pane on `127.0.0.1`. The command prints `http://127.0.0.1:<port>/#token=<random>`. Open that exact URL. The page checks `Host` is `127.0.0.1:<port>` or `localhost:<port>`. The fragment is read once, removed from the address bar, and sent as `X-Ghost-Run-Token`. A query-string token is ignored and does not authenticate. The Desktop pane does not fetch this port. Paste the printed URL into it and it opens that page with `ctx.os.openExternal`.
5. `hermes ghost verify` — or press **Verify**. The first run for a project asks you to approve the command (Hermes approval prompt, or a yes/no in the terminal). The demo fixture’s `.ghost-run-test` runs `python3 scripts/ghost_verify.py` in the ghost copy (no `node_modules`). **Pass** / **Fail** is evidence only.
6. Apply selected paths — **or** Discard. A red Verify result does not disable Apply. Ghost Run writes to the real folder only when you press Apply or run `/ghost apply`. Anything the agent ran through `terminal` outside the copy is not undone by Discard.

## Install (dev)

```bash
# Hermes discovers project plugins from ./.hermes/plugins/<name>/
mkdir -p .hermes/plugins
ln -s /absolute/path/to/ghost-run .hermes/plugins/ghost-run
# Enable in ~/.hermes/config.yaml → plugins.enabled: [ghost-run]
```

Or copy this directory into `~/.hermes/plugins/ghost-run`.

## Commands

| Surface | Usage |
|--------|--------|
| Slash | `/ghost on\|off\|status\|diff\|verify\|apply <paths...>\|apply --all\|discard\|ui` |
| CLI | `hermes ghost on\|off\|status\|diff\|verify\|apply <paths...>\|apply --all\|discard\|ui` |

`apply` with no paths and no `--all` applies nothing: it lists the pending changes. `apply --all` applies every change in the current diff. A path that is not in the diff is skipped.

Apply writes each file to a temp file next to the target and moves it into place, so it never writes through a hard link. It refuses a target that is a symlink, is hard-linked (`st_nlink > 1`), or sits under a symlinked directory, and says so in the action list.

On Linux and macOS Apply also walks the path one directory at a time with `O_NOFOLLOW` and descriptor-relative calls (`dir_fd`), so a parent directory swapped for a symlink *after* the check is refused instead of followed, and a destination swapped for a symlink is refused, not followed, with the symlink left in place. File mode is copied with setuid, setgid and sticky bits stripped (`& 0o777`). On platforms without those calls (Windows) Apply refuses the file write or delete (`refused <path> (no O_NOFOLLOW/dir_fd on this platform)`) rather than using a racy path-based write. **Remaining gap:** directory-kind changes (the diff does not produce any today) still use a path-based copy, and the new file does not keep ownership, ACLs or extended attributes.

If one path fails (a permission error, a real directory where the ghost has a file, a full disk), Apply keeps going. The action list shows `failed <path> (reason)` for it and ends with a one-line count of applied, refused, failed and skipped paths.

## Exact Hermes APIs used

Public `PluginContext` only — **no core overrides**:

| API | Kind | Purpose |
|-----|------|---------|
| `ctx.register_middleware("tool_request", ...)` | middleware | Remap `write_file` / `patch` / `read_file` / `search_files` `path`, every V4A `patch(mode="patch")` header (`Update` / `Add` / `Delete` / both ends of `Move File`), and `terminal` `workdir`/`command` paths into the ghost copy. Return `{"args": ...}`. A header that leaves the project blocks the call. |
| `ctx.register_hook("pre_tool_call", ...)` | hook | Block with `{"action":"block","message":...}` for network tools (`web_search`, `web_extract`, any `browser_*` tool, `WebFetch` / `web_fetch`, …), network shell commands (`curl`, `wget`, `ssh`, `git push`, `pip install`, …; best effort, see below), and paths outside the working folder. |
| `ctx.register_command("ghost", ...)` | slash | `/ghost on\|off\|status\|…` |
| `ctx.register_cli_command("ghost", ...)` | CLI | `hermes ghost diff\|apply\|discard` |
| `ctx.llm.complete(...)` | host LLM | Advisory risk notes when `GHOST_RUN_AI=1`. Uses the user's Hermes provider. The plugin does not read or forward provider keys. |

Target built-in tools (Hermes 0.19+): `write_file`, `patch`, `read_file`, `search_files`, `terminal`, `process_manage`.

## Desktop pane + localhost fallback

`desktop/plugin.js` registers a real React pane (imports only `@hermes/plugin-sdk` + `react`):

- per-file checkboxes, added/modified badges, struck-through deletions
- unified diff preview
- **Verify** (advisory Pass/Fail) / **Apply selected** / **Discard** wired to the loopback UI

Because the Electron Desktop app may not run headless on the box, ship the same UX via:

```bash
hermes ghost ui          # prints http://127.0.0.1:<port>/#token=<random>
hermes ghost ui --open   # opens that exact URL
```

The UI binds to `127.0.0.1` only (`--host localhost` is accepted and bound as `127.0.0.1`; any other host is refused). The printed URL carries the session token in the fragment (`#token=`), which the browser does not send. The page copies it into `X-Ghost-Run-Token` and strips the fragment with `history.replaceState`. A query-string token is ignored and does not authenticate. Responses send no `Access-Control-Allow-Origin` header. The printed page is same-origin with the server, so a normal browser loads, reviews, and applies without one.

`desktop/plugin.js` is a thin pane. It calls `host.openWorkspace` when that function exists (`apps/desktop/src/sdk/index.ts` exports it on `host`), and otherwise `ctx.register({ area: 'panes' })`. The button calls `ctx.os.openExternal` with the pasted loopback URL. The pane does not fetch the review server. The SDK sandboxed iframe is not used: its sandbox is scripts only, so the page inside it would run as an opaque origin and its own fetches would send `Origin: null`.

A live Desktop click-through is in [docs/desktop-check.md](docs/desktop-check.md). It was verified on macOS in Hermes Desktop v0.23.1 at 54badf24. Windows is untested.

`hermes ghost diff` still writes a static `ghost-run-diff.html` snapshot.

## AI risk flags

Every pending ghost change gets a risk badge (**high**, **med**, or **low**) and a one-line reason in plain English. The list is sorted with the riskiest changes first on the `hermes ghost ui` page. The Desktop pane opens that page in the browser.

The heuristics are deterministic and always on (`ghost_run/risk.py`):

| Level | Trigger |
|---|---|
| high | Ghost Run's own control files (`.ghost-run-test`, `.ghost-runignore`); secrets files (`.env`, `*.pem`, keys, credentials) or added lines that look like keys or tokens; DB migrations / `.sql`; mass deletes (5 or more); permission changes to world-writable or newly executable |
| med | single deletes; lockfiles and dependency manifests; CI, build, or deploy config; other mode changes; large diffs (300+ lines) |
| low | everything else (new files, small edits) |

Blocked agent attempts (network tools, network shell commands, workdirs outside the folder) are logged to `blocked.jsonl` next to the session file and listed as high-risk flags.

**Select only low-risk** checks only the changes the heuristics rated low. Nothing applies until you press **Apply selected** or run `/ghost apply`.

**Optional model notes (opt-in outbound):** set `GHOST_RUN_AI=1`. This is the only Ghost Run path that leaves the machine.

- Inside Hermes, `register(ctx)` binds `ctx.llm.complete`. Notes use that call (purpose `ghost-run.risk-notes`) and the provider you already configured. The plugin does not read a provider key, does not choose a provider or model, and does not send the main model key anywhere.
- Outside that call, notes POST pending diffs to OpenRouter (`https://openrouter.ai/api/v1/chat/completions`, model `openrouter/free`, override with `GHOST_RUN_MODEL`) only when `agent.secret_scope.get_secret` returns `OPENROUTER_API_KEY`. If that module cannot be imported, notes stay off. A multiplexed gateway with no secret scope fails closed. The process environment is not a fallback, and the main model key is never read.

The answer is cached by diff. Leave `GHOST_RUN_AI` unset and nothing is uploaded. The model only adds advisory text. It never changes a risk level, selects a file, or applies anything. On a timeout (8 s), an HTTP error, or bad JSON, the pane quietly falls back to the heuristic flags. A key used on the OpenRouter fallback is sent only in the Authorization header and is never logged or printed.

## Verify (advisory)

Risk badges are path and diff heuristics. **Verify** runs one test command you configure, inside the ghost copy, and shows **Pass** or **Fail** plus a truncated log. It does not choose files and it does not block **Apply selected**. A red result leaves Apply enabled; you still decide what to copy onto the real folder.

Command resolution, in order:

1. Environment variable `GHOST_RUN_TEST` (the whole value is the command line).
2. File `.ghost-run-test` at the **real** project root. The first non-empty line that does not start with `#` is the command. Later lines are ignored.
3. Otherwise Verify reports `no test command configured`.

The command string is read from the environment or the real tree, then executed on the host (no file or network confinement) with **cwd = the ghost copy** (90s timeout, stdout/stderr capped at 12 KiB). An agent edit of `.ghost-run-test` inside the ghost copy does not change which command runs. The process itself sees ghost files, so a check script in the ghost copy is what actually runs. There is no auto-discovery of pytest or npm, and Ghost Run does not install dependencies for you.

**Approval, once per project and command.** Verify does not run a repo-chosen command until you approve that exact command for that project. The ask goes through Hermes' approval prompt when Hermes is installed (`once` runs this time, `session` remembers for this process, `always` is saved). Otherwise a terminal yes/no is used when stdin is a TTY; a yes is saved. Non-interactive runs with no saved approval fail closed and do not start the command. Saved approvals live in `verify-allow.json` next to the session file. That directory is under `hermes_constants.get_hermes_home()` (context-local profile, then `HERMES_HOME`, then the platform default). If that module cannot be imported, Ghost Run uses `HERMES_HOME` or `~/.hermes`. `GHOST_RUN_SESSION_FILE` still overrides the session file itself. The approval file stays outside the project, so a repo cannot approve itself. A changed command asks again.

The child process does not inherit provider API keys or other secrets. It receives a short allowlist (PATH, HOME, USER, locale, temp, and the usual Python/Node interpreter variables). Names that look like keys, tokens, or passwords are removed. Simple commands run without a shell; a command that uses pipes or redirects still uses a shell, and only after the same approval.

```bash
cd demo/fixture
hermes ghost on
hermes ghost verify
# Verify: Pass
#   command: python3 scripts/ghost_verify.py
#   cwd: <ghost copy>
```

`demo/fixture/.ghost-run-test` points at `scripts/ghost_verify.py`, a stdlib-only check that the fixture’s keep-files (`index.html`, `src/app.js`, `package.json`, `public/styles.css`) exist. It does not need `node_modules` (that directory is ignored by the ghost copy). Delete or break one of those files in the ghost copy and the same command exits 1 so the pane can show **Fail**. Then Apply or Discard as you like.

The same control is in the Desktop pane and `hermes ghost ui` (**Verify** button, Pass/Fail banner, truncated log). `GET /api/diff` and `GET /api/verify` reload the last result from the session file; `POST /api/verify` runs it again. `/ghost verify` matches the CLI.

## Speed

Ghost copies are independent files. A hard link is the real file, so Ghost Mode will not create one and will not start if a copy comes out hard-linked.

1. `cp --reflink=auto` (copy-on-write clone, new inode) → 2. filtered `copy2`

`GHOST_RUN_COPY_STRATEGY=hardlink` and `hardlink-file` are refused. `reflink`, `copy`, and the default `auto` are allowed. Ignore patterns: built-in (`.git`, `node_modules`, `.venv`, `dist`, `build`, …) plus `.ghost-runignore` and `GHOST_RUN_IGNORE=dir1,dir2`. See `demo/copy-timing.json` after `./demo/run_demo.sh`.

## What Ghost Run does and does not isolate

**It does:**

- Point `write_file`, `patch` (including every V4A patch header), `read_file` and `search_files` at the copy, and block those calls when a path leaves the project.
- Force a terminal call's `workdir` into the copy, and rewrite literal absolute paths of the real folder inside the command text.
- Block `execute_code`, `send_message`, `delegate_task` and `cronjob`, and a list of known network tools.
- Keep Ghost Run's own file tools writing only to the copy until you Apply, and have Apply refuse to write through symlinks and hard links (see the Apply notes above for the remaining directory-copy gap). This is not a promise about the real folder as a whole: terminal commands and Verify can still change it (see below).

**It does not:**

- **Confine terminal commands.** They run on your machine as you. Only `workdir` and literal real-folder absolute paths are rewritten. `~`, `$HOME`, `../..`, other absolute paths, paths a script computes, and anything a program does internally can still read or change files outside the copy, including the real folder.
- **Confine Verify.** It runs your configured test on the host with the copy as its working directory and no file or network restrictions.
- **Isolate the network.** The shell guard reads the command text and matches it against a denylist of programs and subcommands (`curl`, `wget`, `nc`, `ssh`, `git clone|fetch|pull|push`, `pip|npm|... install`, inline `python -c` / `node -e` / `ruby -e` / `perl -e` code and `perl -M` / `ruby -r` modules that use sockets or HTTP, and similar), including after `;`, `&&`, `||`, `|`, in subshells and `$(...)`, across a line continuation (a backslash-newline outside single quotes is removed, as the shell does, so `cu\<newline>rl x` is read as `curl x`; inside single quotes the shell keeps it, and an inner shell that reads the text removes it again), and a `#` comment starts only at the beginning of the command, or after an unescaped space, tab or newline, or after `;`, `&` or `|` — never after `)` or a backtick, and never after an escaped space — and ends at the newline (a quote or backslash inside it does not hide the next line, so `cd src  # it's here` then `wget http://x` is blocked; `echo $(echo x)#; curl x` and `echo a\ #; curl x` are not comments, so the `curl` after `;` is blocked too; the command is also scanned without treating `#` as a comment, and a hit in either reading is enough, so `${x:- #y}` or a nested quote inside `$(...)` cannot hide a later `curl`) A quote inside a heredoc body does not hide later commands (`cat <<EOF` then `it's` then `EOF` then `curl x` is blocked). Interpreter-string escapes in inline code that the guard does not decode (for example a Python `-c` hex escape of curl, octal forms, Python named unicode escapes, node unicode-brace escapes, and awk `-v` octal) can still form a denylisted tool and are not covered. Inline interpreter code (`python3 -c`, `node -e`, `perl -e` and the rest, also when piped in) and awk programs (including `-v` / `--assign` values) are scanned as written and again after line continuations (a backslash followed by a CRLF, a lone CR, a lone LF, U+2028 or U+2029) are joined by context: deleted inside string literals, replaced by a space elsewhere, and in a `#` or `//` comment the backslash is dropped so the newline still ends the comment. A copy with every continuation simply deleted, and a copy with each one replaced by a space, are also scanned. If a continuation is present and a denylisted tool name (`curl`, `wget`, …) appears in any of those readings, the command is blocked (fail closed), and the block message names the cause (line continuation plus tool name) without repeating the command, because no single uniform join matches every language: deleting everywhere welds `import\<LF>subprocess` and hides `system` after `# c\<LF>` or `x=1\<LF>`, and replacing with a space would miss `"cu\<LF>rl"`. So `os.system("cu\<CRLF>rl x")`, a lone CR, `node` or `bun` with `\<U+2028>` / `\<U+2029>`, `awk -v c='cu\<LF>rl x' 'BEGIN{system(c)}'`, `BEGIN{x=1\<LF>system("cu\<LF>rl x")}`, `# c\<LF>system(...)`, `else\<LF>system(...)`, and `import\<LF>subprocess as sp; sp.run("cu\<LF>rl x", shell=True)` all block. python does not join U+2028 or U+2029 in strings (node and bun do; awk `-v` joins a backslash-LF). These extra scans can over-block, including a mention of a tool name in the same script as any continuation), and behind full paths and wrappers such as `sudo` (including `sudo -s`/`-i` command strings), `env`, `xargs`, `busybox`, `parallel`, `su` or `runuser` (`-c` may come after the user operand, and after `--`), `script`, `strace`, `chroot`, `taskset`, `chrt`, `setpriv` or `systemd-run`, and `torsocks`, `proxychains`, `proxychains4`, `pkexec`, `firejail`, `bwrap` (its options that take two operands, such as `--bind`, are skipped), `valgrind`, `fakeroot`, `unbuffer`, `catchsegv`, `tsp`, `rlwrap`, `dbus-launch`, `nix-shell --run`/`--command` and `expect -c`/`spawn` (grouped short flags are split, an unknown long option on a wrapper makes it check both readings, `env -S` strings are rescanned, `stdbuf -o` and `exec -a` consume their values, and `find -exec`/`-execdir` is checked). `echo`/`printf` piped to a shell is treated as a script (`printf` treats a missing argument as empty, keeps the rest of the format, and reuses the format while arguments remain, so `printf '%scurl http://x' | sh` is blocked), including when the shell has value-taking flags (`-euo pipefail`) or sits behind `env`/`sudo`, or is invoked as `bash -s`, `bash -` or `sh -` (a lone `-` reads stdin); `su`, `runuser` and `sudo -s`/`-i` with no command string count as a shell reading stdin. A shell also counts when only a redirect follows it: every redirect, input or output, is dropped before the script-file test (`| bash 2>&1`, `| bash - <&0`, `| bash < /dev/stdin`, `| bash {fd}>&1`, `| bash >> log`, `| bash &>/dev/null`), so `| bash < file` after a pipe is treated as reading the pipe too and blocks when the piped text names a tool. A redirect on the producer does not hide the pipe (`echo 'curl x' 2>&1 | sh`, `1>&1 |`, `|&`). Stdin named as a path (`sh /dev/stdin`, `/dev/fd/0`, `/proc/self/fd/0`) counts, and so does a command line handed to a wrapper (`| env -S 'sh -'`, `| env -vS 'bash -s'`, `| su -c sh`). `echo '…' | awk -f -` (or `-f /dev/stdin`, `--file=-`, also behind `sudo`, `env` or `busybox`) scans the echoed text as an awk program, and `awk -f /dev/stdin <<< '…'` scans the here-string (for a heredoc the whole command text is scanned, an over-approximation). Only `echo` and `printf` are read as producers: `cat <<< 'curl x' | sh` and `cat file | sh` pass. Their text is read as written and again with its escapes decoded (`\n`, `\t`, `\\`, `\xHH`, octal, and bash's `\uHHHH` / `\UHHHHHHHH`), the way `printf`, `echo -e` and dash's `echo` write it, so `printf '#\n{print | "curl x"}' | awk -f - f`, `printf 'cu\\\nrl x' | sh`, `printf '\x63url x' | sh` and `printf '\u0063url x' | bash` block. A printf format with `%s`, `%c` or `%b` (and leftover arguments) is also expanded, so `printf 'cu%sl x' r | sh` and `printf 'c%b' '\x75rl x' | sh` block. Every operand is decoded, not only the format, and bash's own `echo` without `-e` does not decode, nor does POSIX `printf` decode `\u` / `\U`, so this can over-block. `git -c alias.x='!curl x'` and gawk `getline l < "/inet/tcp/…"` are blocked. Piped text is blocked only when it names a tool: `echo ls | su` passes. A shell `-c` is found after value-taking flags such as `-o`, `-O`, `--rcfile` or `--init-file`, including when `o` or `O` is grouped with other short flags (`-euo pipefail`, `-oe`, `-oO` with two values), and even when other options or `--` sit between `-c` and the command (value-taking flags after `-c` do not hide the command word). An unknown option on a shell, a short cluster the parser cannot classify, or a value-taking `o`/`O` whose next token is itself an option (including `zsh -O -c` and `bash -O -c`; bash itself exits 2 on the latter) fails closed: remaining tokens are scanned. A `-c` on `csh`, `tcsh`, `fish` or `rbash` is treated like bash, and `fish -C`/`--init-command` and `-c`/`--command` commands are scanned, including attached (`fish -c'curl x'`, `fish --command='curl x'`), in a cluster (`-iC`) and after fish's value flags (`-d`, `-o`, `-D`, `-f`). `awk`, `gawk`, `mawk`, `nawk` and `original-awk` (with an optional version suffix) are read after flags that take a value (`-v`, `-F`, `-f`, `-i`, `-l`, `-W`, `-e`/`--source`/`--exec`, their long forms and the attached forms `-va=1` and `-F:`). They are caught for `system`/`popen` with a tool name in the program or in a `-v`/`--assign` value, for `print | "curl x"`, `"curl x" | getline` and gawk `|& "/inet/tcp/…"` with a quoted string, for a command held in a variable that is assigned from a string literal or `-v` and then piped (`c = "curl x"; c | getline`, `-v c=curl '{print | c}'`), and for a pipe into a quoted shell name (`print … | "sh"`) when a tool name also appears somewhere in the program. A program read from `-f FILE` is not read, nor is a command built by concatenation (`sprintf("%s x", "cu" "rl")` passes; `sprintf` with a tool name anywhere in the program and a `|` blocks, which can over-block), nor one held in an array element (`c[1] = "curl x"; c[1] | getline`), `ENVIRON["c"]` or `ARGV[1]` (through `system`, `getline` or `print |`) — those still pass. A plain variable assigned a string literal, and a second variable that is only a copy of it (`c = "curl x"; d = c; print 1 | d`), is blocked. The program is read by one linear lexer that tracks string literals, regex literals and escapes together, so a `"` inside `/regex/` (`awk '/"/{print | "curl x"}'`) does not shift the quote pairing, and a `/` is a regex or a division according to the token before it: a newline ends a statement, so a `/` on the next line is a regex, and after `print`, `printf`, `return`, `else`, `do` and gawk's `case` it is a regex too. A comment that ends in a backslash ends at the newline, but awks may differ on it, so the lexer treats such a program as unclassified (see below), and a command in parentheses is read like a bare one (`("curl x") | getline`, `print | ("curl x")`, `c = ("curl x"); c | getline`). When the lexer cannot classify a program (`x++ / y`, a `/` inside a bracket expression, an unterminated string or regex, a string that runs into a newline) it blocks whenever a tool name and a `|`, `|&` or `getline` appear anywhere in it, so such a program can over-block. A pipe into a quoted `sh`, `env sh`, `busybox sh` or a bare interpreter (`python3`, `perl`, `node`, `env python3 -`) counts when a tool name also appears in the program. Inline python spawns of a network tool (`curl`, `wget`, `nc`, `ncat`, `netcat`, `socat`, `ssh` or `aria2c`) through `os.system`/`popen`/`exec*`/`spawn*`/`posix_spawn`, `subprocess`, `pty.spawn`, `ctypes`, `pexpect` or `asyncio.create_subprocess_*` are caught, including `__import__("os").system`, `from os import system as s`, `import subprocess as sp`, `from subprocess import run` (or `*`, or a multi-line `(…)` list, with `#` comments skipped), `subprocess . run` with spaces, `__import__("subprocess")`, `importlib.import_module("subprocess")` with a literal name, `from pty import spawn` (or `*`, or `(spawn)`), `loop.subprocess_exec`/`subprocess_shell`, and the `sh` and `plumbum` libraries, if the spawn and the tool name both appear anywhere in the same snippet. Versioned interpreter names (`lua5.4`, `luajit-2.1`, `php8.2`, `php-8.2`, `ruby3.2`, `ruby-3.2`, `perl5.38`, `python3.13t`, `node20`) and `jruby` are checked like the plain ones, `Rscript -e` and `R -e` with `system`/`system2`/`pipe` of a tool, `download.file`, or a network call with no spawn (`url(…)`, `readLines`/`read.csv`/`readRDS`/`source("http…")`, `httr`, `curl::`, `socketConnection`) are caught, `pythonw`, `php-cli` and `php-cgi` are checked like `python3` and `php`, `deno -e` is checked for `Deno.connect`/`listen`/`listenTls`/`listenDatagram`/`resolveDns`/`serve`, `import "https://…"` and `Deno.run`/`Deno.Command` of a tool, `php -nr` is read as `-r`, and `lua -l socket` counts as loading a network module. Perl `system`/`exec` (with or without parentheses, including `qw` and `exec {…}`), `qx`/backticks/open-pipe calls to those tools, perl bundled `-le`/`-ne` and node `-pe` eval flags, ruby/php `system`/`exec`/`popen`/`proc_open`/`spawn`, ruby `%x` with any delimiter that is not a letter, digit or underscore (including `%` and a newline), backticks (`` Kernel.`("…") ``), `Kernel.send(:system, …)` / `IO.popen`, php `pcntl_exec`, lua `os.execute`/`io.popen`, node `require('dns')` / `dns/promises` / `http2` / `import('https')` / `import "https"` / `import"https"` (no space, any quote or backtick), `Bun.spawn`/`Bun.spawnSync` and `bun -e` `fetch` are caught if the spawn or import and the tool name both appear anywhere in the same snippet. `asyncio.open_connection` / `open_unix_connection` / `start_server` are also caught. An interpreter stage with no script operand reads the pipe, so redirects (`2>&1`, `<&0`, `0<&0`, `< /dev/stdin`, `{fd}>&1`) and stdin paths (`/dev/stdin`, `/dev/fd/0`, `/proc/self/fd/0`) are not script files for `python3`, `perl`, `node`, `deno`, `ruby`, `php`, `lua`, `Rscript` and `bun` (`python3 -W ignore` and `-X` values are skipped too; another interpreter's value-taking flags are not). A shell-starting wrapper with no program (`| pkexec`, `| doas`, `| doas -s`, `| firejail`) counts as a shell reading the pipe, and so do `| source /dev/stdin` and `| . /dev/stdin` (not `source <(…)`). If wrapper parsing hits a work cap, the check fails closed (blocks). It does not see through shell expansion or encoding: `${IFS}` in place of a space (`curl${IFS}x`), brace expansion (`{curl,x}`), ANSI-C quoting (`$'\x63url'`), globs (`/usr/bin/cu?l`), or decoded text piped to a shell (`base64 -d | sh`). It does not parse `docker run … curl`, a here-string (`bash <<< 'curl x'`), a producer in a subshell or group before a shell (`(echo curl x) | bash -s`, `{ echo curl x; } | bash`, `echo curl x | (bash)`), `bash < file` or `bash <(…)`, string-concatenated names such as `c"."url`, a concatenated spawn such as `getattr(os, "sys"+"tem")` or an awk command built from pieces (`"cu" "rl"`), or piped text that a wrapper's own command string reads and evals (`echo 'curl x' | env -S "sh -c 'read x; eval \$x'"`), `process.binding`, `Kernel.send` with a built name, `importlib.import_module` with a built name, or `lua os["execute"]`. Lua `\z` (skips a following line break in a string, Lua 5.2+) is an unconfirmed gap: there is no lua binary on the box this was checked on, so it was not executed. It does not parse `unshare`, `nsenter`, `flock`, `vim -c`, `openssl s_client`, `ltrace`, `sed` with the `e` command, or `-c` on `ksh93`, `mksh`, `yash` and `pwsh`, nor wrappers outside the lists above (`gdb --args`, `numactl`, `cgexec`, `sg`, `xvfb-run`, `entr`, `nix run`, `nix develop -c`, and any wrapper not named here), nor `deno run FILE`. A string that only mentions a spawn is blocked (`python3 -c 'print("from sh import curl")'`): the guard reads text, and this over-block fails closed. `bunx` is blocked for any use, like `npx`. It cannot see what `cat file | sh`, a script, a variable (`c=curl; $c x`), an alias or a compiled program does. Commands longer than 131,072 characters are blocked with a message instead of analyzed, because the stdlib tokenizer (shlex) is super-linear on a long quoted token (about 0.9 s at 250 KB, 3 s at 500 KB and 11 s at 1 MB measured here); a legitimate command that long, such as a large heredoc, is blocked too, so split it or turn Ghost Mode off. No block message repeats the command, since it may hold a secret: a network block names only the first word of what matched (`curl`, `awk`, `ruby`) and the command's length. The analysis also runs under a watchdog: `network_command_reason`, which both `hooks.py` and `middleware.py` call, runs it in a separate Python process and kills that process after 2 seconds of wall-clock time. A command whose analysis times out, crashes, cannot start or answers with anything but one result line is blocked with a message (it never falls through to allow), and a terminal `command` that is not text (bytes, a number, `None`, a dict) is blocked too; a list of strings is checked as an argv. A separate process is needed because Python's regex engine holds the interpreter lock for the whole of one search, so a thread or a signal cannot stop a runaway pattern. Each check costs one extra Python start (about 40 ms here); the worker is started as `os.path.realpath(sys.executable) -I -S -c` (the path is resolved at import) with a short bootstrap; it execs the analysis source captured at import, not the copy of `network.py` on disk, so overwriting that file mid-session cannot disarm the guard, and replacing a user-owned venv `bin/python` symlink mid-session does not change the worker either. A user-writable base interpreter or standard library (some uv, pyenv, or conda installs) can still disarm it. On a host where that process cannot start (a packaged build whose resolved interpreter is not a usable Python, or no permission to start a child process), or one slow enough that a normal check passes 2 seconds, every terminal command is blocked with a `guard-error` message that says so, until Ghost Mode is turned off. There is no in-process fallback: it could not be stopped at 2 seconds, so it would bring back the hang the watchdog removes. Each terminal call starts two workers (one in the middleware, one in the hook), about 40 ms each when idle. Under heavy CPU load a large benign command (around 130 KB) that takes about 0.8 s when idle can exceed the 2 s budget and is then blocked (fail closed); small commands stay well under the budget. The watchdog is a backstop: a command whose analysis exceeds 2 seconds is blocked as a timeout (fail closed). The regexes and the awk lexer are linear in the command length. Stage and awk-scan caches are unbounded for the current command and cleared at the start of each analysis, so a flood of distinct stages does not evict earlier work. A flood of `awk -f - <<a;` stages used to rescan the whole command once per stage (19 s at 26 KB, minutes at the cap); that scan is now cached (0.07–0.10 s in the analysis and 0.11–0.12 s through the watchdog at the cap). A crafted command can still exceed the 2-second budget and is then blocked as a timeout. Worst case measured on the dev box with the cap in place over 318 shapes (long tokens, 4-byte characters and flag floods; whitespace, import and `from` floods; awk string, regex, escape, comment and newline floods; heredoc, here-string, line-continuation and printf-escape floods; floods of 31 program names joined by `;`, `|`, `&&`, newline, `||` and `|&`; wrapper and redirect floods; pipe-to-shell; interpreter stdin floods; trailing-comment, printf-format, `git -c` and gawk `/inet/` floods): 0.89 s in the analysis alone and 0.89 s through the watchdog, including the process start, on a shared box under other load (the timing sweep was 0.80 s / 0.85 s; five repeats of that shape took 0.79 to 0.89 s in the analysis and 0.84 to 0.89 s through the watchdog) (a quoted token of 4-byte characters in `python3 -c`, which shlex reads slowly). Every regex in the module (40 patterns) was also flooded at the cap with whitespace, repeated characters, repeated keywords and unterminated quotes (5,496 floods); the slowest search took 0.09 s, except `_PY_IMPORT_TAIL`, which the flood harness matches at every word end of one 128 K line (up to 10.7 s). The guard matches that pattern once per import statement and resumes after it; the same import floods through the whole guard took at most 0.27 s. Treat it as a best-effort guard that catches the common cases, not as a firewall. Built-in tool names that start with `browser_`, plus `WebFetch`/`web_fetch`, are blocked. The MCP-tool rule only matches names that start with `mcp__` and contain web, http, browser, fetch or search.
- **Intercept tools it does not know about.** Any other tool, including MCP tools that write files, runs as normal. An out-of-root path is queued as a block by the `tool_request` middleware, but that middleware cannot block by itself; the block is enforced only if the `pre_tool_call` hook runs.
- **Defend against malicious code or a determined agent.** Do not use it as a security boundary.

For isolation, use the host's sandbox (Claude Code or Cursor sandboxing), a container or a VM.

## Tools that bypass the copy

`execute_code`, `send_message`, `delegate_task`, and `cronjob` are blocked while Ghost Mode is on. They are not remapped into the ghost copy; they are blocked because Ghost Run cannot make them act on the copy. Each concurrent tool call keeps its own pending block slot (`tool_call_id`, or the calling thread when Hermes does not pass one), so one call cannot clear another’s block.

## Tests

```bash
pytest -q
```

## License

MIT — see `LICENSE`. No self-update. No secrets.

Built by Michael McClanahan (@tnvolman)
