# Changelog

## Unreleased

- README, `plugin.yaml` and the command text no longer say the real disk stays untouched or call Ghost Run a sandbox. They now state that terminal commands and Verify run on the host, name what is and is not isolated, and point to Claude Code or Cursor sandboxing, a container or a VM for real isolation. The `sandbox` catalog tag is removed.
- Network shell guard rewritten. It used to catch only `ls;curl x`. It now splits on `;`, `&&`, `||`, `|`, `&`, newlines, subshells, backticks and `$(...)`, sees through full paths, quoting, `sudo`/`env`/`timeout` wrappers, `bash -c` and `eval`, and checks git and package-manager subcommands and inline `python -c` / `node -e` code. It is still a best-effort denylist, not a sandbox.
- Apply no longer writes through a real-side hard link. It writes a temp file and moves it into place, and refuses targets that are symlinks, hard-linked, or under a symlinked directory.
- `apply` with no paths now lists the pending changes and needs `--all` (CLI and slash). A path that is not in the diff is skipped instead of copied anyway.
- Review follow-ups: wrappers fail closed on unknown long options and `env -S` strings are rescanned; python `-m` counts only before `-c`; `perl -M` and ruby `-r`/open-uri/net-http/socket are caught; the README names the shell-expansion evasions the guard misses.
- Apply walks the path with `O_NOFOLLOW` and `dir_fd` (Linux, macOS) so a parent swapped after the check cannot redirect the write. One path failing no longer aborts the batch: each path is reported as applied, refused, failed or skipped, with a summary line.
- Self-tamper names match case-insensitively. UI and message strings say "ghost copy", not "sandbox".
- Review follow-ups (round 3): wrapper parsing is work-capped and fails closed at the cap (including nested `sudo --a` padding); grouped short flags on `sudo`/`doas`/`env` are split; grouped/attached Python `-c`/`-m` and spaced `perl -M` are caught; `find -exec`, `busybox`, `parallel`, and `echo … | sh` are checked. A guard error blocks rather than raising. `browser_*` and `WebFetch` are blocked by name. On platforms without `dir_fd`/`O_NOFOLLOW`, Apply refuses the file write instead of a racy fallback.
- Review follow-ups (round 4): a shell `-c` is found after later options or `--`; inline spawn checks look for a spawn API and a network tool anywhere in the same snippet (no 240-character window); perl `system`/`exec`/`qx`/backticks/open-pipe to curl or wget are caught; `plugin.yaml` known_issues names the same network gaps as the README.
- Review follow-ups (round 5): value-taking shell flags (`-o`, `-O`, `--rcfile`, `--init-file`) before or after `-c` no longer hide the command; an unknown shell option fails closed. perl `system`/`exec` without parentheses, `system qw(…)`, and `exec {…}` are caught, and perl `open` has no distance window.
- Edits to `.ghost-run-test` and `.ghost-runignore` are rated HIGH, not LOW.

- Multi-file `patch(mode="patch")` headers are remapped into the ghost copy. A path that leaves the project blocks the call.
- Advisory notes use `ctx.llm.complete` inside Hermes. The OpenRouter fallback reads `OPENROUTER_API_KEY` only through `agent.secret_scope.get_secret`, and stays off when that module is missing. The main model key is not read.
- The loopback review page sends no CORS header. The session token is in the URL fragment and then the `X-Ghost-Run-Token` header; a query-string token is ignored and does not authenticate. The Desktop pane opens the printed URL with `ctx.os.openExternal` via `host.openWorkspace` (or `ctx.register({ area: 'panes' })` when that host method is absent).
- Requires Hermes `>=0.21.7`. Known limits are listed in `plugin.yaml`.
