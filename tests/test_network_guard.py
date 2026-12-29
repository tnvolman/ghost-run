"""Best-effort network shell guard. A denylist, not a sandbox."""

from __future__ import annotations

import time

import pytest

from ghost_run import network
from ghost_run.network import _command_reason_in_process as network_command_reason


@pytest.fixture
def uncapped(monkeypatch):
    """Lift the command-length cap so a test can time the linear scans themselves."""
    monkeypatch.setattr(network, "_MAX_COMMAND_CHARS", 10**9)

BLOCKED = [
    # the original single case
    "curl https://example.com",
    "ls;curl x",
    # separators with and without spaces
    "ls; curl x",
    "ls && curl x",
    "ls&&curl x",
    "ls || curl x",
    "ls | curl x",
    "echo a | curl -d @- x",
    "sleep 1 & curl x",
    "ls\ncurl x",
    "  curl x",
    "\tcurl x",
    # absolute / relative program paths
    "/usr/bin/curl x",
    "/usr/local/bin/wget x",
    "./curl x",
    # quoting and escaping tricks that the shell removes
    '"curl" x',
    "c''url x",
    "\\curl x",
    # wrappers and env assignments
    "sudo curl x",
    "sudo -u root curl x",
    "env curl x",
    "env FOO=1 curl x",
    "/usr/bin/env curl x",
    "FOO=bar curl x",
    "time curl x",
    "command curl x",
    "nohup curl x",
    "timeout 5 curl x",
    "nice -n 5 curl x",
    "xargs curl",
    "echo x | xargs -n1 curl",
    "exec curl x",
    # nested shells and eval
    "bash -c 'curl x'",
    'sh -c "ls && curl x"',
    "bash -lc 'wget x'",
    "eval curl x",
    'eval "wget x"',
    # subshells, command substitution, backticks, process substitution
    "(curl x)",
    "echo $(curl x)",
    "echo `curl x`",
    'echo "$(curl x)"',
    "x=$(curl x)",
    "cat <(curl x)",
    # control-flow keywords
    "if true; then curl x; fi",
    "while true; do curl x; done",
    # other network programs
    "wget x",
    "nc host 80",
    "ncat host 80",
    "netcat host 80",
    "socat - TCP:host:80",
    "ssh host",
    "scp a host:b",
    "rsync -a a host:b",
    "sftp host",
    "ftp host",
    "telnet host",
    "ping -c1 host",
    "dig example.com",
    "nslookup example.com",
    "gh pr list",
    "gh api /user",
    "aws s3 ls",
    "nmap host",
    # raw sockets through bash
    "cat < /dev/tcp/host/80",
    "exec 3<>/dev/tcp/host/80",
    # git
    "git clone https://example.com/r.git",
    "git fetch",
    "git pull",
    "git push origin main",
    "git -C sub push",
    "git -c http.x=y clone u",
    "git ls-remote origin",
    "git remote update",
    "git submodule update --init",
    "git remote add o u",
    "uv pip sync r.txt",
    "uv tool install x",
    # package managers
    "pip install x",
    "pip3 install x",
    "pip3.12 install x",
    "python3 -m pip install x",
    "uv pip install x",
    "uv add x",
    "uv sync",
    "uvx ruff",
    "pipx install x",
    "poetry add x",
    "npm install",
    "npm i x",
    "npm ci",
    "npm publish",
    "npm view x",
    "npx cowsay hi",
    "yarn add x",
    "pnpm add x",
    "pnpm dlx x",
    "bun add x",
    "cargo install x",
    "go get x",
    "gem install x",
    "brew install x",
    "apt-get install x",
    "apt update",
    "docker pull x",
    "docker push x",
    # inline interpreters
    "python -c 'import urllib.request as u; u.urlopen(\"http://x\")'",
    "python3 -c 'import requests; requests.get(\"http://x\")'",
    "python3 -c 'import socket; socket.create_connection((\"h\", 80))'",
    "python3.12 -c 'import http.client'",
    "python3 -c 'import httpx'",
    "python3 -m http.server 8000",
    "python3 -m urllib.request http://x",
    "node -e 'fetch(\"http://x\")'",
    "node -e \"require('https').get('http://x')\"",
    "ruby -e 'require \"net/http\"; Net::HTTP.get(URI(\"http://x\"))'",
    "perl -e 'use LWP::Simple; get(\"http://x\")'",
    "php -r 'file_get_contents(\"http://x\");'",
    "echo 'import urllib.request' | python3",
    "python3 - <<'EOF'\nimport socket\nEOF",
    "echo 'import urllib.request' | python3 -",
]

ALLOWED = [
    "",
    "ls",
    "ls -la && echo done",
    "ls; pwd",
    "cat README.md | head -20",
    "grep curl notes.txt",
    "grep -rn 'wget' .",
    "echo curl",
    "echo 'a && curl x'",
    'echo "run curl later"',
    "cat curl.txt",
    "ls /usr/bin/curlx",
    "git status",
    "git diff | head",
    "git log --oneline",
    'git commit -m "fix curl bug"',
    "git add -A && git commit -m x",
    "pytest -q",
    "python -m pytest",
    "python3 script.py",
    "python3 -c 'print(1)'",
    "python -c \"import os; print(os.getcwd())\"",
    "node -e 'console.log(1)'",
    "node script.js",
    "npm test",
    "npm run build",
    "pip list",
    "pip freeze",
    "uv run pytest",
    "make test",
    "rm -rf build; mkdir build",
    "echo $(date)",
    "echo `date`",
    "ssh-keygen -l -f key.pub",
    "hostname",
    "sudo ls",
    "cp a b && mv b c",
    "sed -i 's/a/b/' f.txt",
    "cd src && ls",
    "if true; then echo ok; fi",
    "bash -c 'echo hi'",
    "bash script.sh",
    "env FOO=1 ls",
    "git remote -v",
    "git submodule status",
    "uv pip list",
    "cargo build",
    "cargo test",
    "docker ps",
    "ls # curl x is a comment",
]


@pytest.mark.parametrize("command", BLOCKED)
def test_network_command_is_blocked(command: str):
    reason = network_command_reason(command)
    assert reason is not None, f"not blocked: {command!r}"
    assert "ghost-run: blocked network-touching shell command" in reason


@pytest.mark.parametrize("command", ALLOWED)
def test_non_network_command_passes(command: str):
    assert network_command_reason(command) is None, f"wrongly blocked: {command!r}"


def test_empty_inputs_pass_and_non_string_inputs_block():
    assert network_command_reason("   ") is None
    assert network_command_reason("") is None
    for bad in (None, 123, b"curl x", {"cmd": "curl x"}):
        reason = network_command_reason(bad)  # type: ignore[arg-type]
        assert reason and "not text" in reason, bad
    assert network_command_reason(["curl", "x"]) is not None  # type: ignore[arg-type]
    assert network_command_reason(["ls", "-la"]) is None  # type: ignore[arg-type]


# Outside single quotes the shell removes a backslash-newline, so ``cu\<NL>rl`` runs
# curl; inside single quotes it stays literal until an inner shell reads it.
LINE_CONTINUATION_BLOCKED = [
    "cu\\\nrl http://x",
    "echo hi; cu\\\nrl x",
    "\"cu\\\nrl\" http://x",
    "git \\\nclone x",
    "git cl\\\none x",
    "sh -c 'cu\\\nrl x'",
    "bash -c \"wg\\\net x\"",
    "python3 -c \"import so\\\ncket\"",
    "echo 'cu\\\nrl x' | sh",
]
LINE_CONTINUATION_ALLOWED = [
    "ls \\\n -la",
    "echo cu\\\nrl",
    "printf '%s' 'cu\\\nrl'",
    "grep -r \\\n curl src",
]


@pytest.mark.parametrize("command", LINE_CONTINUATION_BLOCKED)
def test_a_line_continuation_does_not_split_a_tool_name(command: str):
    assert network_command_reason(command) is not None, f"not blocked: {command!r}"


@pytest.mark.parametrize("command", LINE_CONTINUATION_ALLOWED)
def test_a_line_continuation_in_a_harmless_command_passes(command: str):
    assert network_command_reason(command) is None, f"wrongly blocked: {command!r}"


def test_unbalanced_quotes_do_not_crash_and_still_block():
    assert network_command_reason("echo 'oops; curl x") is None  # curl is inside the open quote
    assert network_command_reason("curl 'unterminated") is not None
    assert network_command_reason("ls 'unterminated") is None


def test_guard_is_documented_as_best_effort():
    import ghost_run.network as net

    doc = (net.__doc__ or "").lower()
    assert "best-effort" in doc
    assert "not a sandbox" in doc


KNOWN_BYPASSES = [
    "c=curl; $c x",
    "python3 script_that_fetches.py",
    "sh run_it.sh",
    "./fetch_things",
    "perl -e 'system(\"c\".\"url x\")'",
    "python3 -c \"import os;os.system('c'+'url x')\"",
    "python3 -c 'import os; getattr(os, \"sys\"+\"tem\")(\"curl x\")'",
    # Round 15: a variable that holds a tool name (with or without a
    # backslash-newline in the value) and a program read from a process
    # substitution. Sentinel's attack3 lists these as executing and allowed at
    # every head since e4594f3; they are named in README and plugin.yaml.
    "c='curl x'; sh -c \"$c\"",
    "c='cu\\\nrl x'; eval \"$c\"",
    "gawk -f <(echo 'BEGIN{system(\"curl x\")}')",
]


@pytest.mark.parametrize("command", KNOWN_BYPASSES)
def test_known_bypasses_are_not_caught_and_are_documented(command: str):
    # The guard reads the command text only. It cannot see what a script,
    # a variable or a compiled program does. This pins the limit so nobody
    # reads the denylist as isolation. Real isolation is the host sandbox.
    assert network_command_reason(command) is None


MORE_BLOCKED = [
    # N1: unknown long options on wrappers fail closed; env -S is rescanned
    "sudo --user bob curl x",
    "sudo --user=bob curl x",
    "sudo --preserve-env curl x",
    "env --unset A curl x",
    "env --chdir /tmp curl x",
    "env --ignore-environment curl x",
    "xargs --max-args 1 curl",
    "xargs --max-args=1 curl",
    "timeout --foreground 5 curl x",
    "timeout --signal=KILL 5 curl x",
    "nice --adjustment=5 curl x",
    "env -S 'curl http://x'",
    "env -S'curl http://x'",
    "env --split-string='wget http://x'",
    "env --split-string 'wget http://x'",
    "env -i -S 'FOO=1 curl x'",
    "sudo --user bob env --unset A curl x",
    # N2: -m only counts before -c; later -m is an argument to the code
    "python3 -c 'import socket' -m x",
    "python3 -c 'import urllib.request' -m pytest",
    "python3 -m http.server",
    "python3 -mhttp.server",
    # N3: perl -M and ruby -r / open-uri / net-http / socket
    "perl -MIO::Socket::INET -e 1",
    "perl -MLWP::Simple -e 1",
    "perl -MNet::FTP -e 1",
    "perl -MHTTP::Tiny -e 1",
    "perl -MSocket -e 1",
    "ruby -e 'require \"open-uri\"; URI.open(\"http://x\")'",
    "ruby -e 'require \"socket\"; TCPSocket.new(\"h\", 80)'",
    "ruby -rnet/http -e 1",
    "ruby -r net/http -e 1",
    "ruby -ropen-uri -e 1",
    "ruby -rsocket -e 1",
]

MORE_ALLOWED = [
    "sudo --user bob ls",
    "sudo --preserve-env ls -la",
    "env --unset A ls",
    "xargs --max-args 1 echo",
    "timeout --foreground 5 sleep 1",
    "env -S 'ls -la'",
    "python3 -m pytest -c conf.ini",
    "python3 -m json.tool f.json",
    "perl -MList::Util=sum -e 'print sum(1,2)'",
    "perl -MData::Dumper -e 1",
    "ruby -e 'puts 1'",
    "ruby -rjson -e 'puts 1'",
]


@pytest.mark.parametrize("command", MORE_BLOCKED)
def test_review_nit_commands_are_blocked(command: str):
    assert network_command_reason(command) is not None, f"not blocked: {command!r}"


@pytest.mark.parametrize("command", MORE_ALLOWED)
def test_review_nit_non_network_commands_pass(command: str):
    assert network_command_reason(command) is None, f"wrongly blocked: {command!r}"


# Shell expansion and encoding tricks the guard does not undo. Pinned so the
# README claim stays true: these are NOT caught.
EVASIONS = [
    "curl${IFS}x",
    "{curl,x}",
    "/usr/bin/cu?l x",
    "echo Y3VybCB4 | base64 -d | sh",
]


@pytest.mark.parametrize("command", EVASIONS)
def test_expansion_and_encoding_evasions_are_not_caught(command: str):
    assert network_command_reason(command) is None

# --- Round 3 (ENG N5–N8, Governor bounds / wrappers / honesty) ---

ROUND3_BLOCKED = [
    # N5: dummy long options past the 32-state cap must fail closed
    "sudo " + " ".join(f"--opt{i} v{i}" for i in range(41)) + " curl x",
    "env " + " ".join(f"--opt{i} v{i}" for i in range(41)) + " curl x",
    # N6: grouped short flags, including value-taking letters inside a cluster
    "sudo -Eu bob curl x",
    "sudo -nEu bob curl x",
    "doas -su bob curl x",
    "env -iS 'curl x'",
    "env -iS'curl x'",
    # N7: grouped Python short flags and code attached to -c / -m
    "python3 -Ic 'import socket'",
    "python3 -Ovc 'import socket'",
    "python3 -Om http.server",
    "python3 -Im http.server",
    "python3 -cimport socket",
    "python3 -Sc 'import socket'",
    # N8: perl -M / ruby -r with a space after the flag
    "perl -M IO::Socket::INET -e 1",
    "perl -m IO::Socket -e 1",
    "ruby -r socket -e 1",
    # Governor: find -exec, busybox, parallel, echo piped to a shell,
    # inline os.system/subprocess/child_process/asyncio.open_connection
    "find . -exec curl {} ;",
    "find . -execdir wget {} +",
    "busybox curl x",
    "parallel curl ::: x",
    "echo curl x | sh",
    "echo curl x | bash",
    "echo -n curl x | sh -s",
    "printf 'curl x\\n' | sh",
    "python3 -c 'import os; os.system(\"curl x\")'",
    "python3 -c 'import subprocess; subprocess.run([\"wget\", \"x\"])'",
    "python3 -c 'import asyncio; asyncio.open_connection(\"h\", 80)'",
    "node -e 'require(\"child_process\").exec(\"curl x\")'",
]

ROUND3_ALLOWED = [
    "sudo -E make",
    "sudo -nEu bob ls",
    "doas -su bob ls",
    "env -i ls",
    "env -iS 'ls -la'",
    "python3 -c 'print(1)'",
    "python3 -Sc 'print(1)'",
    "python3 -Ic 'print(1)'",
    "python3 -m pytest",
    "python3 -m pytest -c conf.ini",
    "perl -MList::Util -e 1",
    "ruby -rjson -e 'puts 1'",
    "busybox ls",
    "find . -name curl",
    "find . -exec ls {} ;",
    "parallel echo ::: a",
    "echo ls | sh",
    "echo curl",
    "python3 -c 'import subprocess; subprocess.run([\"ls\"])'",
]


@pytest.mark.parametrize("command", ROUND3_BLOCKED)
def test_round3_review_commands_are_blocked(command: str):
    assert network_command_reason(command) is not None, f"not blocked: {command!r}"


@pytest.mark.parametrize("command", ROUND3_ALLOWED)
def test_round3_safe_commands_still_pass(command: str):
    assert network_command_reason(command) is None, f"wrongly blocked: {command!r}"


def test_wrapper_parse_is_bounded_and_fails_closed():
    import time

    hostile = "sudo --a " * 200 + "curl x"
    start = time.process_time()
    reason = network_command_reason(hostile)
    elapsed = time.process_time() - start
    assert reason is not None, "padded nested wrappers must fail closed"
    assert elapsed < 0.5, f"200 nested wrappers took {elapsed:.3f}s"

    thousand = "sudo --a " * 500 + "curl x"
    start = time.process_time()
    reason = network_command_reason(thousand)
    elapsed = time.process_time() - start
    assert reason is not None
    assert elapsed < 0.5, f"1000-token hostile input took {elapsed:.3f}s"

    safe = " ".join(["echo", "ok"] * 500)
    start = time.process_time()
    reason = network_command_reason(safe)
    elapsed = time.process_time() - start
    assert reason is None, "a long safe command must not be a false positive"
    assert elapsed < 0.5, f"1000-token safe input took {elapsed:.3f}s"


def test_wrapper_caps_fail_closed_without_a_network_payload():
    """The work and state caps must themselves block. A trailing curl must not be why.

    Governor's mutation: the older stall test ended in ``curl x``, so it still
    passed after the caps were reverted. This shape ends in ``ls``. The call
    is joined with a 0.5 s deadline so a cap regression fails the test
    instead of hanging the suite.
    """
    import threading
    import time

    hostile = "sudo --a " * 200 + "ls"
    result = []

    def run():
        result.append(network_command_reason(hostile))

    start = time.process_time()
    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(0.5)
    elapsed = time.process_time() - start
    assert not thread.is_alive(), f"capped wrapper parse stalled ({elapsed:.3f}s)"
    assert result and result[0] is not None, "capped wrapper parse must fail closed even when the payload is ls"
    assert "wrapper-parse-limit" in result[0]


def test_guard_error_fails_closed(monkeypatch):
    import ghost_run.network as net

    def boom(*_a, **_k):
        raise RuntimeError("odd input")

    monkeypatch.setattr(net, "network_text_match", boom)
    reason = network_command_reason("ls")
    assert reason is not None
    assert "guard-error" in reason


@pytest.mark.parametrize(
    "tool_name",
    ["web_search", "browser_navigate", "browser_exec", "WebFetch", "web_fetch"],
)
def test_network_tool_names_are_blocked(tool_name: str):
    from ghost_run.network import is_network_tool

    assert is_network_tool(tool_name) is True


@pytest.mark.parametrize("tool_name", ["read_file", "terminal", "write_file", ""])
def test_non_network_tool_names_pass(tool_name: str):
    from ghost_run.network import is_network_tool

    assert is_network_tool(tool_name) is False


# --- Round 4 (Sentinel N9/N10, ENG N9 spawn window) ---

ROUND4_BLOCKED = [
    # N9: options or -- between shell -c and the command word
    "bash -c -x 'curl x'",
    "bash -c -- 'curl x'",
    "sh -c -- 'wget x'",
    "bash -xc 'curl x'",
    "bash -c -e -- 'curl x'",
    "bash -c -i 'curl x'",
    # N10: perl inline system/exec/backticks/qx/open-pipe
    "perl -e 'system(\"curl http://x\")'",
    "perl -e 'exec(\"wget x\")'",
    "perl -e '`curl x`'",
    "perl -e 'qx(curl x)'",
    "perl -e 'open(F, \"curl x |\")'",
    "perl -e 'open F, \"| wget x\"'",
    # ENG N9: spawn and tool name far apart in the same snippet
    "python3 -c 'import os; os.system(" + (" " * 300) + "\"curl x\")'",
]

ROUND4_ALLOWED = [
    "bash -c 'echo hi'",
    "bash -c -x 'ls'",
    "bash -c -- 'echo hi'",
    "git status",
    "git commit -m 'fix curl; wget'",
    "npm test",
    "pip list",
    "pytest -q",
    "python3 -c 'print(1)'",
    "python3 -c 'import subprocess; subprocess.run([\"ls\"])'",
    "find . -exec grep foo {} ;",
    "echo curl",
    "echo ls | sh",
    "echo hi | cat",
    "perl -e 'print 1'",
    "perl -e 'system(\"ls\")'",
]


@pytest.mark.parametrize("command", ROUND4_BLOCKED)
def test_round4_review_commands_are_blocked(command: str):
    assert network_command_reason(command) is not None, f"not blocked: {command!r}"


@pytest.mark.parametrize("command", ROUND4_ALLOWED)
def test_round4_safe_commands_still_pass(command: str):
    assert network_command_reason(command) is None, f"wrongly blocked: {command!r}"


# --- Round 5 (Sentinel N11 regression / N11b / N12, ENG N12 / N13) ---

ROUND5_BLOCKED = [
    # N11 regression: value-taking flags before -c (blocked at fc64618, allowed on a64de14)
    "bash -o posix -c 'curl x'",
    "bash -O extglob -c 'curl x'",
    "bash --rcfile /dev/null -c 'curl x'",
    "bash --init-file /dev/null -c 'curl x'",
    "env bash -o posix -c 'curl x'",
    "sudo bash --rcfile /tmp/x -c 'wget x'",
    "sudo bash -o posix -c 'curl x'",
    "env bash --init-file /dev/null -c 'curl x'",
    # N11b: the same family after -c
    "bash -c -o posix 'curl x'",
    "bash -c -O extglob 'curl x'",
    "env bash -c -o posix 'curl x'",
    "sudo bash -c -O extglob 'wget x'",
    # Fail closed: unknown option before -c, curl still in the remaining tokens
    "bash --unknown-opt -c 'curl x'",
    "bash --unknown-opt posix -c 'curl x'",
    "bash --unknown-opt curl x",
    # N12: perl system/exec without parentheses, qw, exec {…}
    "perl -e 'system \"curl x\"'",
    "perl -e 'system qw(curl x)'",
    "perl -e 'exec {\"curl\"} \"curl\", \"http://x\"'",
    "perl -e 'exec \"wget x\"'",
    # N13: perl open with no distance window
    "perl -e 'open(F, \"" + (" " * 300) + "curl x |\")'",
]

ROUND5_ALLOWED = [
    "bash -c 'echo hi'",
    "bash -c -x 'ls'",
    "bash -o posix -c 'ls'",
    "bash --rcfile /dev/null -c 'ls'",
    "bash -c -o posix 'ls'",
    "bash -O extglob -c 'ls'",
    "git status",
    "git commit -m 'fix curl; wget'",
    "npm test",
    "pip list",
    "pytest -q",
    "python3 -c 'print(1)'",
    "find . -exec grep foo {} ;",
    "echo curl",
    "echo ls | sh",
    "perl -e 'print 1'",
    "perl -e 'system \"ls\"'",
]


@pytest.mark.parametrize("command", ROUND5_BLOCKED)
def test_round5_review_commands_are_blocked(command: str):
    assert network_command_reason(command) is not None, f"not blocked: {command!r}"


@pytest.mark.parametrize("command", ROUND5_ALLOWED)
def test_round5_safe_commands_still_pass(command: str):
    assert network_command_reason(command) is None, f"wrongly blocked: {command!r}"


# Every command that the fc64618 suite already required to be blocked must
# still be blocked (the N11 walk must not reopen those cases).
_FC64618_STILL_BLOCKED = BLOCKED + MORE_BLOCKED + ROUND3_BLOCKED


@pytest.mark.parametrize("command", _FC64618_STILL_BLOCKED)
def test_fc64618_block_cases_still_block(command: str):
    assert network_command_reason(command) is not None, f"regression, no longer blocked: {command!r}"


def test_hundred_thousand_character_input_finishes_quickly():
    import time

    command = "echo " + ("a" * 100_000) + "; curl x"
    start = time.perf_counter()
    reason = network_command_reason(command)
    elapsed = time.perf_counter() - start
    assert reason is not None
    assert elapsed < 0.5, f"100k-character input took {elapsed:.3f}s"

# --- Round 6 (ENG N14 / Governor B1': clustered o/O before -c) ---

_SHELL_PREFIXES = [
    "bash",
    "sh",
    "dash",
    "zsh",
    "busybox sh",
    "env bash",
    "sudo bash",
]

_N14_FLAG_FORMS = [
    "-euo pipefail -c 'curl x'",
    "-eo pipefail -c 'curl x'",
    "-xeuo pipefail -c 'curl x'",
    "-Eeuo pipefail -c 'curl x'",
    "-uo pipefail -c 'curl x'",
    "-oe pipefail -c 'curl x'",
    "-ou pipefail -c 'curl x'",
    "-eO extglob -c 'curl x'",
    "-euO extglob -c 'curl x'",
    "-oO a b -c 'curl x'",
    "-euo pipefail -x -c 'curl x'",
    "-euo pipefail -o errexit -c 'curl x'",
    "-O extglob -euo pipefail -c 'curl x'",
]

ROUND6_BLOCKED = [
    f"{prefix} {flags}"
    for prefix in _SHELL_PREFIXES
    for flags in _N14_FLAG_FORMS
] + [
    # Fail-closed when the token after o/O is itself an option. bash -O -c
    # exits 2 (not a bypass); zsh -O is --continueonerror and does run curl.
    # We block both, and the zsh attached-value form -eopipefail -c.
    "bash -O -c 'curl x'",
    "zsh -O -c 'curl x'",
    "zsh -eopipefail -c 'curl x'",
    "bash +euo pipefail -c 'curl x'",
    # Interpreter checks that match an existing pattern (bundled -e, spawn, asyncio)
    "perl -le 'system(\"curl x\")'",
    "perl -ne 'system(\"curl x\")'",
    "ruby -e 'system(\"curl x\")'",
    "ruby -e 'exec(\"curl x\")'",
    "php -r 'system(\"curl x\");'",
    "php -r 'exec(\"curl x\");'",
    "lua -e 'os.execute(\"curl x\")'",
    "node -pe \"require('child_process').execSync('curl x')\"",
    "node -pe \"fetch('http://x')\"",
    "python3 -c 'import asyncio;asyncio.open_unix_connection(1)'",
    "python3 -c 'import asyncio;asyncio.start_server(1)'",
]

ROUND6_ALLOWED = [
    "bash script.sh",
    "bash script.sh curl",
    "bash -lc 'npm test'",
    "sh -c 'make'",
    "bash -e -c 'pytest'",
    "bash -euo pipefail script.sh",
    "bash -o pipefail script.sh",
    "bash --norc script.sh",
    "bash -s -- curl",
    "bash -euo pipefail -c 'make test'",
    "bash --rcfile ~/.bashrc -c 'ls'",
    "bash -lc 'ls'",
    "bash -c 'npm test'",
    "bash -c 'echo hi'",
    "perl -e 'print \"use ssh keys\"'",
    "perl -e 'system(\"ls\")'",
    "perl -pe 's/ncat/x/g'",
    "git status",
]


@pytest.mark.parametrize("command", ROUND6_BLOCKED)
def test_round6_review_commands_are_blocked(command: str):
    assert network_command_reason(command) is not None, f"not blocked: {command!r}"


@pytest.mark.parametrize("command", ROUND6_ALLOWED)
def test_round6_safe_commands_still_pass(command: str):
    assert network_command_reason(command) is None, f"wrongly blocked: {command!r}"


# Every command the a64de14/round-5 suite already required to be blocked
# must still be blocked after the N14 walk.
_A64DE14_STILL_BLOCKED = ROUND5_BLOCKED


@pytest.mark.parametrize("command", _A64DE14_STILL_BLOCKED)
def test_a64de14_block_cases_still_block(command: str):
    assert network_command_reason(command) is not None, f"regression, no longer blocked: {command!r}"


# Every command the f7093a2 / round-6 suite already required to be blocked
# must still be blocked after the round-7 walk.
_A4F7B9F_STILL_BLOCKED = ROUND6_BLOCKED


@pytest.mark.parametrize("command", _A4F7B9F_STILL_BLOCKED)
def test_a4f7b9f_block_cases_still_block(command: str):
    assert network_command_reason(command) is not None, f"regression, no longer blocked: {command!r}"



def _assert_cap_blocks(command: str, monkeypatch, **caps):
    import threading
    import time

    import ghost_run.network as net

    for name, value in caps.items():
        monkeypatch.setattr(net, name, value)
    result = []

    def run():
        result.append(network_command_reason(command))

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(0.5)
    assert not thread.is_alive(), "wrapper parse stalled with the remaining cap in place"
    assert result and result[0] is not None
    assert "wrapper-parse-limit" in result[0]


def test_depth_cap_alone_fails_closed(monkeypatch):
    """Nested sudo --a padding hits _MAX_DEPTH even when state/work caps are raised."""
    _assert_cap_blocks(
        "sudo --a " * 200 + "ls",
        monkeypatch,
        _MAX_WRAPPER_STATES=10**9,
        _MAX_WRAPPER_WORK=10**9,
    )


def test_work_cap_alone_fails_closed(monkeypatch):
    """One sudo plus many unknown long options hits _MAX_WRAPPER_WORK alone."""
    _assert_cap_blocks(
        "sudo " + "--a " * 200 + "ls",
        monkeypatch,
        _MAX_DEPTH=10**9,
        _MAX_WRAPPER_STATES=10**9,
    )


def test_state_cap_alone_fails_closed(monkeypatch):
    """The same flat shape hits _MAX_WRAPPER_STATES when work and depth are raised."""
    _assert_cap_blocks(
        "sudo " + "--a " * 200 + "ls",
        monkeypatch,
        _MAX_DEPTH=10**9,
        _MAX_WRAPPER_WORK=10**9,
    )

# --- Round 7 (docs honesty, pipe-to-shell, wrappers, interpreter APIs) ---

ROUND7_BLOCKED = [
    # N16 / Governor 2: pipe-to-shell with value flags and wrappers
    "echo 'curl x' | bash -o pipefail",
    "echo 'curl x' | bash -euo pipefail",
    "echo 'curl x' | bash -O extglob",
    "echo 'curl x' | bash --rcfile /dev/null",
    "echo 'curl x' | env bash",
    "echo 'curl x' | sudo bash",
    "echo 'curl x' | bash -s -- a b",
    "echo 'curl x' | env bash -euo pipefail",
    "echo 'curl x' | sudo bash -euo pipefail",
    # Governor 1: wrapper value flags
    "stdbuf -o L bash -c 'curl x'",
    "exec -a x bash -c 'curl x'",
    # Governor 3: more shells
    "csh -c 'curl x'",
    "tcsh -c 'curl x'",
    "rbash -c 'curl x'",
    "fish -c 'curl x'",
    # N18: sudo -s/-i, su -c, script -c, strace, chroot, awk system
    "sudo -s 'curl x'",
    "sudo -i 'curl x'",
    "su -c 'curl x'",
    "script -c 'curl x'",
    "script -qc 'curl x'",
    "strace curl x",
    "chroot / curl x",
    "awk 'BEGIN{system(\"curl x\")}'",
    # N15: python spawn aliases and extra APIs
    "python3 -c '__import__(\"os\").system(\"curl x\")'",
    "python3 -c 'from os import system as s; s(\"curl x\")'",
    "python3 -c 'import pty; pty.spawn([\"curl\",\"x\"])'",
    "python3 -c 'import os; os.posix_spawn(\"/usr/bin/curl\", [\"curl\",\"x\"])'",
    "python3 -c 'import ctypes; ctypes.CDLL(None).system(b\"curl x\")'",
    "python3 -c 'import asyncio; asyncio.create_subprocess_exec(\"curl\",\"x\")'",
    "python3 -c 'import asyncio; asyncio.create_subprocess_shell(\"curl x\")'",
    # Governor 4 / N17: ruby/php/lua/node/bun
    "ruby -e '%x(curl x)'",
    "ruby -e '%x{curl x}'",
    "ruby -e 'IO.popen(\"curl x\")'",
    "ruby -e 'spawn(\"curl x\")'",
    "php -r 'popen(\"curl x\",\"r\");'",
    "php -r 'proc_open(\"curl x\", [], $p);'",
    "lua -e 'io.popen(\"curl x\")'",
    "node -e \"require('dns')\"",
    "node -e \"import('https')\"",
    "bun -e \"fetch('http://x')\"",
]

ROUND7_ALLOWED = [
    "echo ls | sh",
    "echo ls | bash",
    "echo ls | bash -euo pipefail",
    "echo ls | env bash",
    "sudo -s 'ls'",
    "su -c 'ls'",
    "script -c 'ls'",
    "strace ls",
    "chroot / ls",
    "awk 'BEGIN{print 1}'",
    "bun test",
    "bash script.sh",
    "bash -lc 'npm test'",
    "sh -c 'make'",
    "bash -e -c 'pytest'",
    "bash -euo pipefail script.sh",
    "python3 -c 'print(1)'",
    "perl -e 'system(\"ls\")'",
    "git status",
]


@pytest.mark.parametrize("command", ROUND7_BLOCKED)
def test_round7_review_commands_are_blocked(command: str):
    assert network_command_reason(command) is not None, f"not blocked: {command!r}"


@pytest.mark.parametrize("command", ROUND7_ALLOWED)
def test_round7_safe_commands_still_pass(command: str):
    assert network_command_reason(command) is None, f"wrongly blocked: {command!r}"


# --- Round 8 (lone dash, awk flags, aliased imports, su/script operands, scaling) ---

ROUND8_BLOCKED = [
    # N20: ``-`` ends the options and the shell reads stdin
    "echo 'curl x' | bash -",
    "echo 'curl x' | sh -",
    "echo 'curl x' | bash -e -",
    "echo 'curl x' | bash -ex -",
    "echo 'curl x' | bash -euo pipefail -",
    "echo 'curl x' | sudo bash -",
    "echo 'curl x' | env bash -",
    # N20 extras: su and sudo -s/-i with no command read the script from stdin
    "echo 'curl x' | su",
    "echo 'curl x' | su root",
    "echo 'curl x' | su -s /bin/bash",
    "echo 'curl x' | sudo -s",
    "echo 'curl x' | sudo -i",
    "echo 'curl x' | sudo --shell",
    "echo 'curl x' | sudo -u root -s",
    # N21: awk flags that take a value
    "awk -v a=1 'BEGIN{system(\"curl x\")}'",
    "awk -v a=1 -v b=2 'BEGIN{system(\"curl x\")}'",
    "gawk -v a=1 'BEGIN{system(\"curl x\")}'",
    "awk -va=1 'BEGIN{system(\"curl x\")}'",
    "awk -F : 'BEGIN{system(\"curl x\")}'",
    "awk -F: 'BEGIN{system(\"curl x\")}'",
    "awk -F, -v OFS=, 'BEGIN{system(\"curl x\")}'",
    "awk -W posix 'BEGIN{system(\"curl x\")}'",
    "awk -i inplace 'BEGIN{system(\"curl x\")}'",
    "gawk -l xml 'BEGIN{system(\"curl x\")}'",
    "awk --assign a=1 'BEGIN{system(\"curl x\")}'",
    "awk --field-separator : 'BEGIN{system(\"curl x\")}'",
    "awk -f prog.awk -e 'BEGIN{system(\"curl x\")}'",
    "awk -E prog.awk -e 'BEGIN{system(\"curl x\")}'",
    "awk -f prog.awk 'BEGIN{system(\"curl x\")}'",
    "awk --file prog.awk --source 'BEGIN{system(\"curl x\")}'",
    "awk --include inc.awk --source 'BEGIN{system(\"curl x\")}'",
    "gawk --load xml --source 'BEGIN{system(\"curl x\")}'",
    "awk --exec prog.awk --source 'BEGIN{system(\"curl x\")}'",
    "awk --field-separator=: 'BEGIN{system(\"curl x\")}'",
    "awk --assign=a=1 'BEGIN{system(\"curl x\")}'",
    "awk -e 'BEGIN{system(\"curl x\")}'",
    "awk -e'BEGIN{system(\"curl x\")}'",
    "awk -e 'x=1' -e 'BEGIN{system(\"curl x\")}'",
    "awk --source 'BEGIN{system(\"curl x\")}'",
    "awk --source='BEGIN{system(\"curl x\")}'",
    "awk -- 'BEGIN{system(\"curl x\")}'",
    "awk -v c=curl 'BEGIN{system(c \" x\")}'",
    # N21 extras: output pipe and getline from a command
    "awk '{print | \"curl x\"}'",
    "awk -F: '{print|\"curl x\"}'",
    "awk 'BEGIN{\"curl x\" | getline}'",
    "gawk 'BEGIN{\"curl x\" |& getline x}'",
    # fish -C runs a command, and hides -c from the walk
    "fish -C x -c 'curl x'",
    "fish -C 'curl x'",
    "fish --init-command 'curl x'",
    "fish --init-command='curl x'",
    "fish -C'curl x'",
    # N23: -c after the user or file operand
    "su root -c 'curl x'",
    "su - root -c 'curl x'",
    "su -l root -c 'curl x'",
    "su user -s /bin/sh -c 'curl x'",
    "su root -lc 'curl x'",
    "su root -c'curl x'",
    "su root --command='curl x'",
    "su root --command 'curl x'",
    "script /dev/null -c 'curl x'",
    "script out.txt -qc 'curl x'",
    "script out.txt --command 'curl x'",
    "script out.txt --command='curl x'",
    # versioned interpreters
    "lua5.4 -e 'io.popen(\"curl x\")'",
    "luajit -e 'os.execute(\"wget x\")'",
    "php8.2 -r 'system(\"curl x\");'",
    "ruby3.2 -e 'system(\"curl x\")'",
    "ruby3.2 -rnet/http -e1",
    "perl5.38 -e 'system(\"curl x\")'",
    "perl5.38 -MIO::Socket -e1",
    # php -nr, lua -l
    "php -nr 'system(\"curl x\");'",
    "lua -l socket -e1",
    "lua -lsocket -e1",
    # N25 / low gaps: node, bun, ruby, php
    "node -e 'import \"https\"'",
    "node --input-type=module -e 'import \"https\"'",
    "node -e \"require('dns/promises')\"",
    "node -e \"require('node:dns/promises')\"",
    "node -e \"import('dns/promises')\"",
    "node -e \"require('http2')\"",
    "node --input-type=module -e 'import h from \"https\"'",
    "bun -e \"Bun.spawn(['curl','x'])\"",
    "bun -e \"Bun.spawnSync(['curl','x'])\"",
    "bunx curl x",
    "ruby -e '%x<curl x>'",
    "ruby -e '%x|curl x|'",
    "ruby -e '%x!curl x!'",
    "php -r 'pcntl_exec(\"/usr/bin/curl\",[\"x\"]);'",
    # N22: aliased and indirect python spawns
    "python3 -c 'import subprocess as sp; sp.run([\"curl\",\"x\"])'",
    "python3 -c 'from subprocess import run; run([\"curl\",\"x\"])'",
    "python3 -c 'from subprocess import *; call([\"wget\",\"x\"])'",
    "python3 -c 'from subprocess import Popen as P; P([\"curl\",\"x\"])'",
    "python3 -c '__import__(\"subprocess\").run([\"curl\",\"x\"])'",
    "python3 -c '__import__(\"pty\").spawn([\"curl\",\"x\"])'",
    "python3 -c 'import pty as p; p.spawn([\"curl\",\"x\"])'",
    "python3 -c 'from pty import spawn; spawn([\"curl\",\"x\"])'",
    "python3 -c 'import pexpect; pexpect.spawn(\"curl x\")'",
    "python3 -c 'import pexpect as px; px.run(\"curl x\")'",
    "python3 -c 'from asyncio import create_subprocess_exec as c; c(\"curl\")'",
    "python3 -c 'from subprocess import check_output as co; co([\"curl\",\"x\"])'",
    "python3 -c 'from subprocess import run as r; r([\"curl\",\"x\"])'",
    "python3 -c 'import ctypes; getattr(ctypes.CDLL(None), \"sys\"+\"tem\")(b\"curl x\")'",
    "python3 -c 'import os; os.execl(\"/usr/bin/curl\",\"curl\",\"x\")'",
    "python3 -c 'import os; os.execlp(\"curl\",\"curl\",\"x\")'",
    "python3 -c 'from os import execvp; execvp(\"curl\",[\"curl\"])'",
    "python3 -c 'import os; os.spawnlp(0,\"curl\",\"curl\")'",
    # N26: one form per spawn token, none of them containing the word system
    "python3 -c 'import subprocess; subprocess.run([\"curl\",\"x\"])'",
    "python3 -c 'import os; os.popen(\"curl x\")'",
    "python3 -c 'import pty; pty.spawn([\"curl\",\"x\"])'",
    "python3 -c 'import asyncio; asyncio.create_subprocess_exec(\"curl\")'",
    "python3 -c 'import os; os.posix_spawn(\"/usr/bin/curl\",[\"curl\"],{})'",
    "python3 -c 'import os; os.posix_spawnp(\"curl\",[\"curl\"],{})'",
    "python3 -c 'import ctypes; ctypes.CDLL(None).execvp(b\"curl\",None)'",
]

ROUND8_ALLOWED = [
    "echo ls | bash -",
    "echo ls | sudo -s",
    "echo ls | su root",
    "echo 'curl x' | bash - script.sh",
    "echo 'curl x' | su -c ls",
    "echo 'curl x' | su root -c ls",
    "echo 'curl x' | sudo -s ls",
    "echo 'curl x' | sudo ls",
    "awk -v a=1 '{print $1}' f",
    "awk -F : '{print $1}' /etc/passwd",
    "awk -F: '{print $1}' /etc/passwd",
    "awk -v c=ls 'BEGIN{system(c)}'",
    "awk -v c=curl '{print c}' f",
    "awk -f prog.awk data.txt",
    "awk -i inplace '{print}' f",
    "awk '/curl|wget/ {print}' log.txt",
    "awk '$0 ~ \"curl|wget\" {print}' log.txt",
    "awk '{print | \"sort\"}' f",
    "awk 'BEGIN{\"date\" | getline d; print d}'",
    "fish -C 'set -x A b' -c 'ls'",
    "fish -c 'ls'",
    "fish script.fish",
    "su root -c 'ls'",
    "su root",
    "script /dev/null -c 'make test'",
    "script out.txt",
    "lua5.4 -e 'print(1)'",
    "luajit -e 'print(1)'",
    "php8.2 -r 'echo 1;'",
    "php -nr 'echo 1;'",
    "ruby3.2 -e 'puts 1'",
    "perl5.38 -e 'print 1'",
    "lua -l mylib -e 'x()'",
    "node -e 'import \"fs\"'",
    "node -e \"require('path')\"",
    "bun -e \"Bun.spawn(['ls'])\"",
    "node -e \"require('child_process').execSync('ls')\"",
    "ruby -e 'puts \"%x\" % 255'",
    "php -r 'printf(\"%x\", 255);'",
    "python3 -c 'import subprocess; print(\"curl docs\")'",
    "python3 -c 'import subprocess as sp; print(\"curl docs\")'",
    "python3 -c 'from subprocess import run; print(\"curl docs\")'",
    "python3 -c 'from subprocess import run; run([\"git\",\"status\"])'",
    "python3 -c 'import os; os.execv(\"/bin/ls\",[\"ls\"])'",
    "python3 -c 'import pty as p; print(\"curl docs\")'",
    "python3 -c 'import pty as p; p.openpty(); print(\"curl docs\")'",
    "python3 -c 'import os; print(\"curl docs\", os.getcwd())'",
]


@pytest.mark.parametrize("command", ROUND8_BLOCKED)
def test_round8_review_commands_are_blocked(command: str):
    assert network_command_reason(command) is not None, f"not blocked: {command!r}"


@pytest.mark.parametrize("command", ROUND8_ALLOWED)
def test_round8_safe_commands_still_pass(command: str):
    assert network_command_reason(command) is None, f"wrongly blocked: {command!r}"


@pytest.mark.parametrize("command", ROUND7_BLOCKED + ROUND6_BLOCKED + ROUND5_BLOCKED)
def test_1c3d9ee_block_cases_still_block(command: str):
    assert network_command_reason(command) is not None, f"regressed: {command!r}"


def test_unclassifiable_cluster_fails_closed_in_pipe_to_shell():
    """``-oe`` cannot be classified, so the walk treats the shell as bare even with a script file."""
    assert network_command_reason("echo 'curl x' | bash -oe pipefail script.sh") is not None
    assert network_command_reason("echo ls | bash -oe pipefail script.sh") is None


def test_value_flag_without_a_value_fails_closed_in_pipe_to_shell():
    """``-o`` followed by another option has no value, so the shell is treated as bare."""
    assert network_command_reason("echo 'curl x' | bash -o -x script.sh") is not None
    assert network_command_reason("echo ls | bash -o -x script.sh") is None


def test_capped_wrapper_parse_fails_closed_in_pipe_to_shell():
    """The pipe-to-shell pass shares the wrapper budget, so a long pipeline hits the cap there."""
    stages = " | ".join(["sudo ls"] * 40)
    command = "echo 'curl x' | " + stages + " | bash script.sh"
    assert network_command_reason(command) is not None
    assert network_command_reason(command.replace("curl x", "ls")) is None


@pytest.mark.usefixtures("uncapped")
def test_long_pipe_to_shell_input_is_not_quadratic():
    """N24: 500 KB piped to a shell took about 18 s at 1c3d9ee (quadratic re-tokenizing)."""
    import time

    big = "A" * 500_000
    for command in (
        f"echo {big} | bash -euo pipefail",
        f"echo {big} | bash -",
        f"echo {big} | sudo bash -euo pipefail",
    ):
        start = time.process_time()
        assert network_command_reason(command) is None
        assert time.process_time() - start < 2.0, "long token scales badly"


def test_blank_split_matches_shlex_when_there_are_no_special_characters():
    """The fast tokenizer path must agree with shlex on text without quotes, backslashes or #."""
    import shlex

    from ghost_run.network import _tokens

    for text in ("a b  c", "a\tb\nc", " lead trail ", "x", "", "curl   -s\tx", "a=b c=d e"):
        assert _tokens(text) == shlex.split(text, comments=True, posix=True)


def test_one_segment_is_tokenized_once_across_the_checks(monkeypatch):
    """The per-stage check, the pipe-to-shell check and the echo rescan share one shlex pass."""
    import shlex

    from ghost_run import network

    calls = []
    real = shlex.split

    def counting(text, *args, **kwargs):
        calls.append(text)
        return real(text, *args, **kwargs)

    network._tokens_cached.cache_clear()
    monkeypatch.setattr(network.shlex, "split", counting)
    assert network_command_reason("echo 'a b' | bash -euo pipefail") is None
    assert [c for c in calls if "'" in c] == ["echo 'a b'"]


ROUND9_BLOCKED = [
    # N28: ``--`` does not hide su's -c, and runuser is a su-style wrapper
    "su root -- -c 'curl x'",
    "su -- root -c 'curl x'",
    "su root -s /bin/sh -- -c 'curl x'",
    "runuser root -c 'curl x'",
    "runuser -l root -c 'curl x'",
    "runuser -u root curl x",
    "runuser -u root -- curl x",
    "runuser --user root curl x",
    "runuser --command='curl x' root",
    # N29: a redirect after a bare shell is not a script path
    "echo 'curl x' | bash 2>&1",
    "echo 'curl x' | bash - 2>&1",
    "echo 'curl x' | bash >/dev/null",
    "echo 'curl x' | bash > /dev/null",
    "echo 'curl x' | bash > out.txt 2>&1",
    "echo 'curl x' | sh 2>/dev/null",
    "echo 'curl x' | sudo bash 2>&1",
    "echo 'curl x' | bash -s 2>&1",
    # N29: stdin spelled as a path
    "echo 'curl x' | sh /dev/stdin",
    "echo 'curl x' | bash /dev/stdin",
    "echo 'curl x' | bash /dev/fd/0",
    "echo 'curl x' | bash /proc/self/fd/0",
    "echo 'curl x' | bash -- /dev/stdin",
    "echo 'curl x' | bash -e /dev/stdin",
    # N29: awk reads its program from stdin
    "echo 'BEGIN{system(\"curl x\")}' | awk -f -",
    "echo 'BEGIN{system(\"curl x\")}' | awk -f /dev/stdin",
    "echo 'BEGIN{system(\"curl x\")}' | awk --file=-",
    "echo 'BEGIN{system(\"curl x\")}' | awk --file /dev/stdin",
    "echo 'BEGIN{print | \"curl x\"}' | gawk -f -",
    "printf 'BEGIN{system(\"curl x\")}' | awk -v a=1 -f -",
    # N29: more wrappers
    "taskset 1 curl x",
    "taskset -c 0 curl x",
    "taskset -c 0,1 curl x",
    "taskset --cpu-list 0 curl x",
    "chrt 1 curl x",
    "chrt -f 1 curl x",
    "chrt -r 10 curl x",
    "setpriv --reuid=1 curl x",
    "setpriv --reuid 1 --regid 1 --clear-groups curl x",
    "systemd-run curl x",
    "systemd-run --scope curl x",
    "systemd-run -p MemoryMax=1G curl x",
    "systemd-run --user -E A=b curl x",
    "echo 'curl x' | runuser",
    "echo 'curl x' | runuser root",
    # N30: python forms
    "python3 -c 'import importlib; importlib.import_module(\"subprocess\").run([\"curl\", \"x\"])'",
    "python3 -c 'import importlib; importlib.import_module( \"subprocess\" ).run([\"curl\"])'",
    "python3 -c 'import importlib; m = importlib.import_module(\"pexpect\"); m.run(\"curl x\")'",
    "python3 -c 'from subprocess import (\n    run,\n)\nrun([\"curl\", \"x\"])'",
    "python3 -c 'from subprocess import (run, Popen)\nrun([\"curl\"])'",
    "python3 -c 'from subprocess import (Popen as P,\n  run as r)\nr([\"curl\"])'",
    "python3 -c 'import subprocess; subprocess . run([\"curl\", \"x\"])'",
    "python3 -c 'import subprocess; subprocess\n.run([\"curl\"])'",
    "python3 -c 'import subprocess as s; s . run([\"curl\"])'",
    "python3 -c 'from pty import *; spawn([\"curl\", \"x\"])'",
    "python3 -c 'from pty import (spawn); spawn([\"curl\"])'",
    "python3 -c 'from pty import (\n  spawn,\n)\nspawn([\"curl\"])'",
    "python3 -c 'from pty import spawn as sp; sp([\"curl\"])'",
    "python3 -c 'import pty; pty . spawn([\"curl\"])'",
    "python3 -c 'import pty; pty\n.spawn([\"curl\"])'",
    "python3 -c 'from subprocess import (" + "a, " * 3000 + "run)\nrun([\"curl\"])'",
    "python3 -c 'import asyncio; asyncio.get_event_loop().subprocess_exec(f, \"curl\", \"x\")'",
    "python3 -c 'loop.subprocess_shell(f, \"curl x\")'",
    "python3 -c 'import sh; sh.curl(\"x\")'",
    "python3 -c 'from sh import curl; curl(\"x\")'",
    "python3 -c 'import sh as s; s.curl(\"x\")'",
    "python3 -c 'from plumbum import local; local[\"curl\"][\"x\"]()'",
    "python3 -c 'import plumbum; plumbum.local[\"curl\"]()'",
    "python3 -c '__import__(\"subprocess\").run([\"curl\"])'",
    # N31: awk
    "original-awk 'BEGIN{system(\"curl x\")}'",
    "awk 'BEGIN{cmd = \"curl x\"; cmd | getline r}'",
    "awk 'BEGIN{cmd=\"curl x\"; while ((cmd | getline l) > 0) print l}'",
    "awk '{c=\"curl x\"; print | c}'",
    "awk '{c = \"curl x\"; print |& c}'",
    "awk -v cmd=curl 'BEGIN{print 1 | cmd}'",
    "awk -v cmd='curl x' 'BEGIN{cmd | getline}'",
    "awk --assign cmd=curl 'BEGIN{print 1 | cmd}'",
    "awk -vcmd=curl 'BEGIN{print 1 | cmd}'",
    "awk 'BEGIN{print \"curl x\" | \"sh\"}'",
    "awk 'BEGIN{print \"curl x\" | \"bash -s\"}'",
    "awk 'BEGIN{print \"curl x\" | \"/bin/sh\"}'",
    "gawk 'BEGIN{print \"x\" |& \"/inet/tcp/0/example.com/80\"}'",
    "gawk 'BEGIN{\"/inet/tcp/0/example.com/80\" |& getline x}'",
    "gawk 'BEGIN{s = \"/inet/tcp/0/example.com/80\"; print \"x\" |& s}'",
    "awk -v s=/inet/tcp/0/h/80 'BEGIN{print 1 |& s}'",
    "awk --exec 'BEGIN{system(\"curl x\")}'",
    "gawk --exec='BEGIN{system(\"curl x\")}'",
    "awk-5.1 'BEGIN{system(\"curl x\")}'",
    # N32: ruby
    "ruby -e '%x%curl x%'",
    "ruby -e '%x\ncurl x\n'",
    "ruby -e '%x|curl x|'",
    "ruby -e '%x!curl x!'",
    "ruby -e '%x[curl x]'",
    "ruby -e '%x(curl x)'",
    "ruby -e 'Kernel.`(\"curl x\")'",
    "ruby -e 'puts `curl x`'",
    "ruby -e 'Kernel.send(:`, \"curl x\")'",
    "ruby -e 'Kernel.send(:system, \"curl x\")'",
    # N33: pins for forms that were already caught
    "awk --assign c=curl 'BEGIN{system(c)}'",
    "awk --assign=c=curl 'BEGIN{system(c)}'",
    "python3 -c 'from subprocess import *; run([\"curl\"])'",
    "python3 -c 'from subprocess import *; Popen([\"curl\"])'",
    "python3 -c 'from subprocess import *; check_output([\"curl\"])'",
    "python3 -c 'from subprocess import *; check_call([\"curl\"])'",
    "python3 -c 'from subprocess import *; call([\"curl\"])'",
    "python3 -c 'from subprocess import *; getoutput(\"curl x\")'",
    "python3 -c 'from subprocess import *; getstatusoutput(\"curl x\")'",
    "python3 -c 'from subprocess import run as r\nr([\"curl\"])'",
    "python3 -c 'import subprocess as sp; sp.run([\"curl\"])'",
    "python3 -c 'import pexpect as p; p.run(\"curl x\")'",
    "python3 -c 'import pty as p; p.spawn([\"curl\"])'",
    # Governor: interpreter names and quoting
    "python3.13t -c 'import socket'",
    "python3.13t -c 'import subprocess; subprocess.run([\"curl\"])'",
    "python3.12d -c 'import socket'",
    "python3-12 -c 'import socket'",
    "pypy3.10 -c 'import socket'",
    "php-8.2 -r 'system(\"curl x\");'",
    "php8.2 -r 'system(\"curl x\");'",
    "ruby3.2 -e 'system(\"curl x\")'",
    "jruby -e 'system(\"curl x\")'",
    "perl-5.38 -e 'system(\"curl x\")'",
    "lua-5.4 -e 'os.execute(\"curl x\")'",
    "pypy-3.10 -c 'import socket'",
    "node -e 'require(`tls`)'",
    "node -e 'import(`dgram`)'",
    "node -e 'import`tls`'",
    "node -e 'import( `net` )'",
    "echo '\"' 'BEGIN{print | \"curl x\"}' | awk -f -",
    "echo 'BEGIN{system(' '\"curl x\")}' | awk -f -",
    "awk 'BEGIN{\"echo \\\"curl x\" | getline}'",
    "ruby-3.2 -e 'system(\"curl x\")'",
    "perl5.38 -e 'system(\"curl x\")'",
    "lua5.4 -e 'os.execute(\"curl x\")'",
    "luajit-2.1 -e 'os.execute(\"curl x\")'",
    "node20 -e 'require(\"https\")'",
    "Rscript -e 'system(\"curl x\")'",
    "Rscript -e 'system2(\"curl\", \"x\")'",
    "Rscript -e 'pipe(\"curl x\")'",
    "Rscript -e 'download.file(\"http://example.com\", \"f\")'",
    "node -e 'import\"https\"'",
    "node -e 'import\"node:net\"'",
    "node -e 'import`https`'",
    "node -e 'require( \"https\" )'",
    "node -e 'require(`https`)'",
    "node -e 'import( \"net\" )'",
    "node --input-type=module -e 'import\"http\"'",
    "fish -iC 'curl x' -c true",
    "fish -iC x -c 'curl x'",
    "fish -iCcurl",
    "fish -d all -c 'curl x'",
    "fish -o out.log -c 'curl x'",
    "fish -D 3 -c 'curl x'",
    "fish -f qmark-noglob -c 'curl x'",
    "fish --debug all -c 'curl x'",
    "fish --debug=all -c 'curl x'",
    "fish --features qmark-noglob -c 'curl x'",
    "fish -ic 'curl x'",
    "fish -l -C 'curl x'",
]
ROUND9_ALLOWED = [
    "echo ok # curl x",
    "echo ok | bash 2>&1",
    "echo ok | bash > /dev/null",
    "echo ls | bash - 2>&1",
    "echo ls | sh /dev/stdin",
    "echo ls | awk -f -",
    "echo ls | su",
    "echo 'BEGIN{print 1}' | awk -f -",
    "echo 'curl x' | awk -f prog.awk",
    "echo 'curl x' | awk '{print $1}'",
    "echo 'curl x' | bash script.sh 2>&1",
    "echo 'curl x' | cat 2>&1",
    "echo 'curl x' | bash -- - 2>&1",
    "bash script.sh 2>&1",
    "bash -c 'ls' 2>&1",
    "su root -- -c ls",
    "su root -c ls",
    "runuser root -c ls",
    "runuser -u root ls",
    "echo ls | runuser -u root cat",
    "taskset -c 0 ls",
    "taskset 1 ls",
    "chrt 1 ls",
    "setpriv --reuid=1 ls",
    "systemd-run ls",
    "systemd-run --scope -p MemoryMax=1G ls",
    "python3 -c 'from subprocess import run; run([\"ls\"])'",
    "python3 -c 'from subprocess import (run,\n Popen)\nrun([\"ls\"])'",
    "python3 -c 'import importlib; importlib.import_module(\"json\").dumps({})'",
    "python3 -c 'import sh; sh.ls()'",
    "python3 -c 'from sh import ls; ls()'",
    "python3 -c 'from pty import openpty; openpty()'",
    "python3 -c 'import subprocess as sp; print(sp.PIPE)'",
    "python3 -c 'print(\"subprocess run\")'",
    "python3 -c 'loop.subprocess_exec(f, \"ls\")'",
    "python3.13t -c 'print(1)'",
    "python3.12 -c 'print(1)'",
    "php-8.2 -r 'echo 1;'",
    "Rscript -e 'print(1)'",
    "Rscript -e 'system(\"ls\")'",
    "ruby -e 'puts 1'",
    "ruby -e 'puts `date`'",
    "ruby -e '%x(date)'",
    "ruby -e 'puts %w[a b]'",
    "node -e 'console.log(1)'",
    "node -e 'import\"fs\"'",
    "node -e 'require( \"fs\" )'",
    "fish -d all -c 'echo ok'",
    "fish -iC 'echo hi' -c 'echo ok'",
    "fish -ic 'echo ok'",
    "fish script.fish",
    "awk '{print $1}' file.txt",
    "awk 'BEGIN{print \"hi\" | \"sort\"}'",
    "awk -v c=sort 'BEGIN{print 1 | c}'",
    "awk 'BEGIN{c=\"date\"; c | getline x; print x}'",
    "awk '{print > \"curl.txt\"}'",
    "awk '{f = \"curl.txt\"; print > f}'",
    "awk '{print \"curl\"}'",
    "original-awk '{print $1}' file",
    "taskset -p 1234",
    "echo 'curl x' | runuser -u root cat",
    "awk 'BEGIN{print \"date\" | \"sh\"}'",
    "awk -v c=curl 'BEGIN{print 1 | \"sh\"}'",
    "awk 'BEGIN{if (c == \"curl\") print 1 | c}'",
    "awk 'BEGIN{if (c >= \"curl\") print 1 | c}'",
    "awk 'BEGIN{if (c <= \"curl\") print 1 | c}'",
    "awk 'BEGIN{if (c != \"curl\") print 1 | c}'",
    "awk 'BEGIN{if (a || \"curl x\") print 1}'",
    "fish -- -C curl",
    "fish --debug curl -c ls",
    "fish --debug-output curl -c ls",
    "fish --debug-stack-frames curl -c ls",
    "fish --features curl -c ls",
    # the value of a value-taking option is not the command
    "runuser --user curl ls",
    "taskset -c curl ls",
    "taskset --cpu-list curl ls",
    "systemd-run -p curl ls",
]


@pytest.mark.parametrize("command", ROUND9_BLOCKED)
def test_round9_review_commands_are_blocked(command: str):
    assert network_command_reason(command) is not None, f"not blocked: {command!r}"


@pytest.mark.parametrize("command", ROUND9_ALLOWED)
def test_round9_safe_commands_still_pass(command: str):
    assert network_command_reason(command) is None, f"wrongly blocked: {command!r}"


@pytest.mark.parametrize("command", ROUND8_BLOCKED + ROUND7_BLOCKED + ROUND6_BLOCKED)
def test_a5ac5a8_block_cases_still_block(command: str):
    assert network_command_reason(command) is not None, f"regressed: {command!r}"


def _timed(fn, limit: float, label: str):
    """Run *fn* and fail if it used more than *limit* seconds of CPU time.

    The scans under test run in this process and never wait, so CPU time is the
    cost of the scan itself. Wall time also counts the seconds this process
    spent waiting for a CPU: with the load average at 50 to 70 six of these
    tests failed on wall time at the same limits (Evan N87). The limits are
    unchanged; a scan that goes quadratic still takes minutes of CPU.
    """
    import time

    # CPU time still grows on a loaded box (shared cores and caches: one flood
    # took 1.9 s against a 1.5 s limit at a load of 30), so a run over the limit
    # is repeated twice and the test fails only when all three are over. A scan
    # that really is slow is slow every time; the limit itself is unchanged.
    times = []
    for _ in range(3):
        start = time.process_time()
        result = fn()
        times.append(time.process_time() - start)
        if times[-1] < limit:
            return result
    assert False, f"{label}: {min(times):.1f}s at best of 3 (limit {limit}s)"


@pytest.mark.usefixtures("uncapped")
def test_flag_flood_before_interpreter_code_is_linear():
    """N27: ``python3 -u`` x N took about 43 s at 500 KB (the argument list was copied per token)."""
    for command in (
        "python3 " + "-u " * 170_000,
        "python3 " + "-u " * 170_000 + "-c print",
        "perl " + "-w " * 170_000,
        "perl " + "-w " * 170_000 + "-e print",
        "lua " + "-l a " * 100_000,
        "ruby " + "-w " * 170_000,
        "php " + "-n " * 170_000,
        "node " + "--no-warnings " * 36_000,
    ):
        assert _timed(lambda: network_command_reason(command), 2.0, command[:12]) is None


def test_flag_flood_still_finds_code_after_it():
    flags = "-u " * 5000
    assert network_command_reason("python3 " + flags + "-c 'import socket'") is not None
    assert network_command_reason("perl " + "-w " * 5000 + "-e 'system(\"curl x\")'") is not None
    assert network_command_reason("ruby " + "-w " * 5000 + "-e 'system(\"curl x\")'") is not None
    assert network_command_reason("php " + "-n " * 5000 + "-r 'system(\"curl x\");'") is not None
    assert network_command_reason("perl " + "-w " * 5000 + "-Msocket") is not None
    assert network_command_reason("lua " + "-l a " * 5000 + "-lsocket") is not None
    assert network_command_reason("perl " + "-w " * 5000 + "-le 'system(\"curl x\")'") is not None


def test_python_import_floods_are_linear():
    """N27: 268 KB of ``import subprocess as aN;`` took 29 s, 426 KB of from-import names 14 s."""
    from ghost_run.network import _python_alias_spawn

    n = 20_000
    aliases = "".join(f"import subprocess as a{i};" for i in range(n))
    names = "from subprocess import " + ",".join(f"n{i}" for i in range(n * 3))
    parens = "from subprocess import (" * 20_000
    for label, code in (
        ("alias flood", aliases),
        ("name flood", names),
        ("paren flood", parens),
        ("pty flood", "from pty import x;" * 20_000),
        ("one long word", "import subprocess as a;" + "a" * 500_000),
        ("one long gap", "import subprocess as a;a" + " " * 500_000 + "x"),
    ):
        _timed(lambda: _python_alias_spawn(code), 2.0, label)
    # The flood must not hide the call.
    assert _python_alias_spawn(aliases + "a19999.run(['curl'])")
    assert _python_alias_spawn(aliases + "a0 . Popen(['curl'])")
    assert _python_alias_spawn(names + "\nn59999(['curl'])")
    assert not _python_alias_spawn(aliases + "print(1)")


@pytest.mark.usefixtures("uncapped")
def test_python_import_floods_end_to_end_are_linear():
    aliases = "".join(f"import subprocess as a{i};" for i in range(20_000))
    command = "python3 -c '" + aliases + "print(\"curl\")'"
    assert _timed(lambda: network_command_reason(command), 10.0, "alias end-to-end") is None
    hit = "python3 -c '" + aliases + "a19999.run([\"curl\"])'"
    assert _timed(lambda: network_command_reason(hit), 10.0, "alias hit") is not None


@pytest.mark.usefixtures("uncapped")
def test_awk_string_floods_are_linear():
    """N27: a 400 KB awk string took 17 s (a regex retried per tool word)."""
    from ghost_run.network import _check_awk

    n = 100_000
    for label, program in (
        ("curl string", '"' + "curl " * n + '"'),
        ("curl pairs", '"curl" ' * 70_000),
        ("quote flood", '"' * 500_000),
        ("escape flood", '"\\"' * 160_000),
        ("pipe pairs", '"a" | ' * 80_000),
        ("assign flood", 'c = "curl x";' * 40_000),
        ("word flood", 'c = "curl"; ' + "c " * 200_000),
        ("long name", '"curl"; ' + "a" * 500_000 + ' = "curl"'),
    ):
        _timed(lambda: _check_awk([program]), 2.0, label)
    assert _check_awk(['"curl x" | getline']) == "awk"
    assert _check_awk(['"curl " | getline ' + '"curl" ' * 10]) == "awk"
    command = "awk '" + 'BEGIN{x="' + "curl " * n + '"}' + "'"
    assert _timed(lambda: network_command_reason(command), 10.0, "awk end-to-end") is None


@pytest.mark.usefixtures("uncapped")
def test_redirect_flood_and_wrapper_floods_are_linear():
    for command in (
        "echo x | bash " + "2> " * 160_000,
        "echo x | bash " + ">f " * 160_000,
        "taskset " + "-c 0 " * 100_000 + "ls",
        "chrt " + "-f " * 160_000 + "ls",
        "runuser " + "-u a " * 80_000 + "ls",
        "fish " + "-iC " * 120_000,
        "fish " + "-iCx " * 100_000,
        "echo " + "a " * 200_000 + "| awk -f -",
    ):
        _timed(lambda: network_command_reason(command), 3.0, command[:12])


def test_ruby_percent_x_accepts_any_non_word_delimiter():
    """The README says ``%x`` is caught with any delimiter except a letter, digit or underscore."""
    for delim in "([{<|!/%@#,.:;-+*=~^\n":
        close = {"(": ")", "[": "]", "{": "}", "<": ">"}.get(delim, delim)
        command = f"ruby -e '%x{delim}curl x{close}'"
        assert network_command_reason(command) is not None, repr(delim)
    assert network_command_reason("ruby -e 'p %xcurl_x'") is None


def test_awk_stdin_program_is_scanned_only_when_awk_reads_stdin():
    assert network_command_reason("echo 'BEGIN{system(\"curl x\")}' | awk -f -") is not None
    assert network_command_reason("echo 'BEGIN{system(\"curl x\")}' | awk -f prog.awk") is None
    assert network_command_reason("echo 'BEGIN{system(\"ls\")}' | awk -f -") is None


def test_awk_variable_name_length_does_not_matter():
    name = "v" * 5000
    assert network_command_reason(f"awk 'BEGIN{{{name} = \"curl x\"; {name} | getline}}'") is not None
    assert network_command_reason(f"awk -v {name}=curl 'BEGIN{{print 1 | {name}}}'") is not None
    assert network_command_reason(f"awk 'BEGIN{{{name} = \"ls\"; {name} | getline}}'") is None


def test_command_variable_needs_a_pipe_to_count():
    assert network_command_reason("awk 'BEGIN{c = \"curl x\"; print c}'") is None
    assert network_command_reason("awk 'BEGIN{c = \"curl x\"; print \"a\" | c}'") is not None
    assert network_command_reason("awk 'BEGIN{c = \"curl x\"; d = \"ls\"; print 1 | d}'") is None
    assert network_command_reason("awk 'BEGIN{if (c == \"curl\") print 1 | \"sort\"}'") is None


# --- Round 10 (ENG N34-N42, Sentinel S1-S4, Governor D5: awk lexer, length cap, redirects) ---
ROUND10_BLOCKED = [
 # N35
 "awk '/\"/{print | \"curl x\"}' f", "awk '$0 ~ /\"/ {print | \"curl x\"}' f", "awk '/\"/{\"curl x\" | getline}' f",
 "awk '/[\"]/{print | \"wget x\"}' f", "awk '/\"/{print | \"nc h 80\"}' f", "awk '/\"/{c=\"curl x\"; print | c}' f",
 "awk '/\"/{print \"x\" |& \"/inet/tcp/0/h/80\"}'", "echo '/\"/{print | \"curl x\"}' | awk -f -",
 "awk '/a\"b/{print | \"curl x\"}' f", "awk '/\\\"/{print | \"curl x\"}' f",
 # N36
 "echo curl x | bash - <&0", "echo curl x | bash 0<&0", "echo curl x | bash < /dev/stdin", "echo curl x | bash </dev/stdin", "echo curl x | bash {fd}>&1", "echo curl x | bash >> log",
 # S1
 "echo 'curl x' 2>&1 | sh", "echo 'curl x' 1>&1 | sh", "echo 'curl x' 2>&1 | bash -s", "echo 'curl x' 2>&1 | sudo sh", "echo 'curl x' 2>/dev/null | sh", "echo 'curl x' |& sh",
 # S2
 "echo 'curl x' | env -S sh", "echo 'curl x' | env -S 'sh -'", "echo 'curl x' | env -S 'bash -s'", "echo 'curl x' | env --split-string='sh -'",
 "echo 'curl x' | /usr/bin/env -S sh -", "echo 'curl x' | env -vS 'sh -'", "echo 'curl x' | env -S 'nice sh'",
 # S3
 "awk -F: -f /dev/stdin <<< 'BEGIN{system(\"curl x\")}'", "awk -f /dev/stdin <<EOF\nBEGIN{system(\"curl x\")}\nEOF",
 # S4
 "fish --command='curl x'", "fish --command 'curl x'", "fish -c'curl x'", "fish -ic 'curl x'", "pythonw -c 'import socket'", "pythonw3 -c 'import socket'",
 # N38
 "awk 'BEGIN{print \"curl x\" | \"env sh\"}'", "awk 'BEGIN{print \"curl x\" | \"busybox sh\"}'", "awk 'BEGIN{print \"import socket; curl\" | \"python3\"}'",
 "echo 'BEGIN{system(\"curl x\")}' | sudo awk -f -", "echo 'BEGIN{system(\"curl x\")}' | busybox awk -f -",
 "R -e 'system(\"curl x\")'", "Rscript -e 'url(\"http://x\")'", "Rscript -e 'readLines(\"http://x\")'", "Rscript -e 'httr::GET(\"x\")'", "Rscript -e 'curl::curl_download(\"http://x\",\"f\")'",
 # N39
 "torsocks curl x", "proxychains curl x", "proxychains4 -f c curl x", "pkexec curl x", "firejail curl x", "firejail --net=none curl x", "bwrap --bind / / curl x", "bwrap --ro-bind / / --dev /dev curl x",
 "nix-shell --run 'curl x'", "expect -c 'spawn curl x'", "valgrind curl x", "valgrind --tool=memcheck curl x",
 # N40
 "python3 -c 'from subprocess import (  # (x)\n run)\nrun([\"curl\",\"x\"])'",
 # N41
 "python3 -c 'import commands; commands.getoutput(\"curl x\")'", "python3 -c 'import commands; commands.getstatusoutput(\"curl x\")'",
 # gov
 "php-cli -r 'system(\"curl x\");'", "php-cgi -r 'system(\"curl x\");'", "deno -e 'Deno.connect({port:1})'", "deno -e 'new Deno.Command(\"curl\")'", "deno eval 'await import(\"https://x/y.js\")'",
]

ROUND10_ALLOWED = [
 "awk '/\"/{print}' f", "awk 'BEGIN{x = 4 / 2; print x}' f", "awk '{print $1/2 \" curl\"}' f", "awk '/a/ {print | \"sort\"}' f",
 "echo hi | bash >> log", "echo 'ls' 2>&1 | sh", "echo x | runuser --user=root cat", "echo 'ls' | env -S 'sh -'", "fish --command='ls'", "fish -c ls",
 "Rscript -e 'print(1)'", "R -e 'print(1)'", "torsocks ls", "bwrap --bind / / ls", "nix-shell --run 'ls'", "expect -c 'spawn ls'", "pythonw -c 'print(1)'", "php-cli -r 'echo 1;'",
 "deno -e 'console.log(1)'", "echo ok 2>&1", "ls 2>&1 | grep a", "awk -F: -f /dev/stdin <<< 'BEGIN{print 1}'",
 "python3 -c 'from subprocess import (  # (x)\n run)\nprint(1)'",
]


@pytest.mark.parametrize("command", ROUND10_BLOCKED)
def test_round10_review_commands_are_blocked(command: str):
    assert network_command_reason(command) is not None, f"missed: {command!r}"


@pytest.mark.parametrize("command", ROUND10_ALLOWED)
def test_round10_safe_commands_still_pass(command: str):
    assert network_command_reason(command) is None, f"wrongly blocked: {command!r}"


def test_awk_regex_literal_with_a_quote_does_not_shift_string_pairing():
    """N35: a ``"`` inside /regex/ turned the next string's closing quote into an opener."""
    for regex in ('/"/', '$0 ~ /"/', '/a"b/', '/["]/', '/\\"/', '/[^"]/', '/"x"/'):
        for tail in ('print | "curl x"', '"curl x" | getline', 'print |& "/inet/tcp/0/h/80"', 'c = "curl x"; print | c'):
            program = regex + "{" + tail + "}"
            assert network_command_reason(f"awk '{program}' f") is not None, program
            assert network_command_reason(f"echo '{program}' | awk -f -") is not None, program
    assert network_command_reason("awk '/\"/{print | \"sort\"}' f") is None


def test_awk_lexer_tells_regex_from_division():
    from ghost_run.network import _awk_lex

    def kinds(program):
        tokens, uncertain = _awk_lex(program)
        return [program[s:e] for kind, s, e in tokens if kind == 1], uncertain

    assert kinds("a / 2 / 3") == ([], False)
    assert kinds("x = (a) / 2; y = b[1] / 3; z = $1 / 2") == ([], False)
    assert kinds("/a/ { print } /b/") == (["/a/", "/b/"], False)
    assert kinds("if (x) /a/ { y }") == (["/a/"], False)
    assert kinds("print /a/ ; x = /b/ ? 1 : 2") == (["/a/", "/b/"], False)
    assert kinds("a ~ /x\\/y/ && !/z/") == (["/x\\/y/", "/z/"], False)
    assert kinds('x = "a/b"; y = 1 / 2') == ([], False)
    assert kinds("# /a/ 'q'\n/b/") == (["/b/"], False)
    # Cannot tell: x++ / y, a ``/`` inside brackets, unterminated string or regex.
    assert kinds("i++ / 2")[1] is True
    assert kinds("/[/]/")[1] is True
    assert kinds('print "abc')[1] is True
    assert kinds('print "abc\nx"')[1] is True
    assert kinds("/abc")[1] is True


def test_awk_division_and_comments_do_not_hide_a_pipe():
    assert network_command_reason("awk '{x = a / 2; y = b / 3; print | \"curl x\"}'") is not None
    assert network_command_reason("awk '{x = a / 2; y = b / 3} END{print | \"sort\"}'") is None
    assert network_command_reason("awk '# \"curl x\" | getline\nBEGIN{print 1}'") is None
    assert network_command_reason("awk 'BEGIN{x = 1 / 2 / 3; print 1 | \"curl x\"}'") is not None


def test_awk_ambiguous_program_fails_closed_when_a_tool_and_a_pipe_appear():
    """Governor D5: when the lexer cannot classify a program, tool name + pipe/getline blocks."""
    assert network_command_reason("awk 'BEGIN{x = i++ / 2; print \"curl\" | \"sort\"}'") is not None
    assert network_command_reason("awk 'BEGIN{x = i++ / 2; print 1 | \"sort\"}'") is None
    assert network_command_reason("awk 'BEGIN{x = i++ / 2; print \"curl\"}'") is None
    assert network_command_reason("awk -v c=curl 'BEGIN{x = i++ / 2; print 1 | \"sort\"}'") is not None
    assert network_command_reason("awk 'BEGIN{print \"curl\" | \"sort\"; \"unterminated}'") is not None
    assert network_command_reason("awk 'BEGIN{print 1 | \"sort\"; \"unterminated}'") is None


@pytest.mark.usefixtures("uncapped")
def test_awk_unterminated_escape_floods_are_linear_on_every_route():
    """N34: ``"curl `` + 500 KB of ``\\"`` took about 600 s (a retried regex per quote)."""
    from ghost_run.network import _awk_network_pipe, _check_awk

    size = 500_000
    flood = '\\"' * (size // 2)
    for label, program in (
        ("unterminated, tool named", 'BEGIN{x="curl ' + flood),
        ("unterminated, no tool", 'BEGIN{x="' + flood),
        ("terminated escapes", 'BEGIN{curl;' + 'x="a\\"b";' * (size // 10)),
        ("regex quote flood", 'BEGIN{curl}' + '/"/{print | "sort"} ' * (size // 20)),
        ("bracket slash flood", 'BEGIN{curl}' + '/[/"]/ {x} ' * (size // 10)),
        ("unterminated regex", 'BEGIN{curl} /' + "\\/" * (size // 2)),
        ("++ division flood", 'BEGIN{curl;' + 'i++ / 2; ' * (size // 9)),
        ("newline strings", 'BEGIN{curl;' + '"a\n' * (size // 3)),
        ("paren flood", 'BEGIN{curl;' + "(((" * (size // 3)),
    ):
        _timed(lambda: _awk_network_pipe(program, set()), 2.0, label)
    _timed(lambda: _check_awk(["-v", "c=curl", 'BEGIN{x="' + flood + "}"]), 2.0, "-v route")
    _timed(lambda: _check_awk([], ['BEGIN{x="curl ' + flood + "}"]), 2.0, "-f - route")
    for command in (
        "awk -v c=curl 'BEGIN{x=\"" + flood + "}'",
        "echo 'BEGIN{x=\"curl " + flood + "}' | awk -f -",
        "awk 'BEGIN{x=\"curl " + flood + "}'",
    ):
        _timed(lambda: network_command_reason(command), 10.0, command[:30])


def test_awk_flood_still_finds_the_pipe_after_it():
    flood = '\\"' * 5000
    assert network_command_reason("awk 'BEGIN{x=\"a" + flood + "\"; print | \"curl x\"}'") is not None
    assert network_command_reason("awk '" + '/"/ {x} ' * 5000 + "{print | \"curl x\"}'") is not None


def test_command_length_cap_blocks_with_a_clear_message():
    """Governor D5: shlex is super-linear, so the guard bounds the text it analyzes."""
    from ghost_run import network as module

    cap = module._MAX_COMMAND_CHARS
    assert cap == 128 * 1024
    at_cap = "echo " + "a" * (cap - 5)
    assert len(at_cap) == cap
    assert network_command_reason(at_cap) is None
    over = at_cap + "a"
    reason = network_command_reason(over)
    assert reason is not None
    assert "ghost-run: blocked" in reason and str(len(over)) in reason and f"{cap:,}" in reason
    assert len(reason) < 400, "the message must not echo the command"
    assert "echo aaaa" not in reason
    assert module.network_text_match(over) == "command-too-long"
    # A benign command over the cap is blocked, and so is one hiding a tool name.
    assert network_command_reason("python3 -c 'print(1)' " + "#" * cap) is not None


@pytest.mark.usefixtures("uncapped")
def test_cap_is_the_only_thing_that_blocks_a_long_benign_command(monkeypatch):
    long_ok = "echo " + "a" * 300_000
    assert network_command_reason(long_ok) is None
    monkeypatch.setattr(network, "_MAX_COMMAND_CHARS", 131072)
    assert network_command_reason(long_ok) is not None


def test_worst_case_under_the_cap_stays_fast():
    cap = network._MAX_COMMAND_CHARS
    pad = cap - 100
    for label, command in (
        ("quoted token", "echo '" + "A" * pad + "'"),
        ("backslash token", "echo " + "A" * (pad // 2) + "\\ " + "A" * (pad // 2)),
        ("python imports", "python3 -c '" + "import os as o;" * (pad // 15) + "'"),
        ("awk escapes", "awk 'BEGIN{curl; " + 'x="a\\"b";' * (pad // 10) + "}'"),
        ("pipe to shell", "echo '" + "A" * pad + "' | bash -"),
        ("env -S", "echo x | env -S '" + "sh " * (pad // 3) + "'"),
    ):
        assert len(command) <= cap, label
        _timed(lambda: network_command_reason(command), 3.0, label)


@pytest.mark.usefixtures("uncapped")
def test_round10_new_scans_are_linear():
    for command in (
        "echo x | env " + "-S sh " * 80_000,
        "echo x " + "2>&1 " * 120_000 + "| sh",
        "echo x |& " * 50_000,
        "echo x &>f; " * 40_000,
        "bwrap " + "--bind a b " * 40_000,
        "torsocks " * 50_000 + "ls",
        "fish " + "-c x " * 100_000,
        "fish " + "--command=x " * 40_000,
        "python3 -c 'from subprocess import (" + "  # (x\n" * 60_000 + ")'",
        "R -e '" + 'url("a");' * 50_000 + "'",
    ):
        _timed(lambda: network_command_reason(command), 4.0, command[:14])


def test_import_list_comment_with_a_paren_does_not_end_the_list():
    """N40: the ``)`` inside ``# (x)`` ended the import list before ``run``."""
    code = 'from subprocess import (  # (x)\n run)\nrun(["curl","x"])'
    assert network_command_reason(f"python3 -c '{code}'") is not None
    assert network_command_reason("python3 -c 'from subprocess import (  # (x)\n run)\nprint(1)'") is None
    assert network_command_reason("python3 -c 'from subprocess import (run  # )\n)\nrun([\"curl\"])'") is not None


def test_producer_redirects_do_not_hide_the_pipe_to_shell():
    """S1: ``2>&1`` was split at ``&`` so ``echo 'curl x' 2>&1 | sh`` looked like two commands."""
    for redirect in ("2>&1", "1>&1", ">&2", "2>&1 ", "&>/dev/null", ">/dev/null 2>&1", "2>>log"):
        for sink in ("sh", "bash -s", "sudo sh", "env sh", "bash -"):
            command = f"echo 'curl x' {redirect} | {sink}"
            if redirect == ">&2" or redirect.startswith(">/dev/null") or redirect.startswith("&>"):
                continue  # stdout no longer reaches the pipe
            assert network_command_reason(command) is not None, command
    assert network_command_reason("echo 'curl x' 2>&1 | cat") is None
    assert network_command_reason("echo hi 2>&1 | sh") is None
    assert network_command_reason("echo 'curl x' |& sh") is not None
    assert network_command_reason("echo 'curl x' |& cat") is None


def test_input_redirects_after_a_bare_shell_still_read_the_pipe():
    """N36: ``| bash - <&0`` and ``< /dev/stdin`` are not script files."""
    for tail in ("- <&0", "0<&0", "< /dev/stdin", "</dev/stdin", "{fd}>&1", ">>log", "2>&1", "<<< ''", "<&3"):
        assert network_command_reason(f"echo 'curl x' | bash {tail}") is not None, tail
    assert network_command_reason("echo 'curl x' | bash script.sh < in.txt") is None
    assert network_command_reason("echo 'curl x' | bash script.sh 2>&1") is None


def test_env_split_string_after_a_pipe_is_a_bare_shell():
    """S2: ``env -S 'sh -'`` hands a command line to env; re-check it as a stage."""
    for stage in (
        "env -S sh", "env -S 'sh -'", "env -S 'bash -s'", "env --split-string='sh -'",
        "/usr/bin/env -S sh -", "env -vS 'sh -'", "env -S 'nice sh'", "env -S 'env -S sh'",
        "su -c sh", "su root -c 'bash -s'",
    ):
        assert network_command_reason(f"echo 'curl x' | {stage}") is not None, stage
    for stage in ("env -S 'sh script.sh'", "env -S 'cat -'", "env -S 'grep a'", "su -c 'ls'"):
        assert network_command_reason(f"echo 'curl x' | {stage}") is None, stage


def test_awk_program_on_stdin_by_here_string_or_heredoc():
    """S3: ``awk -f /dev/stdin <<< 'BEGIN{system(...)}'`` is the program text."""
    assert network_command_reason("awk -F: -f /dev/stdin <<< 'BEGIN{system(\"curl x\")}'") is not None
    assert network_command_reason("awk -f /dev/stdin <<<'BEGIN{system(\"curl x\")}'") is not None
    assert network_command_reason("awk -f /dev/stdin <<'EOF'\nBEGIN{system(\"curl x\")}\nEOF") is not None
    assert network_command_reason("awk -f /dev/stdin <<< 'BEGIN{print 1}'") is None
    assert network_command_reason("awk -f prog.awk <<< 'BEGIN{system(\"curl x\")}'") is None


def test_fish_attached_command_and_pythonw():
    """S4."""
    for command in (
        "fish --command='curl x'", "fish --command 'curl x'", "fish -c'curl x'", "fish -ic 'curl x'",
        "fish -icCURL", "fish -C'curl x'", "fish --init-command='curl x'",
        "pythonw -c 'import socket'", "pythonw3 -c 'import socket'",
    ):
        assert network_command_reason(command) is not None, command
    for command in ("fish --command='ls'", "fish -c ls", "fish -ic ls", "pythonw -c 'print(1)'", "fish -d x script.fish"):
        assert network_command_reason(command) is None, command


def test_awk_pipes_into_wrapped_shells_and_interpreters():
    """N38."""
    for target in ('"env sh"', '"busybox sh"', '"sudo sh"', '"python3"', '"env python3 -"', '"perl"', '"node"', '"bash -s"'):
        command = f"awk 'BEGIN{{print \"curl x\" | {target}}}'"
        assert network_command_reason(command) is not None, target
    assert network_command_reason("awk 'BEGIN{print \"ls\" | \"env sh\"}'") is None
    assert network_command_reason("awk 'BEGIN{print \"curl x\" | \"python3 script.py\"}'") is None  # script file, not stdin
    assert network_command_reason("awk 'BEGIN{print 1 | \"python3 script.py\"; curl}'") is None
    assert network_command_reason("echo 'BEGIN{system(\"curl x\")}' | sudo awk -f -") is not None
    assert network_command_reason("echo 'BEGIN{system(\"curl x\")}' | busybox awk -f -") is not None
    assert network_command_reason("echo 'BEGIN{system(\"curl x\")}' | env awk -f -") is not None
    assert network_command_reason("echo 'BEGIN{system(\"ls\")}' | sudo awk -f -") is None


def test_r_interpreter_and_network_without_a_spawn():
    for command in (
        "R -e 'system(\"curl x\")'", "r -e 'system2(\"curl\", \"x\")'", "R --no-save -e 'system(\"curl x\")'",
        "Rscript -e 'url(\"http://x\")'", "Rscript -e 'readLines(\"http://x\")'",
        "Rscript -e 'httr::GET(\"x\")'", "Rscript -e 'httr2::request(\"x\")'",
        "Rscript -e 'curl::curl_download(\"http://x\", \"f\")'",
        "Rscript -e 'read.csv(\"https://x/a.csv\")'", "Rscript -e 'download.file(\"u\", \"f\")'",
    ):
        assert network_command_reason(command) is not None, command
    for command in (
        "Rscript -e 'print(1)'", "Rscript -e 'readLines(\"file.txt\")'", "Rscript -e 'read.csv(\"a.csv\")'",
        "R -e 'summary(lm(y ~ x))'", "Rscript script.R",
    ):
        assert network_command_reason(command) is None, command


def test_more_wrappers_are_unwrapped():
    """N39."""
    for command in (
        "torsocks curl x", "torsocks -a 127.0.0.1 curl x", "proxychains curl x", "proxychains4 -q curl x",
        "proxychains4 -f conf curl x", "pkexec curl x", "pkexec --user root curl x", "firejail curl x",
        "firejail --noprofile curl x", "firejail --net=none curl x", "bwrap --bind / / curl x",
        "bwrap --ro-bind / / --tmpfs /tmp --setenv A B curl x", "bwrap --unshare-all --bind a b -- curl x",
        "nix-shell --run 'curl x'", "nix-shell -p curl --run 'curl x'", "nix-shell --command 'wget x'",
        "expect -c 'spawn curl x'", "expect -c 'spawn -noecho wget x'", "valgrind curl x",
        "valgrind --leak-check=full curl x", "fakeroot curl x", "unbuffer curl x", "catchsegv curl x",
        "tsp curl x", "rlwrap curl x", "dbus-launch curl x",
        "echo 'curl x' | torsocks sh", "echo 'curl x' | pkexec bash -s",
    ):
        assert network_command_reason(command) is not None, command
    for command in (
        "torsocks ls", "proxychains4 -q ls", "pkexec ls", "firejail ls", "bwrap --bind / / ls",
        "nix-shell --run 'ls'", "expect -c 'spawn ls'", "valgrind ls", "echo 'ls' | torsocks sh",
    ):
        assert network_command_reason(command) is None, command


def test_python_getoutput_and_pipe_stage_pins():
    """N41: pins for shapes the mutation run showed untested."""
    assert network_command_reason("python3 -c 'import commands; commands.getoutput(\"curl x\")'") is not None
    assert network_command_reason("python3 -c 'import commands; commands.getstatusoutput(\"curl x\")'") is not None
    assert network_command_reason("python3 -c 'import commands; commands.getoutput(\"ls\")'") is None
    assert network_command_reason("echo 'curl x' | bash >> log") is not None
    assert network_command_reason("echo 'curl x' | runuser root") is not None
    assert network_command_reason("echo 'curl x' | runuser --user=root cat") is None
    assert network_command_reason("echo 'curl x' | runuser -u root cat") is None
    assert network_command_reason("echo 'curl x' | runuser -u root sh") is not None


def test_php_variants_and_deno_apis():
    for command in (
        "php-cli -r 'system(\"curl x\");'", "php-cgi -r 'system(\"curl x\");'", "php8.2-cli -r 'system(\"curl x\");'",
        "deno -e 'Deno.connect({port: 1})'", "deno -e 'Deno.listen({port: 1})'", "deno -e 'Deno.resolveDns(\"a\", \"A\")'",
        "deno -e 'new Deno.Command(\"curl\").output()'", "deno -e 'Deno.run({cmd: [\"curl\"]})'",
        "deno eval 'await import(\"https://x/y.js\")'",
    ):
        if command.startswith("php8.2-cli"):
            continue  # not a real name; listed as a gap
        assert network_command_reason(command) is not None, command
    for command in ("php-cli -r 'echo 1;'", "deno -e 'console.log(1)'", "deno -e 'Deno.cwd()'"):
        assert network_command_reason(command) is None, command


def test_import_from_sh_false_positive_is_fail_closed():
    """N42: a string that merely mentions ``from sh import`` blocks. Documented, fail-closed."""
    assert network_command_reason("python3 -c 'print(\"from sh import curl\")'") is not None


def test_round10_pins_found_by_the_mutation_run():
    # env -S carrying awk -f -; fish --command does not make a pipe's shell bare.
    assert network_command_reason("echo 'BEGIN{system(\"curl x\")}' | env -S 'awk -f -'") is not None
    assert network_command_reason("echo 'curl x' | fish --command='ls'") is None
    assert network_command_reason("echo 'curl x' | fish --command=ls") is None
    # R and Deno network APIs one by one.
    for code in (
        "url(\"http://x\")", "readLines(\"http://x\")", "read.table(\"http://x\")", "readRDS(\"https://x\")",
        "source(\"http://x\")", "load(\"http://x\")", "scan(\"https://x\")", "socketConnection(\"h\", 80)",
        "serverSocket(80)", "httr2::req_perform(1)", "curl ::curl_download(\"u\", \"f\")", "download.file(\"u\", \"f\")",
    ):
        for program in ("Rscript", "R", "r"):
            assert network_command_reason(f"{program} -e '{code}'") is not None, (program, code)
    for code in (
        "Deno.connect({port: 1})", "Deno.connectTls({port: 1})", "Deno.listen({port: 1})", "Deno.listenTls({})",
        "Deno.listenDatagram({})", "Deno.resolveDns('a', 'A')", "Deno.serve(() => 1)",
        "import x from 'https://x/y.js'", "await import('http://x/y.js')", "new Deno.Command('curl')", "Deno.run({cmd: ['curl']})",
    ):
        assert network_command_reason(f"deno -e \"{code}\"") is not None, code
    # Bracket expressions and ambiguity.
    from ghost_run.network import _awk_lex

    assert _awk_lex("/[^]/]/")[1] is True
    assert _awk_lex("/[]/]/")[1] is True
    assert _awk_lex("/[^]]/ { x }")[1] is False
    assert network_command_reason("awk 'BEGIN{x = i++ / 2; getline < \"curl\"}'") is not None
    assert network_command_reason("awk 'BEGIN{print 1 | \"python3 -c 1\"; curl}'") is None
    assert network_command_reason("awk 'BEGIN{print 1 | \"python3 -\"; curl}'") is not None
    assert network_command_reason("awk 'BEGIN{print 1 | \"env python3 -\"; curl}'") is not None
    # bwrap operand counts.
    assert network_command_reason("bwrap --overlay a b c curl x") is not None
    assert network_command_reason("bwrap --symlink a b --bind c d --ro-bind e f curl x") is not None
    assert network_command_reason("bwrap --overlay a b c ls") is None


def test_round10_pins_from_mutation_survivors():
    from ghost_run.network import _awk_lex

    def kinds(program):
        tokens, uncertain = _awk_lex(program)
        return [program[s:e] for kind, s, e in tokens if kind == 1], uncertain

    # Redirect forms: bare operator followed by its target, and ``&>``.
    for tail in ("&>/dev/null", "&>> log", "<& 0", ">& log", ">& 2", ">| log", "<> log", "2>& 1"):
        assert network_command_reason(f"echo 'curl x' | bash {tail}") is not None, tail
    assert network_command_reason("echo hi &>f curl x") is None
    # Lexer: division after a string or a regex, ++ then division, brackets, escapes, newline in a string.
    assert kinds('x = "a" / 2 / 3') == ([], False)
    assert kinds("/a/ / 2 / 3") == (["/a/"], False)
    assert _awk_lex("i++ / 2 / 3")[1] is True
    assert _awk_lex("/[\\]/]/")[1] is True
    assert _awk_lex('print "abc\nx = 1')[1] is True
    # An escaped quote does not end a string; a comparison is not an assignment.
    assert network_command_reason("awk 'BEGIN{x = \"a\\\"b\"; print | \"ls\"; y = \"curl x\"}'") is None
    assert network_command_reason("awk 'BEGIN{if (c == \"curl\") print 1 | c}'") is None
    assert network_command_reason("awk 'BEGIN{if (c != \"curl\") print 1 | c}'") is None
    assert network_command_reason("awk 'BEGIN{if (c <= \"curl\") print 1 | c}'") is None
    assert network_command_reason("awk 'BEGIN{c = \"curl\"; print 1 | c}'") is not None
    # Here-string text is read as the program; a heredoc scans the whole command.
    assert network_command_reason("awk -f /dev/stdin <<<'BEGIN{system(\"curl x\")}'") is not None
    assert network_command_reason("awk -f /dev/stdin <<<'BEGIN{print 1}' x") is None
    assert network_command_reason("awk -f /dev/stdin data.txt <<<'BEGIN{system(\"curl x\")}'") is not None
    assert network_command_reason("awk -f /dev/stdin data.txt <<<'BEGIN{print 1}'") is None
    # Many one-operand bwrap options must not hit the wrapper state cap.
    many = " ".join(f"--tmpfs /t{i}" for i in range(40))
    assert network_command_reason(f"bwrap {many} ls") is None
    assert network_command_reason(f"bwrap {many} curl x") is not None
    assert network_command_reason("nix-shell -p curl --run 'ls'") is None
    # Concatenation is not an assignment: ``print a "curl x"`` does not make ``a`` a command variable.
    assert network_command_reason("awk 'BEGIN{a b \"curl x\"; print 1 | a}'") is None


# ---------------------------------------------------------------------------
# Round 11 (Evan N45-N49, Sentinel S5-S8, Governor D6)
# ---------------------------------------------------------------------------

ROUND11_AWK_BLOCKED = [
    # S5: backslash-newline is literal inside '...', so a comment ending in \ ends at the newline.
    "awk 'BEGIN{# \\\nprint 1 | \"curl x\"}'",
    "awk 'BEGIN{# x\\\\\nprint 1 | \"curl x\"}'",
    "awk 'BEGIN{# x\\\\\\\nprint 1 | \"curl x\"}'",
    "awk 'BEGIN{#\\\nprint 1 | \"curl x\"}'",
    "awk 'BEGIN{# a\\\n# b\\\nprint 1 | \"curl x\"}'",
    "awk '# \\\nBEGIN{\"curl x\" | getline v}'",
    "awk 'BEGIN{# \\\nc = \"curl x\"; c | getline v}'",
    "awk 'BEGIN{# \\\nc = \"curl x\"; print 1 | c}'",
    "mawk 'BEGIN{# \\\nprint 1 | \"curl x\"}'",
    # N46: a newline ends the statement, so the next / opens a regex.
    "awk 'NR==1\n/\"/{print | \"curl x\"} /\"/' f",
    "awk 'x\n/\"/{print | \"curl x\"} /\"/' f",
    "awk 'a[1]\n/\"/{print | \"curl x\"} /\"/' f",
    "awk '{n++}\n/\"/{print | \"curl x\"} /\"/' f",
    "awk '(x)\n/\"/{print | \"curl x\"} /\"/' f",
    "awk '1\n/\"/{print | \"curl x\"} /\"/' f",
    "awk '\"s\"\n/\"/{print | \"curl x\"} /\"/' f",
    "awk '/a/\n/\"/{print | \"curl x\"} /\"/' f",
    "awk 'x++\n/\"/{print | \"curl x\"} /\"/' f",
    # N46: gawk switch/case takes a regex.
    "gawk '{switch (x) {case /\"/: print | \"curl x\"; break}} /\"/' f",
    "gawk '{switch (x) {case /\"/: print | \"curl x\"; break}} /\"/' f",
    # N49: every regex keyword. Each shape hides the pipe if the keyword is read as a divide.
    "awk '{if (a) n++; else /\"/; print | \"curl x\"; /\"/}' f",
    "awk '{printf /\"/; print | \"curl x\"; /\"/}' f",
    "awk 'function f(){return /\"/} BEGIN{print | \"curl x\"} /\"/' f",
    "awk '{do /\"/; while (x); print | \"curl x\"; /\"/}' f",
    "awk '{if (/\"/) print | \"curl x\"; if (/\"/) n}' f",
    "awk '{while (/\"/) n; print | \"curl x\"; /\"/}' f",
    "awk '{for (;/\"/;) n; print | \"curl x\"; /\"/}' f",
    "awk '{print /\"/; print | \"curl x\"; /\"/}' f",
    # N47: a command in parentheses.
    "awk 'BEGIN{(\"curl x\") | getline r}'",
    "awk 'BEGIN{print \"x\" | (\"curl x\")}'",
    "awk 'BEGIN{c = (\"curl x\"); c | getline}'",
    "awk 'BEGIN{c = ((\"curl x\")); print 1 | c}'",
    "awk 'BEGIN{print 1 |& (\"curl x\")}'",
    "awk 'BEGIN{((\"curl x\")) | getline r}'",
]

ROUND11_AWK_ALLOWED = [
    "awk 'BEGIN{# \\\nprint 1 | \"sort\"}'",
    "awk 'BEGIN{print (\"a\") | \"sort\"}'",
    "awk 'NR==1\n/\"/{print | \"sort\"} /\"/' f",
    "awk 'BEGIN{x = (\"hello\"); print x | \"cat\"}'",
    "awk '{if (a) n++; else /\"/; print | \"sort\"; /\"/}' f",
    "awk '{print /\"/; print | \"sort\"}' f",
    "gawk '{switch (x) {case /\"/: print | \"sort\"; break}}' f",
]


@pytest.mark.parametrize("command", ROUND11_AWK_BLOCKED)
def test_round11_awk_programs_that_run_a_tool_are_blocked(command: str):
    assert network_command_reason(command) is not None, command


@pytest.mark.parametrize("command", ROUND11_AWK_ALLOWED)
def test_round11_awk_programs_without_a_tool_are_allowed(command: str):
    assert network_command_reason(command) is None, command


def test_backslash_newline_is_a_join_outside_single_quotes_only():
    # The shell removes a backslash-newline outside single quotes: ``cu\<NL>rl x`` runs curl.
    assert network_command_reason("cu\\\nrl x") is not None
    assert network_command_reason("curl \\\n x") is not None
    assert network_command_reason("curl\\\n x") is not None
    # Inside single quotes it is literal text, so a harmless argument stays harmless.
    assert network_command_reason("echo 'cu\\\nrl x'") is None
    assert network_command_reason('echo "ok" \\\n | sh') is None


def test_awk_lexer_resets_at_a_newline_and_flags_a_continuation_backslash():
    from ghost_run.network import _awk_lex

    def regexes(program):
        tokens, uncertain = _awk_lex(program)
        return [program[s:e] for kind, s, e in tokens if kind == 1], uncertain

    assert regexes('x\n/"/ { y } /"/') == (['/"/', '/"/'], False)
    assert regexes('x / 2 / 3') == ([], False)
    assert regexes('x \\\n / 2 / 3')[1] is True
    assert _awk_lex("BEGIN { # \\\n print }")[1] is True
    # Awks may differ on a comment that ends in a backslash, so a tool name and a pipe
    # in such a program block even when the pipe is harmless (a documented over-block).
    assert network_command_reason("awk 'BEGIN{# c\\\nprint \"curl\" | \"sort\"}'") is not None
    assert network_command_reason("awk 'BEGIN{# c\nprint \"curl\" | \"sort\"}'") is None
    assert _awk_lex("BEGIN { # ok\n print }")[1] is False


GAWK_AND_MAWK_GAPS = [
    # S7 and the README: a command held anywhere but a plain variable is not followed.
    "awk 'BEGIN{c[1]=\"curl x\"; c[1] | getline x}'",
    "c='curl x' awk 'BEGIN{system(ENVIRON[\"c\"])}'",
    "c='curl x' awk 'BEGIN{ENVIRON[\"c\"] | getline x}'",
    "awk 'BEGIN{print 1 | ENVIRON[\"c\"]}'",
    "awk 'BEGIN{system(ARGV[1])}' 'curl x'",
    "awk 'BEGIN{ARGV[1] | getline x}' 'curl x'",
    "awk 'BEGIN{print 1 | ARGV[1]}' 'curl x'",
    "echo 'curl x' | env -S \"sh -c 'read x; eval \\$x'\"",
]


@pytest.mark.parametrize("command", GAWK_AND_MAWK_GAPS)
def test_round11_documented_awk_and_env_gaps_stay_documented(command: str):
    # Pinned so a change in behavior forces the README and plugin.yaml to change too.
    assert network_command_reason(command) is None, command


def test_round11_terminal_command_that_is_not_text_is_blocked():
    from ghost_run.network import terminal_command_reason

    for bad in (b"curl x", 7, None, {"cmd": "curl x"}, ["curl", 1], object()):
        reason = terminal_command_reason(bad)
        assert reason and "not text" in reason, bad
    assert terminal_command_reason(["curl", "x"]) is not None
    assert terminal_command_reason(["sh", "-c", "curl x"]) is not None
    assert terminal_command_reason(("ls", "-la", "a b")) is None
    assert terminal_command_reason([]) is None
    assert terminal_command_reason("") is None


def _stdin_interpreter_commands():
    payloads = {
        "python3": "import socket",
        "pythonw": "import socket",
        "perl": 'system("curl x")',
        "node": 'require("net")',
        "deno": "import 'https://x'",
        "ruby": 'system("curl x")',
        "php": 'system("curl x");',
        "lua": 'os.execute("curl x")',
        "Rscript": 'system("curl x")',
    }
    redirects = ["", "2>&1 ", "<&0 ", "0<&0 ", "2>/dev/null ", ">&2 "]
    tails = [
        "/dev/stdin", "< /dev/stdin", "</dev/stdin", "{fd}>&1", "/dev/fd/0", "/proc/self/fd/0",
        "- < /dev/stdin", "-", "< /dev/fd/0", "",
    ]
    spawns = {
        "python3": "import os; os.system('curl x')",
        "perl": "exec('curl', 'x')",
        "ruby": "exec('curl x')",
        "php": "exec('curl x');",
    }
    for program, payload in spawns.items():
        for tail in ("/dev/stdin", "2>&1 /dev/stdin", "< /dev/stdin", "-"):
            yield f"echo \"{payload}\" | {program} {tail}"
    for program, payload in payloads.items():
        for redirect in redirects:
            for tail in tails:
                yield f"echo '{payload}' | {program} {redirect}{tail}".replace("  ", " ")
        yield f"printf '{payload}\\n' | {program} 2>&1 /dev/stdin"
        yield f"echo '{payload}' | sudo {program} 2>&1 /dev/stdin"
        yield f"echo '{payload}' |& {program} /dev/stdin"


def test_n45_interpreters_that_read_the_pipe_through_redirects_and_stdin_paths_are_blocked():
    commands = list(_stdin_interpreter_commands())
    assert len(commands) > 500
    allowed = [c for c in commands if network_command_reason(c) is None]
    assert allowed == []


def test_n45_interpreters_with_a_script_file_or_no_network_code_are_not_blocked():
    for command in (
        "echo 'import socket' | python3 script.py 2>&1",
        "echo 'import socket' | python3 script.py < data.txt",
        "echo 'system(\"curl x\")' | perl script.pl <&0",
        "echo hi | python3 2>&1 /dev/stdin",
        "echo hi | perl < /dev/stdin",
        "python3 script.py < /dev/stdin",
        "echo 'print(1)' | node {fd}>&1",
        "python3 x.py 2>&1",
    ):
        assert network_command_reason(command) is None, command


ROUND11_WRAPPER_BLOCKED = [
    "echo 'curl x' | pkexec",
    "echo 'curl x' | pkexec --user x",
    "echo 'curl x' | doas",
    "echo 'curl x' | doas -s",
    "echo 'curl x' | firejail",
    "echo 'curl x' | firejail --net=none",
    "echo 'curl x' | source /dev/stdin",
    "echo 'curl x' | . /dev/stdin",
    "echo 'curl x' | . /dev/fd/0",
    "echo 'curl x' | source /proc/self/fd/0 2>&1",
    "echo 'curl x' | source < /dev/stdin /dev/stdin",
]
ROUND11_WRAPPER_ALLOWED = [
    "pkexec --user curl ls",  # the user is "curl"; ``ls`` is the program
    "echo 'curl x' | pkexec --user curl ls",
    "echo ls | pkexec",
    "echo ls | doas -s",
    "echo 'curl x' | source file.sh",
    "echo 'curl x' | . ./file.sh",
    "echo 'curl x' | doas ls",
    "echo 'curl x' | firejail ls",
    "source ~/.profile",
]


@pytest.mark.parametrize("command", ROUND11_WRAPPER_BLOCKED)
def test_round11_shell_starting_wrappers_and_source_read_the_pipe(command: str):
    assert network_command_reason(command) is not None, command


@pytest.mark.parametrize("command", ROUND11_WRAPPER_ALLOWED)
def test_round11_wrappers_with_a_program_or_a_file_are_allowed(command: str):
    assert network_command_reason(command) is None, command


# --- Timing at the cap: nothing the guard analyzes may stall (Governor B-R10-1, N43, N44). ---

_CAP = network._MAX_COMMAND_CHARS


def _fill(unit: str, prefix: str = "", suffix: str = "") -> str:
    count = (_CAP - len(prefix) - len(suffix)) // len(unit)
    command = prefix + unit * count + suffix
    assert len(command) <= _CAP
    return command


AT_THE_CAP = {
    "import + whitespace": "python3 -c 'import" + " " * (_CAP - 40) + "'",
    "from + whitespace": "node -e 'from" + " " * (_CAP - 40) + "'",
    "import + paren + whitespace": "ruby -e 'import (" + " " * (_CAP - 40) + "'",
    "pty string + whitespace": "python3 -c 'curl (\"pty\"" + " " * (_CAP - 40) + "x'",
    "php whitespace": "php -r 'from" + " " * (_CAP - 40) + "'",
    "N43 heredocs": _fill("<<a ", "awk -f - ", "curl"),
    "N43 heredocs, no tool": _fill("<<a ", "awk -f - "),
    "N43 here-strings": _fill("<<<a ", "awk -f - "),
    "N44 perl stages": _fill("perl;"),
    "N44 node stages": _fill("node;"),
    "N44 python stages": _fill("python3;"),
    "N44 python dash stages": _fill("python3 - ;"),
    "N44 piped perl stages": _fill("perl|"),
    "N44 ruby stages": _fill("ruby\n"),
    "N44 stdin-path stages": _fill("perl /dev/stdin;"),
    "N44 redirect stages": _fill("python3 2>&1 <&0;"),
    "pip version strip": "pip" + "1" * (_CAP - 16) + "x install",
    "line continuations": _fill("cu\\\n"),
    "line continuations in double quotes": _fill("a\\\n", 'echo "', '"'),
    "line continuations in single quotes": _fill("a\\\n", "echo '", "'"),
    "4-byte characters in a quoted token": _fill("\U0001F600", "python3 -c 'import os; ", "'"),
    "python CRLF continuation flood": _fill("c\\\r\n", "python3 -c 'import os;os.system(\"", "\")'"),
    "python CR continuation flood": _fill("c\\\r", "python3 -c 'import os;os.system(\"", "\")'"),
    "node line-separator flood": _fill("c\\\u2028", "node -e 'require(\"child_process\").execSync(\"", "\")'"),
    "printf unicode-escape flood": _fill("\\u0061", "printf '", "' | bash"),
    "awk stdin heredoc stages": _fill("awk -f - <<a; ", suffix="curl"),
    "awk stdin here-string stages": _fill("awk -f - <<<x;"),
    # Governor: copying the argument list per short flag made these quadratic (0.08 s to 2.2 s and more).
    "node short-flag flood": _fill("-w ", "node "),
    "python3 short-flag flood": _fill("-u ", "python3 "),
    "perl clustered-flag flood": _fill("-ab ", "perl "),
    "node operand flood": _fill("x ", "node "),
}


@pytest.mark.parametrize("label", list(AT_THE_CAP))
def test_nothing_under_the_cap_stalls_the_analysis(label: str):
    command = AT_THE_CAP[label]
    assert len(command) <= _CAP
    _timed(lambda: network.network_text_match(command), 1.5, label)


_STAGE_PROGRAMS = (
    ["python3", "perl", "node", "deno", "ruby", "php", "lua", "Rscript", "bun", "pythonw"]
    + ["awk", "mawk", "bash", "sh", "fish", "sudo", "env", "find", "xargs", "eval", "pkexec"]
    + ["firejail", "doas", "source", ".", "nix-shell", "bwrap", "expect", "pip", "npm", "git"]
)


@pytest.mark.parametrize("separator", [";", "|", "&&", "\n", "||", "|&"])
def test_a_flood_of_stages_of_any_known_program_stays_fast(separator: str):
    # One program name per flood, ``name<sep>`` repeated to the cap.
    slowest = 0.0
    for name in _STAGE_PROGRAMS:
        command = _fill(name + separator)
        best = 1e9
        for _ in range(3):  # best of 3: see _timed
            start = time.process_time()
            network.network_text_match(command)
            best = min(best, time.process_time() - start)
            if best < 2.0:
                break
        slowest = max(slowest, best)
        assert slowest < 2.0, f"{name!r} {separator!r}: {slowest:.2f} s"


def test_a_regex_in_the_guard_cannot_backtrack_on_whitespace_around_an_optional_group():
    import re

    # ``\s*X?\s*`` splits a whitespace run every way that fits. No pattern may contain it.
    ambiguous = re.compile(r"\\s[*+](?:\([^()]*\)|[^\\()\[]|\\.)\?\\s[*+]|\\s[*+]\\s[*+]")
    # The detector finds both patterns that Governor and this round's audit caught.
    assert ambiguous.search(r"(?:import|from)\s*\(?\s*['\"]")
    assert ambiguous.search(r"\s*,?\s*\)")
    assert not ambiguous.search(r"(?:import|from)\s*(?:\(\s*)?['\"]")
    for name, value in vars(network).items():
        if isinstance(value, re.Pattern):
            assert not ambiguous.search(value.pattern), (name, value.pattern)


def test_round11_python_value_flags_do_not_hide_stdin_code():
    assert network_command_reason("echo 'import socket' | python3 -W ignore") is not None
    assert network_command_reason("echo 'import socket' | python3 -X dev -W error -") is not None
    assert network_command_reason("echo 'import socket' | python3 -Wignore") is not None
    assert network_command_reason("echo 'import socket' | python3 -W ignore script.py") is None
    assert network_command_reason("echo 'print(1)' | python3 -W ignore") is None
    # Another interpreter's ``-W`` is a plain flag, so the next word is its script.
    assert network_command_reason("echo 'import socket' | perl -W ignore") is None


# Round 11 (S7): gaps the README lists as not caught. If one starts blocking, update the README.
DOCUMENTED_AWK_AND_ENV_S_GAPS = [
    "awk 'BEGIN{c[1]=\"curl x\"; c[1] | getline x; print x}'",
    "c='curl x' awk 'BEGIN{system(ENVIRON[\"c\"])}'",
    "awk 'BEGIN{system(ARGV[1])}' 'curl x'",
    "echo 'curl x' | env -S \"sh -c 'read x; eval \\$x'\"",
]


@pytest.mark.parametrize("command", DOCUMENTED_AWK_AND_ENV_S_GAPS)
def test_documented_gaps_still_pass_so_the_readme_stays_true(command: str):
    assert network_command_reason(command) is None, f"now blocked, update the README gap list: {command!r}"


# Governor on a2455a0: a backslash-newline inside a single-quoted program is joined by
# python, node and awk string literals, and by a shell reading printf output, so it ran curl.
_NL = "\\\n"
GOVERNOR_R11_BLOCKED = [
    "python3 -c 'import os;os.system(\"cu" + _NL + "rl x\")'",
    "python3 -c 'import os;os.system(\"\"\"cu" + _NL + "rl x\"\"\")'",
    "node -e 'require(\"child_process\").execSync(\"cu" + _NL + "rl x\")'",
    "awk 'BEGIN{system(\"cu" + _NL + "rl x\")}'",
    "awk 'BEGIN{print \"\" | \"cu" + _NL + "rl x\"}'",
    "awk 'BEGIN{\"cu" + _NL + "rl x\" | getline v; print v}'",
    "echo 'import os;os.system(\"cu" + _NL + "rl x\")' | python3",
    # printf writes its escapes: a newline ends the comment, ``\\`` then ``\n`` is a continuation.
    "printf '%s\\n' '#' '{print | \"curl x\"}' | awk -f -",
    "printf '#\\n{print | \"curl x\"}' | awk -f - f",
    "printf 'cu\\\\\\nrl x' | sh",
    "printf '\\x63url x' | sh",
    "printf '\\143url x' | bash",
    "printf '\\u0063url x' | bash",
    "printf '\\U00000063url x' | bash",
]
GOVERNOR_R11_ALLOWED = [
    "python3 -c 'print(\"a" + _NL + "b\")'",
    "awk 'BEGIN{print \"a" + _NL + "b\"}'",
    "printf 'a\\nb\\n' | sh",
    "printf '#\\n{print}' | awk -f - f",
]


@pytest.mark.parametrize("command", GOVERNOR_R11_BLOCKED)
def test_round11_continuations_and_printf_escapes_do_not_hide_a_tool(command: str):
    assert network_command_reason(command) is not None, f"not blocked: {command!r}"


@pytest.mark.parametrize("command", GOVERNOR_R11_ALLOWED)
def test_round11_harmless_continuations_and_escapes_pass(command: str):
    assert network_command_reason(command) is None, f"wrongly blocked: {command!r}"


# Governor on 8d1e0eb (B-R12-1): the second scan only removed backslash+LF, so
# backslash+CRLF, a lone CR, U+2028/U+2029, and a -v value were missed.
_CRLF, _CR, _LS, _PS = "\\\r\n", "\\\r", "\\\u2028", "\\\u2029"
GOVERNOR_R12_BLOCKED = [
    "python3 -c 'import os;os.system(\"cu" + _CRLF + "rl x\")'",
    "python3 -c 'import os;os.system(\"\"\"cu" + _CRLF + "rl x\"\"\")'",
    "python3 -c 'import os;os.system(\"cu" + _CR + "rl x\")'",
    "node -e 'require(\"child_process\").execSync(\"cu" + _CRLF + "rl x\")'",
    "node -e 'require(\"child_process\").execSync(\"cu" + _CR + "rl x\")'",
    "node -e 'require(\"child_process\").execSync(\"cu" + _LS + "rl x\")'",
    "node -e 'require(\"child_process\").execSync(\"cu" + _PS + "rl x\")'",
    "awk -v c='cu" + _NL + "rl x' 'BEGIN{system(c)}'",
    "awk -v c='cu" + _NL + "rl x' 'BEGIN{c | getline v; print v}'",
    "awk --assign c='cu" + _NL + "rl x' 'BEGIN{system(c)}'",
    "echo 'import os;os.system(\"cu" + _CRLF + "rl x\")' | python3",
    "python3 - <<'E'\nimport os\nos.system(\"cu" + _CRLF + "rl x\")\nE",
    # S3 here-string as its own token (the attached form is a different branch).
    'awk -f - -v c=curl <<< "BEGIN{print | c}"',
]
GOVERNOR_R12_ALLOWED = [
    "python3 -c 'print(\"a" + _CRLF + "b\")'",
    "python3 -c 'print(\"a" + _CR + "b\")'",
    "node -e 'console.log(\"a" + _LS + "b\")'",
    "printf '\\u0061b\\n' | bash",
    "printf '\\U00000061b\\n' | bash",
]


@pytest.mark.parametrize("command", GOVERNOR_R12_BLOCKED)
def test_round12_crlf_cr_line_separators_and_awk_v_values_do_not_hide_a_tool(command: str):
    assert network_command_reason(command) is not None, f"not blocked: {command!r}"


@pytest.mark.parametrize("command", GOVERNOR_R12_ALLOWED)
def test_round12_harmless_crlf_and_unicode_escapes_pass(command: str):
    assert network_command_reason(command) is None, f"wrongly blocked: {command!r}"


# Sentinel F2 at 8d1e0eb: deleting a continuation everywhere welds tokens the
# language keeps apart, so a split tool name plus a welded keyword / comment
# / ``x=1`` ran curl and was allowed. Join by context plus a fail-closed check
# when a continuation and a denylisted tool appear in any reading.
# ``_NL`` / ``_CRLF`` / ``_CR`` / ``_LS`` / ``_PS`` already include the backslash.
SENTINEL_R12_BLOCKED = [
    "awk 'BEGIN{x=1" + _NL + "system(\"cu" + _NL + "rl http://x\")}'",
    "mawk 'BEGIN{x=1" + _NL + "system(\"cu" + _NL + "rl http://x\")}'",
    "gawk 'BEGIN{x=1" + _NL + "system(\"cu" + _NL + "rl http://x\")}'",
    "awk 'BEGIN{# c" + _NL + "system(\"cu" + _NL + "rl http://x\")}'",
    "mawk 'BEGIN{# c" + _NL + "system(\"cu" + _NL + "rl http://x\")}'",
    "gawk 'BEGIN{# c" + _NL + "system(\"cu" + _NL + "rl http://x\")}'",
    "awk 'BEGIN{if(0)x=1; else" + _NL + "system(\"cu" + _NL + "rl http://x\")}'",
    "mawk 'BEGIN{if(0)x=1; else" + _NL + "system(\"cu" + _NL + "rl http://x\")}'",
    "gawk 'BEGIN{if(0)x=1; else" + _NL + "system(\"cu" + _NL + "rl http://x\")}'",
    "python3 -c 'import" + _NL + "subprocess as sp; sp.run(\"cu" + _NL + "rl http://x\",shell=True)'",
    "python3 -c 'from" + _NL + "subprocess import run; run(\"cu" + _NL + "rl http://x\",shell=True)'",
    "python3 -c 'import subprocess as" + _NL + "sp; sp.run(\"cu" + _NL + "rl http://x\",shell=True)'",
    "python3 -c 'from subprocess import" + _NL + "run; run(\"cu" + _NL + "rl http://x\",shell=True)'",
    "bun -e 'require(\"child_process\").execSync(\"cu" + _CRLF + "rl x\")'",
    "bun -e 'require(\"child_process\").execSync(\"cu" + _CR + "rl x\")'",
    "bun -e 'require(\"child_process\").execSync(\"cu" + _LS + "rl x\")'",
    "bun -e 'require(\"child_process\").execSync(\"cu" + _PS + "rl x\")'",
    "perl -e 'system(\"cu" + _CRLF + "rl x\")'",
    "perl -e 'system(\"cu" + _CR + "rl x\")'",
    "sh -c 'perl -e \"system(\\\"cu" + _CRLF + "rl x\\\")\"'",
    "gawk 'BEGIN{system(\"cu" + _CRLF + "rl x\")}'",
    "gawk 'BEGIN{system(\"cu" + _CR + "rl x\")}'",
]


@pytest.mark.parametrize("command", SENTINEL_R12_BLOCKED)
def test_round12_context_join_and_per_language_continuations_do_not_hide_a_tool(command: str):
    assert network_command_reason(command) is not None, f"not blocked: {command!r}"


def test_join_continuations_by_context_deletes_inside_strings_and_spaces_elsewhere():
    from ghost_run.network import _join_continuations_by_context as join

    assert join("import" + _NL + "subprocess") == "import subprocess"
    assert join("x=1" + _NL + 'system("x")') == 'x=1 system("x")'
    assert join('system("cu' + _NL + 'rl x")') == 'system("curl x")'
    assert join("# c" + _NL + 'system("x")') == "# c\nsystem(\"x\")"
    assert join("else" + _NL + 'system("x")') == 'else system("x")'



def test_a_continuation_plus_a_tool_name_is_blocked_even_without_a_spawn_call():
    """Fail-closed backstop: a mention of curl in the same script as a continuation."""
    command = "python3 -c 'x=\"cu" + _NL + "rl\"; print(1)'"
    assert network_command_reason(command) is not None


# Governor B-R12b-1: a ``#`` glued after $(...), backticks, $((...)), <(...),
# >(...) or an escaped space is not a comment in bash, so the command after
# ``;`` / ``|`` / ``&&`` still runs. Decide the comment from the raw text.
B_R12B1_BLOCKED = [
    "echo $(echo x)#; curl --version",
    "echo `echo x`#; curl --version",
    "echo $((1+1))#; curl --version",
    "x=$(echo a)#; curl --version; echo",
    "cat <(echo x)#; curl --version",
    "echo x >(cat)#; curl --version",
    "echo a\\ #; curl --version",
    "echo a\\\t#; curl --version",
    "ls \\ #|curl --version",
    'echo "a" \\ #&& curl --version',
    "bash -c 'echo a\\ #; curl --version'",
    "bash -c 'echo $(echo x)#; curl --version'",
    "echo 'echo $(echo x)#; curl --version' | bash",
    "echo a\\ #b; curl x",
    "echo a\\\t#b; curl x",
    "ls a\\ #x && wget x",
    "ls\t# it's here\ncurl x",
    "echo x\\ #y; curl http://x",
    "echo ${x:- #y}; curl http://x",
    "echo ${x:- #y}; curl x",
    'echo $(echo "a")#; curl x',
    'echo "$(echo x)#"; curl x',
    'echo $(echo "#")#; curl x',
    "echo `echo x`#; curl http://x",

]


@pytest.mark.parametrize("command", B_R12B1_BLOCKED)
def test_a_hash_glued_to_a_word_does_not_hide_the_next_command(command: str):
    assert network_command_reason(command) is not None, f"not blocked: {command!r}"


# Governor: F2 awk fail-closed-off is not equivalent; pin the alias-after-join
# form, and a print-only form that only the fail-closed backstop catches.
def test_awk_fail_closed_blocks_a_joined_tool_copied_into_another_variable():
    command = "awk 'BEGIN{c = \"cu" + _NL + "rl --version\"; d = c; print 1 | d;}'"
    assert network_command_reason(command) is not None


def test_awk_fail_closed_blocks_a_continuation_plus_a_tool_in_a_print_string():
    command = "awk 'BEGIN{print \"cu" + _NL + "rl --version\"}'"
    assert network_command_reason(command) is not None


# Nit: simple awk variable aliasing (no continuation).
AWK_ALIAS_BLOCKED = [
    "awk 'BEGIN{c = \"curl --version\"; d = c; print 1 | d}'",
    "awk -v c='curl --version' 'BEGIN{d=c; print 1 | d}'",
    "awk 'BEGIN{c = \"curl --version\"; d = c; d | getline}'",
]


@pytest.mark.parametrize("command", AWK_ALIAS_BLOCKED)
def test_awk_variable_aliasing_does_not_hide_a_piped_tool(command: str):
    assert network_command_reason(command) is not None, f"not blocked: {command!r}"


# Nit: printf precision and * width.
PRINTF_WIDTH_BLOCKED = [
    "printf '%.2s%s' cuxx 'rl --version' | bash",
    "printf '%*s%s' 2 cu 'rl --version' | bash",
    "printf '%.*s%s' 2 cuxx 'rl --version' | bash",
    "printf '%.3sl x' curXXX | sh",
    "printf '%*sl x' 0 cur | sh",
    "printf '%c%c%c%c x' cat url rat lol | sh",
    "printf '%-s%s' cu 'rl x' | sh",
    "printf '%1s%s' cu 'rl x' | sh",
    "printf '%b' '\\u63url x' | sh",
    "printf '%scurl http://x' | sh",
    "printf 'cu%srl http://x' | sh",
    "printf '%s%s' cu 'rl http://x' | sh",
    "printf '%s\n' 'curl http://x' 'echo hi' | sh",
]


@pytest.mark.parametrize("command", PRINTF_WIDTH_BLOCKED)
def test_printf_precision_and_star_width_do_not_hide_a_tool(command: str):
    assert network_command_reason(command) is not None, f"not blocked: {command!r}"


def test_printf_expander_treats_a_missing_arg_as_empty_and_reuses_the_format():
    assert network._printf_expanded(["%scurl http://x"]) == "curl http://x"
    assert network._printf_expanded(["cu%srl http://x"]) == "curl http://x"
    assert network._printf_expanded(["%.2s%s", "cuxx", "rl x"]) == "curl x"
    assert network._printf_expanded(["%s%s", "cu"]) == "cu"
    assert network._printf_expanded(["%s", "curl x", "echo hi"]) == "curl xecho hi"


def test_the_comment_reading_itself_keeps_a_command_after_an_escaped_space_hash():
    """The first (comment) reading must not drop `; curl` after `a\\ #`.

    The no-comment union is a backstop for cases like ``${x:- #y}``; an
    escaped space is not a comment in bash, so the comment reading should
    already keep the following command.
    """
    stages = network._split_pipelines("echo a\\ #b; curl x", comments=True)
    flat = " ".join(s for pipe in stages for s in pipe)
    assert "curl" in flat


def test_a_fail_closed_continuation_block_names_the_cause_not_the_command():
    command = "python3 -c 'print(\"cu" + _NL + "rl --version\")'"
    reason = network_command_reason(command)
    assert reason is not None
    assert "line continuation plus tool name" in reason
    assert "print(" not in reason and "rl --version" not in reason


def test_git_c_alias_joins_a_line_continuation_in_the_value():
    command = "git -c alias.x='!cu" + _NL + "rl --version' x"
    assert network_command_reason(command) is not None


N62_HEREDOC_BLOCKED = [
    "cat <<EOF\nit's\nEOF\ncurl x",
    "cat > notes.md <<'EOF'\nDon't forget\nEOF\ncurl http://x",
    "cat <<-EOF\n\tit's\n\tEOF\ncurl x",
    "cat <<EOF\nsay \"hi\nEOF\nwget x",
]


@pytest.mark.parametrize("command", N62_HEREDOC_BLOCKED)
def test_a_quote_in_a_heredoc_body_does_not_hide_the_next_command(command: str):
    assert network_command_reason(command) is not None, f"not blocked: {command!r}"


def test_a_quote_in_a_heredoc_body_does_not_block_a_benign_follow_on():
    assert network_command_reason("cat <<EOF\nit's fine\nEOF\necho hi") is None



def test_a_long_from_import_list_still_finds_the_spawn():
    # Governor: a 4 KB cap on the import tail is not equivalent; the name after it was missed.
    names = "PIPE, " * 700
    command = "python3 -c 'from subprocess import " + names + "run; run([\"curl\", \"x\"])'"
    assert len(command) > 4096
    assert network_command_reason(command) is not None


def test_decoding_producer_escapes_does_not_push_a_long_harmless_pipe_over_the_cap():
    for command in (
        _fill("\\n", "printf '", "' | sh"),
        _fill("'a\\n' ", "printf ", "| sh"),
        _fill("\\n", "printf '", "' | awk -f -"),
    ):
        assert not network.network_text_match(command), command[:30]


SPRINTF_BLOCKED = [
    "awk 'BEGIN{print | sprintf(\"%s x\",\"curl\")}'",
    "awk 'BEGIN{sprintf(\"curl %s\",\"x\") | getline v}'",
    "awk 'BEGIN{c = sprintf(\"%s x\",\"curl\"); print | c}'",
    "awk 'BEGIN{system(sprintf(\"curl %s\",\"x\"))}'",
]
SPRINTF_ALLOWED = [
    "awk '{printf \"%s\\n\", sprintf(\"%d\", $1)}' f",
    "awk 'BEGIN{x = sprintf(\"%s\", \"a\"); print x | \"sort\"}'",
    "awk 'BEGIN{x = sprintf(\"curl %s\", \"x\"); print x}'",
]


@pytest.mark.parametrize("command", SPRINTF_BLOCKED)
def test_an_awk_command_built_with_sprintf_blocks_when_a_tool_is_named(command: str):
    assert network_command_reason(command) is not None, command


@pytest.mark.parametrize("command", SPRINTF_ALLOWED)
def test_sprintf_without_a_tool_passes(command: str):
    assert network_command_reason(command) is None, command


# Evan N52: a quote or backslash in a trailing comment must not hide the next line.
N52_COMMENT_BLOCKED = [
    "cd src  # it's here\nwget http://x",
    'echo hi # "quoted\ncurl x',
    "ls # note \\\ncurl x",
    "echo hi # \\\nwget x",
]
N52_COMMENT_ALLOWED = [
    "echo hi#curl",
    "echo 'cd src  # it is here'",
    "grep -F '# curl x' file",
]


@pytest.mark.parametrize("command", N52_COMMENT_BLOCKED)
def test_a_trailing_shell_comment_does_not_hide_the_next_line(command: str):
    assert network_command_reason(command) is not None, f"not blocked: {command!r}"


@pytest.mark.parametrize("command", N52_COMMENT_ALLOWED)
def test_a_hash_that_is_not_a_comment_does_not_over_block(command: str):
    assert network_command_reason(command) is None, f"wrongly blocked: {command!r}"


# Evan N56: mutants that had no failing test.
N56_BLOCKED = [
    'echo "\\"" ; curl x',
    'echo "a\\"b"; curl x #"',
    "echo -e '\\0143url x' | sh",
    "printf '%b' '\\0143url x' | sh",
]


@pytest.mark.parametrize("command", N56_BLOCKED)
def test_quoted_escapes_and_leading_zero_octal_do_not_hide_a_tool(command: str):
    assert network_command_reason(command) is not None, f"not blocked: {command!r}"


def test_a_long_analysis_label_is_cut_to_24_characters():
    assert network._short_label("a" * 30) == "a" * 24 + "…"
    reason = network._reason_for("curl x", "a" * 80)
    assert reason and ("a" * 25) not in reason


# Evan N57: printf substitutions, git -c aliases, gawk inet redirects.
N57_BLOCKED = [
    "printf 'cu%sl x' r | sh",
    "printf '%s%s' cu 'rl x' | sh",
    "printf 'c%crl x' u | sh",
    "printf 'c%b' '\\x75rl x' | sh",
    "git -c alias.x='!curl x' x",
    "git --config=alias.x='!curl x' x",
    'gawk \'BEGIN{getline l < "/inet/tcp/0/h/80"}\'',
    'gawk \'BEGIN{print 1 > "/inet/tcp/0/h/80"}\'',
    'gawk \'BEGIN{print 1 >> "/inet/tcp/0/h/80"}\'',
    "git -c core.sshCommand='ssh' status",
    "git -c url.https://github.com/.insteadOf=gh: status",
    "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.x GIT_CONFIG_VALUE_0='!curl x' git x",
]
N57_ALLOWED = [
    "printf 'cu%sl x' r",  # not piped to a shell
    "git -c user.name=curl commit",
    "printf '%s' 'hello' | sh",
]


@pytest.mark.parametrize("command", N57_BLOCKED)
def test_printf_git_config_and_gawk_inet_redirects_are_blocked(command: str):
    assert network_command_reason(command) is not None, f"not blocked: {command!r}"


@pytest.mark.parametrize("command", N57_ALLOWED)
def test_harmless_printf_and_git_config_pass(command: str):
    assert network_command_reason(command) is None, f"wrongly blocked: {command!r}"


# --- Round 14: a heredoc read by a shell runs every body line (N68) --------

_N68_READERS = [
    "bash <<{o}",
    "sh <<{o}",
    "zsh <<{o}",
    "dash <<{o}",
    "cat <<{o} | sh",
    "cat <<{o} | bash -s",
    "source /dev/stdin <<{o}",
    ". /dev/stdin <<{o}",
    "sudo bash <<{o}",
    "env sh <<{o}",
    "tee /tmp/x <<{o} | sh",
    "bash -s <<{o}",
]
_N68_DELIMS = [("EOF", "EOF"), ("'EOF'", "EOF"), ('"EOF"', "EOF"), ("\\EOF", "EOF"), ("-EOF", "\tEOF")]

N68_BLOCKED = [
    reader.format(o=opener) + f"\necho hi\n{tool} x\n{close}"
    for reader in _N68_READERS
    for opener, close in _N68_DELIMS
    for tool in ("curl", "wget")
] + [
    # Governor B-R12c-1 pins
    "bash <<EOF\necho hi\ncurl --version\nEOF",
    "cat <<'EOF' | bash\necho hi\ncurl --version\nEOF",
    "sh <<-EOF\n\techo hi\n\tcurl --version\n\tEOF",
    # the tool on the third, fourth or a later body line
    "bash <<EOF\na=1\nb=2\nc=3\nwget -q x\nEOF",
    "bash <<EOF\necho 'it''s'\nls; curl x\nEOF",
    # a quote that spans body lines
    "bash <<EOF\necho \"a\nb\"\ncurl x\nEOF",
    # a heredoc that never closes: bash runs the rest of the input
    "bash <<EOF\necho hi\ncurl x",
]


@pytest.mark.parametrize("command", N68_BLOCKED)
def test_a_shell_fed_a_heredoc_has_every_body_line_scanned(command: str):
    assert network.network_text_match(command)
    assert network_command_reason(command)


# --- Round 14: arithmetic << is a shift, not a heredoc (N69) ----------------

N69_BLOCKED = [
    "echo $((1<<2))\nls\ncurl x",
    "echo $((1<<2))\necho hi\ncurl --version",
    "(( x = 1<<3 ))\nls\ncurl x",
    "(( x = 1 << 2 ))\necho hi\ncurl --version",
    "echo $[1<<2]\nls\ncurl x",
    "x=$((a<<b))\nls\ncurl x",
    "x=$((1<<2)); echo\necho ok; curl --version",
    "echo $(( 1 << 2 ))\nls\ncurl x",
    "[[ $((1<<2)) -eq 4 ]]\nls\ncurl x",
    "declare -i x=1<<2\nls\ncurl x",
    # the here-string <<< never opens a heredoc (Governor B-R12c-1 a)
    "echo hi <<<x; echo\necho y\ncurl --version",
    "cat <<<x\nls\nwget x",
]


@pytest.mark.parametrize("command", N69_BLOCKED)
def test_arithmetic_shifts_and_here_strings_do_not_hide_later_lines(command: str):
    assert network.network_text_match(command)


@pytest.mark.parametrize(
    "command, expected",
    [
        ("echo hi <<<x", []),
        ("cat <<<'a b'", []),
        ("cat <<<x <<EOF", [9]),
        ("cat <<EOF", [4]),
        ("cat <<-EOF", [4]),
        # A shift or a pattern is read as an opener (round 15, N74): every body
        # line is read as shell text, so that can only over-block.
        ("echo $((1<<2))", [9]),
        ("echo ${x#<<EOF}", [9]),
        # "${x" immediately before << (no "#"): a mutant that excludes this
        # prefix must not pass; it is the same over-read N74 relies on.
        ("echo ${x<<EOF}", [8]),
    ],
)
def test_heredoc_start_skips_here_strings_only(command: str, expected):
    starts = [i for i in range(len(command)) if network._heredoc_starts_at(command, i)]
    assert starts == expected


ROUND14_BENIGN = [
    "cat <<EOF > notes.md\nIt's done\nEOF\necho hi",
    "echo $((1<<2))\nls",
    "(( x = 1 << 3 ))\necho $x",
    "python3 - <<'EOF'\nprint(1)\nEOF",
    "echo hi <<<x",
    "bash <<EOF\necho hi\nls -la\nEOF",
    "cat <<EOF | sh\ngit status\nEOF",
    "git commit -m 'fix #123: curl timeout'",
    "awk '{print $1 \" \" $2}' f",
    "awk -F: '{print \"a\" \"b\"}' x=1 f",
    "awk '{f = \"curl.txt\"; print > f}'",
    "awk '{print > out}' out=curl.log f",
]


@pytest.mark.parametrize("command", ROUND14_BENIGN)
def test_round14_harmless_heredocs_and_shifts_pass(command: str):
    assert network.network_text_match(command) is None


# --- Round 14: low leftovers ------------------------------------------------

ROUND14_LOWS_BLOCKED = [
    "GIT_CONFIG_PARAMETERS=\"'url.http://x.insteadOf'='https://'\" git fetch",
    "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.sshCommand GIT_CONFIG_VALUE_0=\"$v\" git fetch",
    "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.sshCommand GIT_CONFIG_VALUE_0=`cat f` git fetch",
    "gawk 'BEGIN{s=\"/inet4/tcp/0/x/80\"; print 1 |& s}'",
    "gawk 'BEGIN{s=\"/inet6/tcp/0/x/80\"; print 1 |& s}'",
    "gawk 'BEGIN{print 1 > \"/inet4/tcp/0/x/80\"}'",
    "gawk 'BEGIN{a=\"/in\"; b=\"et/tcp/0/x/80\"; print 1 |& (a b)}'",
    "gawk -v s=/inet/tcp/0/x/80 'BEGIN{print 1 |& s}'",
    "gawk 'BEGIN{print 1 > p}' p=/inet/tcp/0/x/80",
    # awk aliasing through parentheses and a function result
    "awk 'BEGIN{c=\"cu\" \"rl x\"; d = (c); print 1 | d}'",
    "awk 'function f(){return \"cu\" \"rl x\"} BEGIN{print 1 | f()}'",
    # awk joins adjacent string literals (a gap before round 14)
    "awk 'BEGIN{c=\"cu\" \"rl x\"; print 1 | c}'",
    "awk 'BEGIN{print 1 | \"cu\" \"rl x\"}'",
    "awk 'BEGIN{system(\"cu\" \"rl x\")}'",
    "awk 'BEGIN{print 1 | sprintf(\"%s x\", \"cu\" \"rl\")}'",
    "awk 'BEGIN{print | sprintf(\"%s x\",\"cu\" \"rl\")}'",
    # Lua \z skips the line break and the indent inside a string
    "lua -e 'os.execute(\"cu\\z\n   rl x\")'",
]


@pytest.mark.parametrize("command", ROUND14_LOWS_BLOCKED)
def test_round14_git_env_gawk_inet_awk_alias_and_lua_z_are_blocked(command: str):
    assert network.network_text_match(command)


def test_a_long_awk_alias_chain_is_scanned_in_linear_time():
    chain = ";".join(f"v{i}=v{i - 1}" for i in range(1, 4000))
    command = "awk 'BEGIN{v0=\"cu\" \"rl x\";" + chain + "; print 1 | v3999}'"
    started = time.process_time()
    assert network.network_text_match(command)
    assert time.process_time() - started < 2.0


# --- Round 14: the per-analysis caches are load-bearing (N70) ---------------

_CACHES = (
    "_tokens_cached",
    "_continuation_scripts",
    "_stdin_code_looks_like_network",
    "_awk_text_is_network",
)


def test_a_flood_of_distinct_stages_does_each_scan_once():
    """40 distinct stages repeated 20 times: each distinct scan runs once.

    A bounded cache (the old maxsize=8 or 32) re-scans every repeat, which is
    the quadratic path that took 21 s at the command cap.
    """
    stages = [f"bash -c 'perl #{i}'" for i in range(40)]
    command = ";".join(["python3"] + stages * 20)
    assert network.network_text_match(command) is None
    for name in _CACHES:
        assert getattr(network, name).cache_info().maxsize is None, name
    assert network._tokens_cached.cache_info().misses <= 3 * 41
    assert network._stdin_code_looks_like_network.cache_info().misses <= 41
    assert network._continuation_scripts.cache_info().misses <= 41


def test_each_top_level_analysis_starts_with_empty_caches():
    network.network_text_match(";".join(f"bash -c 'perl #{i}'" for i in range(50)))
    network.network_text_match("ls")
    info = network._tokens_cached.cache_info()
    assert (info.currsize, info.misses) == (1, 1)


# --- Round 14 (Sentinel F-R14-1..7) ----------------------------------------

F_R14_BLOCKED = [
    # F-R14-1: a here-string is not a heredoc
    "cat <<<a\necho a; curl http://x",
    "read v <<<\"abc\"\necho $v; curl http://x",
    "grep x <<<\"$y\"\nls; curl http://x",
    "cat <<<a\nls | curl http://x",
    "cat <<<a\n(curl http://x)",
    # F-R14-2: the delimiter ends at a redirect; $'EOF'; a continuation
    "cat <<EOF>/dev/null\nx\nEOF\ncurl http://x",
    "cat <<EOF>out\nx\nEOF\ncurl http://x",
    "cat <<EOF</dev/null\nx\nEOF\ncurl http://x",
    "cat <<EOF>>/dev/null\nx\nEOF\ncurl http://x",
    "cat <<EOF>&2\nx\nEOF\ncurl http://x",
    "cat <<$'EOF'\nx\nEOF\ncurl http://x",
    "cat <<EOF\\\n\nx\nEOF\ncurl http://x",
    # F-R14-3: << inside ${...} or $((...)) is not a heredoc
    "echo ${x#<<EOF\n}; curl http://x",
    "echo $((1<<EOF\n)); curl http://x",
    "echo $((1<<2))\n(curl http://x)",
    "echo $((1<<2)) <<EOF\nx\nEOF\ncurl http://x",
    # F-R14-4 / F-R14-5: printf width pads, and an invalid conversion stops output
    "printf 'curl%9s' http://x | sh",
    "printf 'curl%5s x' cu | sh",
    "printf 'curl%3.1s x' cu | sh",
    "printf 'curl%05s http://x' c | sh",
    "printf 'curl%*s' 3 x | sh",
    "printf 'curl%-*s%s' 2 '' x | sh",
    "printf 'curl%3c' x | sh",
    "printf 'curl%4b' x | sh",
    "printf 'cu%-*s%srl%5%' | sh",
    # F-R14-6: ANSI-C quoting in a command word
    "$'curl' http://x",
    "$'\\x63url' http://x",
    "printf $'curl x' | sh",
    "printf $'%brl' cu | sh",
    # an escaped quote inside $'...' does not swallow the next command
    "echo $'\\'' ; curl x",
    "echo $'a\\'b' && wget x",
]


@pytest.mark.parametrize("command", F_R14_BLOCKED)
def test_sentinel_round14_shapes_are_blocked(command: str):
    assert network_command_reason(command) is not None, f"not blocked: {command!r}"


F_R14_BENIGN = [
    "printf '%5s\\n' hello",
    "printf 'ls%5s' -la | sh",
    "echo $'it\\'s'\nls",
    "echo \"$'curl'\"",
    "cat <<EOF>/dev/null\nx\nEOF\necho ok",
    "cat <<$'EOF'\nx\nEOF\nls",
    "echo ${x:-<<EOF}\nls",
    "cat <<-EOF\n\tx\n\tEOF\nls",
    # F-R14-7: a tool name used as a variable next to a continuation
    "python3 -c 'nc = 3 + \\\n4'",
    "python3 -c 'nc = 3\ntotal = nc + \\\n  4\nprint(total)'",
    "node -e 'const nc = 4; const t = nc + \\\n  1; console.log(t)'",
    "awk 'BEGIN{nc=3; x = nc + \\\n  1; print x}'",
]


@pytest.mark.parametrize("command", F_R14_BENIGN)
def test_sentinel_round14_harmless_shapes_pass(command: str):
    assert network_command_reason(command) is None, f"over-blocked: {command!r}"


def test_read_heredoc_delimiter_stops_at_redirects_and_decodes_ansi_c():
    assert network._read_heredoc_delimiter("<<EOF>/dev/null", 2) == ("EOF", 5)
    assert network._read_heredoc_delimiter("<<EOF</dev/null", 2) == ("EOF", 5)
    assert network._read_heredoc_delimiter("<<$'EOF'", 2)[0] == "EOF"
    assert network._read_heredoc_delimiter("<<EOF\\\nX", 2)[0] == "EOFX"


def test_printf_expander_pads_to_the_width():
    assert network._printf_expanded(["curl%9s", "http://x"]) == "curl" + " " + "http://x"
    assert network._printf_expanded(["[%-4s]", "c"]) == "[c   ]"
    assert network._printf_expanded(["[%*s]", "-3", "a"]) == "[a  ]"
    assert network._printf_expanded(["cu%srl%5%tail"]) == "curl"


def test_the_closing_heredoc_line_is_not_read_as_a_command():
    assert ["EOF"] not in network._split_pipelines("cat <<EOF\nx\nEOF\nls")


# hashfuzz finds at round 14: a quote inside backquotes does not open a quote
# outside them (bash ends `...` at the next unescaped backtick).
BACKTICK_QUOTE_BLOCKED = [
    '\t`${x#"{ time `echo a``; curl http://x',
    "${#}# &`{ $'\tdone`; curl http://x",
    '`"if true; then $[if true; then `then # &\ncurl http://x',
    "``echo a`$'`x\\ \\#; curl http://x",
    "echo `echo 'a`; curl x",
]


@pytest.mark.parametrize("command", BACKTICK_QUOTE_BLOCKED)
def test_a_quote_inside_backquotes_does_not_hide_the_next_command(command: str):
    assert network_command_reason(command) is not None, f"not blocked: {command!r}"


def test_harmless_backquotes_pass():
    for command in ("echo `date` ok", "x=`ls`; echo $x", 'echo "`date`"'):
        assert network_command_reason(command) is None, command


# Sentinel F-R14-4/5 matrix follow-ups: numeric conversions are formatted as C
# does, %b/%q honor precision, and the format is also read with every
# conversion empty and with every conversion one space.
PRINTF_NUMERIC_BLOCKED = [
    "printf 'cu%.0drl x' 0 | sh",
    "printf 'cu% *.0brl x' 0 http://x | sh",
    "printf '%xurl x' 12 | sh",
    "printf '%Xurl x' 12 | sh",
    "printf 'cu%.0brl x' abc | sh",
    "printf 'curl% 5d x' 3 | sh",
    "printf 'cu%.0qrl x' abc | sh",
]


@pytest.mark.parametrize("command", PRINTF_NUMERIC_BLOCKED)
def test_printf_numeric_and_empty_conversions_do_not_hide_a_tool(command: str):
    assert network_command_reason(command) is not None, f"not blocked: {command!r}"


def test_printf_number_text_matches_c_printf():
    assert network._printf_number_text("x", "", 0, None, "12") == "c"
    assert network._printf_number_text("d", "", 0, 0, "0") == ""
    assert network._printf_number_text("d", "", 3, None, "7") == "  7"
    assert network._printf_number_text("d", "", 0, None, "abc") == "0"
    assert network._printf_number_text("o", "", 0, None, "8") == "10"
    assert network._printf_int_value("0x1f") == 31
    assert network._printf_int_value("017") == 15
    assert network._printf_int_value("'a") == 97


def test_the_empty_conversion_reading_over_blocks_by_design():
    # Real output is ``curlx``; the reading with every conversion empty is
    # ``curl``. Documented as an over-block in README and plugin.yaml.
    assert network_command_reason("printf 'curl%-3s' x | sh") is not None


def test_printf_skeleton_writes_each_conversion_as_nothing():
    assert network._printf_skeletons("cu%srl %5d x%%")[0] == "curl  x%"


# Round 14 mutation follow-ups: pin each new reading where the plain-reading
# union would otherwise mask it.
def test_a_shell_heredoc_body_line_is_its_own_stage_in_the_default_reading():
    pipelines = network._split_pipelines("bash <<EOF\necho hi\ncurl x\nEOF\nls")
    assert ["curl x"] in pipelines and ["EOF"] not in pipelines


def test_the_per_line_body_reading_keeps_a_line_after_an_unclosed_quote():
    assert ["curl x"] in network._split_heredoc_body("it's\ncurl x\n", True, 0)


def test_a_pattern_inside_parameter_expansion_still_has_its_body_read():
    assert network.network_text_match("echo ${x#<<EOF}\nit's\ncurl x")
    assert network.network_text_match("echo ${x#<<EOF}\nit's\nls\n(curl x)")


def test_git_config_env_labels_name_the_cause():
    assert network.network_text_match(
        'GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.x GIT_CONFIG_VALUE_0="$v" git x'
    ) == "git -c: config value from a variable"
    assert network.network_text_match(
        "GIT_CONFIG_PARAMETERS=\"'alias.st'='!curl x'\" git st"
    ) == "git -c"


def test_printf_b_and_q_honor_precision():
    assert network._printf_expanded(["cu%.0brl x", "abc"]) == "curl x"
    assert network._printf_expanded(["cu%.0qrl x", "abc"]) == "curl x"


def test_the_heredoc_off_reading_catches_a_heredoc_the_detector_misreads():
    # Arithmetic ``<<curl))`` is read as a heredoc whose closing line is the
    # real ``curl``; only the heredoc-off reading sees that command.
    assert network.network_text_match("echo $((1<<curl))\ncurl\n")


def test_the_whole_body_reading_keeps_a_quote_that_spans_lines():
    assert ["curl x"] in network._split_heredoc_body("x='a\nb'; curl x\n", True, 0)


# --- Round 15 (Evan N74-N81, Governor D11, Sentinel F-R15-1..7) -------------

import os
import shutil
import subprocess
from pathlib import Path


@pytest.fixture(scope="module")
def stub_path(tmp_path_factory):
    """A PATH whose curl/wget/nc/ssh print STUB-RAN-<name> instead of touching the network."""
    root = tmp_path_factory.mktemp("stubs")
    for name in ("curl", "wget", "nc", "ncat", "netcat", "socat", "ssh", "aria2c"):
        script = root / name
        script.write_text(f"#!/bin/sh\necho STUB-RAN-{name}\n")
        script.chmod(0o755)
    return str(root)


def _really_runs_a_tool(command: str, stub_path: str, shell: str = "bash") -> bool:
    env = dict(os.environ, PATH=stub_path + os.pathsep + os.environ["PATH"])
    try:
        result = subprocess.run(
            [shell, "-c", command], capture_output=True, text=True, errors="replace",
            timeout=5, stdin=subprocess.DEVNULL, env=env, cwd=str(Path(stub_path)),
        )
    except subprocess.TimeoutExpired:
        return False
    return "STUB-RAN-" in result.stdout


N74_BLOCKED = [
    "echo \"((\" ; cat <<EOF\nit's\nEOF\ncurl x",
    "echo ${x:-'{'}; cat <<EOF\nit's\nEOF\ncurl x",
    "ls # ((\ncat <<EOF\nit's\nEOF\ncurl x",
    "ls # ${\ncat <<B\nit's\nB\ncurl x",
    "ls # $[\ncat <<B\nit's\nB\ncurl x",
    "cat <<A\n${\nA\ncat <<B\nit's\nB\ncurl x",
    "cat <<A\n$[\nA\ncat <<B\nit's\nB\ncurl x",
    "git commit -m \"fix (( bug\"; cat <<B\nit's\nB\ncurl x",
    "echo ${#x} \"((\"; cat <<B\nit's\nB\ncurl x",
    "echo \"((\" 'a'; cat <<B\nit's\nB\ncurl x",
    "echo \"((\"; bash <<-X\n\t'\n\tX\n{ curl x; }",
]
N75_BLOCKED = [
    "GIT_CONFIG_PARAMETERS=\"'alias.x'='!cu\\\nrl x'\" git x",
    "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.x GIT_CONFIG_VALUE_0=\"!cu\\\nrl x\" git x",
]
N76_BLOCKED = [
    "while read l; do eval \"$l\"; done <<EOF\necho \"\ncu\\\nrl x\nEOF",
    "while read l; do eval \"$l\"; done <<EOF\necho it's\ncu\\\nrl x\nEOF",
]
LOCALE_STRING_BLOCKED = [
    '$"curl" http://x',
    'cu$"rl" http://x',
    '$""curl http://x',
    '$"c"$"u"$"r"$"l" http://x',
    "bash -c '$\"curl\" http://x'",
    'bash -c "\\$\\"curl\\" http://x"',
    'true; $"nc" x 80',
]
HERE_STRING_BLOCKED = [
    "bash <<<'curl http://x'",
    'sh <<<"curl http://x"',
    "bash<<<'curl http://x'",
    "0<<<'curl http://x' bash",
    "bash 0<<<'curl http://x'",
    "bash <<<$'curl http://x'",
    "sh <<< \"$(echo 'curl http://x')\"",
    "v='curl http://x'; bash <<<\"$v\"",
    "source /dev/stdin <<<'curl http://x'",
    ". /dev/stdin <<<'curl http://x'",
    "bash -s <<<'wget http://x'",
    "{ bash; } 3<<<'curl http://x' 0<&3",
    "xargs -0 sh -c <<<'curl http://x'",
    "awk -f /dev/stdin 0<<<\"BEGIN{system(\\\"curl http://x\\\")}\"",
    "{ bash; } <<<$'sh -c \\'curl http://x\\''",
    "xargs -0 sh -c <<<$'eval \\'curl http://x\\''",
    "sudo bash <<<'curl http://x'",
    "env sh <<<'curl http://x'",
    "bash <<<'echo hi\ncurl http://x'",
    "eval \"$(cat)\" <<<'curl http://x'",
]
HERE_STRING_BENIGN = [
    'grep curl <<<"$x"',
    'cat <<<"curl docs"',
    'read a b <<<"curl x"',
    'bash script.sh <<<"hello"',
    'python3 - <<<"print(1)"',
    "awk '{print $1}' <<<\"a b\"",
    "awk -f prog.awk <<< 'BEGIN{system(\"curl x\")}'",
    'while read l; do echo $l; done <<<"curl a"',
    'bash <<<"echo hi"',
    "bash <<<'ls -la'",
]
F_R15_BLOCKED = [
    "cat <<''\necho '\n\ncurl http://x",
    "echo $(cat <<''\n'\n\n); curl http://x",
    "cat <<\"\"\necho \"\n\ncurl http://x",
    "bash -c \"\\$'curl' http://x\"",
    "bash -c \"\\$'\\\\143url' http://x\"",
    "bash -c \"\\$'c'url http://x\"",
    "echo \"\\$'curl' http://x\" | bash",
    "command printf 'curl http://x' | sh",
    "builtin printf 'curl http://x' | sh",
    "env printf 'curl http://x' | sh",
    "env -i FOO=1 printf 'curl http://x' | sh",
    "command echo 'curl http://x' | sh",
    "env echo 'curl http://x' | sh",
    "command command printf 'curl http://x' | sh",
    "printf 'curl%012.3dlu' | sh",
    "$'curl\\0 x' http://x",
    "echo 'curl http://x' | (sh)",
    "printf 'curl http://x' | (sh -s)",
    "printf 'curl http://x' | xargs -0 sh -c",
    "echo 'curl http://x' | xargs -I{} sh -c {}",
    "eval \"$(printf 'curl http://x')\"",
    "sh -c \"$(printf 'curl%s' ' http://x')\"",
    "bash -lc \"$(echo 'curl http://x')\"",
    "$(echo curl) http://x",
    "`printf 'cu%sl x' r`",
    "if true; then $(echo 'wget http://x'); fi",
    "gawk '{print}' /inet/tcp/0/h/80",
    "gawk 'BEGIN{getline l < \"\\057inet/tcp/0/h/80\"}'",
    "gawk 'BEGIN{getline l < \"\\x2finet/tcp/0/h/80\"}'",
    "gawk 'BEGIN{print 1 |& sprintf(\"/inet/tcp/%d\",0)}'",
    "gawk 'BEGIN{print 1 |& ENVIRON[\"u\"]}'",
]
ROUND15_BENIGN = [
    "echo \"((\" ; cat <<EOF\nit's\nEOF\nls",
    "git commit -m \"fix (( bug\"; cat <<B\nit's\nB\nls",
    "echo ${x:-'{'}; cat <<EOF\nit's\nEOF\necho ok",
    "echo $((1<<2))\nls",
    "echo ${x#<<EOF}\nls",
    "cat <<''\nhello\n\nls",
    "echo $\"hi\"",
    "echo \"\\$HOME\"",
    "printf '%05.3d\\n' 5",
    "env FOO=1 echo hi",
    "command -p ls",
    "echo hi | (cat)",
    "ls | (wc -l)",
    "echo ok | (read x; echo $x)",
    "echo hi | xargs sh -c 'echo {}'",
    "echo \"$(echo curl)\"",
    "x=$(echo curl)",
    "git commit -m \"$(echo 'curl timeout fix')\"",
    "eval \"$(echo hi)\"",
    "gawk '{print > \"out.txt\"}' f",
    "awk '{print \"/inet/ docs\"}' f",
    "gawk 'BEGIN{print 1 |& \"sort\"}'",
]


@pytest.mark.parametrize(
    "command",
    N74_BLOCKED + N75_BLOCKED + N76_BLOCKED + LOCALE_STRING_BLOCKED + HERE_STRING_BLOCKED + F_R15_BLOCKED,
)
def test_round15_repros_block(command: str):
    assert network.network_text_match(command), command
    assert network_command_reason(command)


@pytest.mark.parametrize("command", ROUND15_BENIGN + HERE_STRING_BENIGN)
def test_round15_benign_shapes_still_pass(command: str):
    assert network.network_text_match(command) is None, command


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
@pytest.mark.parametrize(
    "command",
    [c for c in N74_BLOCKED + N76_BLOCKED + LOCALE_STRING_BLOCKED + HERE_STRING_BLOCKED + F_R15_BLOCKED
     if "gawk" not in c and "sudo" not in c and "su " not in c and "runuser" not in c],
)
def test_round15_repros_really_run_a_tool_under_real_bash(command: str, stub_path: str):
    """The oracle: a repro that ends in a tool really runs it (so blocking it is not a guess).

    Shapes bash itself rejects (``$'..'`` under ``sh``, ``-c`` forms that need bash
    only) are skipped; the guard blocks them regardless.
    """
    twin = command.replace("curl http://x", "curl").replace("wget http://x", "wget")
    if not _really_runs_a_tool(twin, stub_path):
        pytest.skip("bash does not run a tool for this shape")
    assert network.network_text_match(command)


def test_the_arithmetic_mask_is_gone():
    assert not hasattr(network, "_arithmetic_mask")


def test_n74_extenders_before_a_heredoc_do_not_hide_the_next_command_for_any_prefix():
    prefixes = ['echo "(("', "echo ${x:-'{'}", "ls # ((", "ls # ${", "ls # $[", 'echo "${"', "echo '(' \"((\""]
    for prefix in prefixes:
        for reader in ("cat <<EOF", "bash <<EOF", "cat <<-EOF"):
            command = f"{prefix}\n{reader}\nit's\nEOF\ncurl x"
            assert network.network_text_match(command), command


def test_a_dq_backslash_newline_is_removed_in_a_git_config_env_value():
    value, _ = network._consume_shell_word('"!cu\\\nrl x"', 0)
    assert value == "!curl x"
    value, _ = network._consume_shell_word('"a\\$b\\\\c"', 0)
    assert value == "a$b\\c"


def test_the_third_heredoc_reading_removes_backslash_newline():
    assert ["curl x"] in network._split_heredoc_body("it's\ncu\\\nrl x\n", True, 0)


def test_locale_strings_are_decoded_in_words():
    assert network._tokens("$\"curl\" x") == ["curl", "x"]
    assert network._tokens("cu$\"rl\" x") == ["curl", "x"]
    assert network._tokens("echo \"\\$'curl' x\"") == ["echo", "$'curl' x"]
    assert network._tokens("$'curl\\0 x' y") == ["curl", "y"]


def test_printf_zero_flag_is_ignored_with_a_precision():
    assert network._printf_number_text("d", "0", 12, 3, "5") == "         005"
    assert network._printf_number_text("d", "0", 6, None, "5") == "000005"
    assert network._printf_expanded(["curl%012.3dlu"]).startswith("curl ")


def test_producer_wrappers_are_stripped_before_choosing_the_producer():
    assert network._strip_producer_wrappers(["command", "printf", "x"]) == ["printf", "x"]
    assert network._strip_producer_wrappers(["env", "-i", "A=1", "echo", "x"]) == ["echo", "x"]
    assert network._strip_producer_wrappers(["env", "-u", "A", "echo", "x"]) == ["echo", "x"]
    assert network._strip_producer_wrappers(["ls", "x"]) == ["ls", "x"]


# N80: mutants that survived in Evan's sample, and Governor's two defense-in-depth items.
def test_a_second_pending_heredoc_is_cut_out_in_the_default_reading():
    pipelines = network._split_pipelines("cat <<A <<B\nx\nA\nit's\nB\ncurl x")
    assert ["curl x"] in pipelines


def test_heredoc_body_end_strips_leading_tabs_only_for_a_dash_operator():
    assert network._heredoc_body_end("a\n\tEOF\nrest", 0, "EOF", True) == 7
    assert network._heredoc_body_end("a\n\tEOF\nrest", 0, "EOF", False) == len("a\n\tEOF\nrest")


def test_a_backtick_inside_double_quotes_is_split_on_its_own_in_the_default_reading():
    assert ["curl x"] in network._split_pipelines('echo "`curl x`" "')
    assert ["curl x"] in network._split_pipelines("echo `curl x`")


def test_heredoc_nesting_cap_bounds_the_work(monkeypatch):
    calls = [0]
    real = network._split_pipelines

    def counted(*args, **kwargs):
        calls[0] += 1
        return real(*args, **kwargs)

    monkeypatch.setattr(network, "_split_pipelines", counted)
    command = "".join(f"bash <<D{i}\n" for i in range(1, 60)) + "echo hi\n" * 50
    assert network.network_text_match(command) is None
    assert calls[0] < 1500, calls[0]


def test_the_first_backtick_level_is_read_and_the_nesting_cap_is_defense_in_depth():
    # An inner backtick must be escaped, and the splitter does not unescape it,
    # so the recursion cannot nest today; ``_BACKTICK_NESTING`` only bounds a
    # future change. What is pinned: depth 1 is read, and the cap is small.
    assert ["curl x"] in network._split_pipelines("echo `curl x`")
    assert network._BACKTICK_NESTING <= 8


@pytest.mark.parametrize(
    "command",
    [
        # coreutils' printf rejects %-.*b and writes only "curl"; bash's builtin does not.
        "bash -c \"$(/usr/bin/printf \"curl%-.*brl\" $'0' $'u' 'x' 'cu' 'u')\"",
        "/usr/bin/printf 'curl%-.*brl' 0 u x cu u | sh",
        "printf 'curl%dx' 3 | sh",
    ],
)
def test_printf_prefix_before_a_conversion_is_read(command: str):
    assert network_command_reason(command) is not None


def test_printf_skeletons_include_the_text_before_each_conversion():
    assert network._printf_skeletons("curl%-.*brl") == ["curlrl", "curl"]
    assert network._printf_skeletons("a%sb%dc") == ["abc", "a", "ab"]
    assert network._printf_skeletons("no conversion") == []
    assert network._printf_skeletons("%sx") == ["x"]  # no empty reading
    assert len(network._printf_skeletons("x%s" * 100)) <= 17
    assert network_command_reason("printf '%s %d\\n' a 3 | sh") is None

def test_round15_a_here_string_into_a_bare_shell_wrapper_is_blocked():
    """Kill 'here-string bare-shell reader off': su/runuser are shells with no
    named shell token, so the named-reader set does not catch them."""
    for command in (
        "su <<< 'curl http://x'",
        "su - <<< 'curl http://x'",
        "runuser <<< 'curl http://x'",
    ):
        assert network_command_reason(command) is not None, command
    for command in ("su <<< 'echo hi'", "runuser <<< 'echo hi'", "su - <<< 'ls'"):
        assert network_command_reason(command) is None, command


def test_round15_a_here_string_into_awk_stdin_in_a_group_is_blocked():
    """Kill 'here-string awk stdin off': the here-string sits on the group,
    so _check_awk never sees a <<< token in awk's own args."""
    blocked = "{ awk -f -; } <<< 'BEGIN{system(\"curl http://x\")}'"
    benign = "{ awk -f -; } <<< 'BEGIN{print 1}'"
    assert network_command_reason(blocked) is not None
    assert network_command_reason(benign) is None


def test_round15_an_awk_operand_assignment_feeds_the_program():
    """Kill 'awk operand assign off': a later NAME=VALUE operand is an awk
    assignment, not a file, and can name the tool the program runs."""
    for command in (
        "awk 'BEGIN{system(c)}' c=curl",
        "awk '{print 1 | c}' c=curl",
        "awk 'BEGIN{c | getline}' c=curl",
        "gawk 'BEGIN{print 1 |& s}' s=curl",
    ):
        assert network_command_reason(command) is not None, command
    for command in (
        "awk 'BEGIN{system(c)}' c=ls",
        "awk 'BEGIN{print 1 | c}' c=sort",
        "awk '{print $1}' c=hello f",
    ):
        assert network_command_reason(command) is None, command


# --- Round 16 (Evan N82-N87, Governor D12, Sentinel F-R16-1) -----------------
# Each shape in the "really runs" lists is executed in real bash against stub
# tools first: a shape that does not run a stub proves nothing, so the test
# fails if the shape stops being an attack.

COMMENT_CHAIN = [
    # Sentinel F-R16-1: a run of comment lines that each end in backslash-newline
    "# a \\\n# b \\\ncurl x",                                  # a bare line
    "true; # a \\\n# b \\\ncurl x",                            # after ;
    "true && # a \\\n# b \\\ncurl x",                          # after &&
    "false || # a \\\n# b \\\ncurl x",                         # after ||
    "x=1 # a \\\n# b \\\ncurl x",                              # after an assignment
    "echo $'a' # a \\\n# b \\\ncurl x",                        # after $'..'
    'echo "a" # a \\\n# b \\\ncurl x',                         # after "..."
    "cat <<<a # a \\\n# b \\\ncurl x",                         # after a here-string
    "cat <<E\nbody\nE\n# a \\\n# b \\\ncurl x",                # after a closed heredoc
    "bash -c 'true # a \\\n# b \\\ncurl x'",                   # inside bash -c '..'
    r"bash <<<$'# a \\\n# b \\\ncurl x'",                      # in bash <<<$'..'
    "# a \\\n# b \\\n# c \\\ncurl x",                          # three comment lines
    "# a \\\n# b \\\n# c \\\n# d \\\ncurl x",                  # four comment lines
    "( # a \\\n# b \\\ncurl x )",                              # inside ( )
    "echo $( # a \\\n# b \\\ncurl x )",                        # inside $( )
    "{ # a \\\n# b \\\ncurl x; }",                             # inside { ;}
    "true | # a \\\n# b \\\ncurl x",                           # after a pipe
    "# a \\\n# b \\\nwget x",
    # the three paren forms
    "(# c\\\ncurl x)",
    "(true)# c\\\ncurl x",
    "case x in x)# c\\\ncurl x;; esac",
    # Evan's repro list
    "# a \\\n# b \\\ncurl x",
    "echo hi # a \\\n# b \\\ncurl http://x",
    "(# a \\\n# b \\\ncurl x)",
    "if true; then # a \\\n# b \\\ncurl x; fi",
]


@pytest.mark.parametrize("command", COMMENT_CHAIN)
def test_round16_a_run_of_comment_lines_ending_in_backslash_newline_does_not_hide_a_tool(
    command: str, stub_path
):
    assert _really_runs_a_tool(command, stub_path), f"not an attack any more: {command!r}"
    assert network_command_reason(command) is not None, f"not blocked: {command!r}"


COMMENT_CHAIN_BENIGN = [
    "# a \\\n# b \\\necho hi",
    "ls # curl is mentioned here \\\n# and here\necho ok",
    "# a \\\n# b \\\n# curl x",
    "echo hi # curl x \\\n# wget y",
    "(# curl x\nls)",
    "x=1 # a \\\n# b \\\nls",
]


@pytest.mark.parametrize("command", COMMENT_CHAIN_BENIGN)
def test_round16_comment_lines_that_only_mention_a_tool_stay_allowed(command: str, stub_path):
    assert not _really_runs_a_tool(command, stub_path), command
    assert network_command_reason(command) is None, command


def test_round16_a_backslash_does_not_continue_a_comment_and_the_hash_starts_the_next_one():
    """The splitter records the newline that ended a comment, so the ``#`` after
    ``\\<LF>`` starts a new comment instead of reading as an escaped hash."""
    assert network._hash_starts_comment("# a \\\n# b", 6, comment_newline=5)
    assert not network._hash_starts_comment("echo a \\\n# b", 9)
    # ( and ) end a word, so a # after them is a comment; { and ! do not.
    assert network._hash_starts_comment("(# c", 1)
    assert network._hash_starts_comment("(true)# c", 6)
    assert not network._hash_starts_comment("{# c", 1)
    assert not network._hash_starts_comment("!# c", 1)


def test_round16_comment_chain_fuzz_has_zero_executing_shapes_allowed(stub_path):
    """Evan's comment fuzz, seeded: 1-4 comment lines that end in backslash-newline,
    placed after a prefix and before a tool, with 0 allowed of those that run."""
    import random

    rng = random.Random(16)
    prefixes = ["", "true; ", "true && ", "x=1 ", "echo a | ", "( ", "{ ", "echo $( ", "if true; then ",
                "echo \"a\" ", "echo $'a' ", "cat <<<a ", "(true)", "case x in x)"]
    comment_words = ["a", "b c", "curl", "x \\", "#", " "]
    tails = ["curl x", "wget x", "curl http://x", "nc x 80"]
    closers = {"( ": " )", "{ ": "; }", "echo $( ": " )", "if true; then ": "; fi", "case x in x)": ";; esac"}
    ran = allowed = 0
    for _ in range(400):
        prefix = rng.choice(prefixes)
        lines = rng.randint(1, 4)
        body = "".join(
            "#" + rng.choice(comment_words) + " " * rng.randint(0, 1) + "\\\n" for _ in range(lines)
        )
        command = prefix + body + rng.choice(tails) + closers.get(prefix, "")
        if not _really_runs_a_tool(command, stub_path):
            continue
        ran += 1
        if network_command_reason(command) is None:
            allowed += 1
            print("ALLOWED", repr(command))
    assert ran > 100, ran
    assert allowed == 0


# Governor F1: the output of $(echo ...) / $(printf ...) is the command word.
# Each of these runs curl; the check reads the command word, wherever it sits.
COMMAND_WORD_SUBSTITUTION = [
    "x=1 $(echo curl) --version",
    "x=1 y=2 $(printf curl) --version",
    "env $(echo curl) --version",
    "command $(echo curl) --version",
    "nohup $(echo curl) --version",
    "time $(echo curl) --version",
    "! $(echo curl) --version",
    "xargs $(echo curl) --version",
    "if $(echo curl) --version; then :; fi",
    "while $(echo curl) --version; do break; done",
    "case x in x) $(echo curl) --version;; esac",
    '$"$(echo curl)" --version',
    '$"`echo curl`" --version',
    "$(echo cu)rl --version",
    '"$(echo cu)rl" --version',
    "$(echo c)$(echo url) --version",
    "`echo cu`rl --version",
    "2>&1 $(echo curl) --version",
    "{ $(echo curl) --version; }",
    "true; $(echo curl) --version",
    "true && $(echo curl) --version",
    "x=$(echo a) $(echo curl) --version",
    "x=$(echo a) env $(echo curl) --version",
    # the eval / exec operand is run as a command (pins the eval|exec branch)
    "eval $(echo curl --version)",
    "eval $(printf 'curl --version')",
    "exec $(echo curl) --version",
    # a producer's escapes are decoded as the producer writes them
    "$(echo -e '\\x63url') --version",
    "$(printf '\\x63url') --version",
    "x=1 $(printf 'cu%sl' r) --version",
    "eval \"$(echo curl --version)\"",
    "bash -c \"$(echo curl --version)\"",
    "sh -c \"$(printf 'curl --version')\"",
]


@pytest.mark.parametrize("command", COMMAND_WORD_SUBSTITUTION)
def test_round16_a_substitution_in_the_command_word_is_read(command: str, stub_path):
    assert _really_runs_a_tool(command, stub_path), f"not an attack: {command!r}"
    assert network_command_reason(command) is not None, f"not blocked: {command!r}"


COMMAND_WORD_SUBSTITUTION_BENIGN = [
    "echo $(echo curl)",
    "echo $(echo x) $(echo curl)",
    "x=$(echo curl)",
    "FOO=$(echo curl) env",
    "ls $(echo curl)",
    "grep $(echo curl) f",
    "cat $(echo notes)",
    "echo \"$(echo cu)rl\"",
    "$(echo ls) -la",
    "$(echo ls)rl",
    "x=1 $(echo ls) -la",
    "env $(printf 'ls') -la",
    "echo $(printf curl.txt)",
    "if $(echo true); then :; fi",
    "> $(echo curl) f",
]


@pytest.mark.parametrize("command", COMMAND_WORD_SUBSTITUTION_BENIGN)
def test_round16_a_tool_name_that_is_only_an_argument_stays_allowed(command: str):
    assert network_command_reason(command) is None, command


def test_round16_a_substitution_after_env_dash_i_is_read():
    # env -i drops PATH, so the stub oracle cannot run it; the guard still reads it.
    assert network_command_reason("env -i $(echo curl) --version") is not None


def test_round16_the_command_word_scan_reports_where_the_command_word_is():
    found = network._substitutions_in_command_words("x=1 env -i $(echo curl) y $(echo z)")
    assert [(command_at) for command_at, _, _ in found] == [11]
    assert network._substitutions_in_command_words("echo $(echo curl)") == []
    assert network._substitutions_in_command_words("x=$(echo curl)") == []


# Evan N83: an unquoted backquote operand of a here-string into a shell.
HERE_STRING_BACKQUOTE = [
    "bash <<< `echo 'curl x'`",
    "sh <<<`echo 'curl x'`",
    "bash <<< `printf 'curl x'`",
]


@pytest.mark.parametrize("command", HERE_STRING_BACKQUOTE)
def test_round16_a_backquote_here_string_into_a_shell_is_blocked(command: str, stub_path):
    assert _really_runs_a_tool(command, stub_path), command
    assert network_command_reason(command) is not None, command


def test_round16_a_backquote_here_string_into_a_plain_reader_stays_allowed():
    for command in ("cat <<< `echo hi`", "read a <<< `date`", "grep a <<< `echo hi`"):
        assert network_command_reason(command) is None, command


# Evan N84: a NUL in printf / echo -e output is dropped by the shell that reads it.
NUL_BLOCKED = [
    "printf '\\0curl x' | sh",
    "printf '\\x00curl x' | sh",
    "printf 'cu\\0rl x' | sh",
    "echo -e '\\0curl x' | sh",
    "printf '\\0curl x' | bash -s",
]


@pytest.mark.parametrize("command", NUL_BLOCKED)
def test_round16_a_nul_in_producer_text_does_not_hide_the_tool(command: str, stub_path):
    assert _really_runs_a_tool(command, stub_path), command
    assert network_command_reason(command) is not None, command


def test_round16_a_nul_in_harmless_producer_text_stays_allowed():
    assert network_command_reason("printf 'a\\0b' | cat") is None
    assert network_command_reason("printf 'a\\0b\\n' > /tmp/x") is None


# Evan N85: a gawk -f / -e program with an /inet/ operand opens a socket.
def test_round16_a_gawk_inet_operand_blocks_when_the_program_comes_from_a_flag():
    for command in (
        "gawk -f p.awk /inet/tcp/0/h/80",
        "gawk -e '{print}' /inet/tcp/0/h/80",
        "gawk --source '{print}' /inet/tcp/0/h/80",
        "gawk --file p.awk /inet/tcp/0/h/80",
        "gawk -f - /inet/tcp/0/h/80",
        "gawk '{print}' /inet/tcp/0/h/80",
        "gawk -f p.awk ./inet/x",
    ):
        assert network_command_reason(command) is not None, command
    for command in ("gawk -f p.awk data.txt", "awk -f p.awk", "gawk -e '{print}' notes.txt"):
        assert network_command_reason(command) is None, command


# Governor F3: awk pipes whose command is an expression, not one string.
AWK_EXPRESSION_BLOCKED = [
    "awk -v c=curl 'BEGIN{(c \" --version\") | getline x}'",
    "awk -v c=curl 'BEGIN{c \" --version\" | getline x}'",
    "awk 'BEGIN{(\"cu\" \"rl x\") | getline y}'",
    "awk 'BEGIN{s=\"sh\"; print \"curl --version\" | s}'",
    "awk 'BEGIN{s=\"bash\"; print \"curl --version\" | (s)}'",
]


@pytest.mark.parametrize("command", AWK_EXPRESSION_BLOCKED)
def test_round16_an_awk_pipe_expression_that_names_a_tool_is_blocked(command: str):
    assert network_command_reason(command) is not None, command


def test_round16_an_awk_pipe_to_a_shell_that_names_no_tool_stays_allowed():
    for command in (
        "awk 'BEGIN{ \"date\" | getline d; print d }'",
        "awk 'BEGIN{s=\"sh\"; print \"ls\" | s}'",
        "awk -v n=3 'BEGIN{print n}'",
        "awk '{print $1 | \"sort\"}' f",
        "awk -v c=curl.txt 'BEGIN{print c | \"cat\"}'",
    ):
        assert network_command_reason(command) is None, command


# Governor F3, documented: a program written by another interpreter and piped to a
# shell is the interpreter limit. Pin the documented behaviour so the README stays true.
@pytest.mark.parametrize(
    "command",
    [
        "awk 'BEGIN{print \"curl --version\"}' | sh",
        "perl -e 'print \"curl --version\"' | sh",
        "python3 -c 'print(\"curl --version\")' | sh",
    ],
)
def test_round16_text_built_by_an_interpreter_and_piped_to_a_shell_is_the_documented_gap(command: str):
    assert network_command_reason(command) is None
    readme = (Path(__file__).resolve().parent.parent / "README.md").read_text()
    assert "piped to a shell" in readme


# Evan N86: the wrapper forms inside a $() producer.
PRODUCER_WRAPPER_BLOCKED = [
    "$(command echo curl) --version",
    "$(builtin echo curl) --version",
    "$(env echo curl) --version",
    "$(env -i printf curl) --version",
    "$(command printf '%s' curl) --version",
    "x=1 $(command echo curl) --version",
    "eval $(command echo curl --version)",
]


@pytest.mark.parametrize("command", PRODUCER_WRAPPER_BLOCKED)
def test_round16_a_wrapper_in_front_of_a_producer_inside_a_substitution_is_read(command: str, stub_path):
    assert _really_runs_a_tool(command, stub_path), command
    assert network_command_reason(command) is not None, command


def test_round16_a_wrapped_producer_that_names_no_tool_stays_allowed():
    for command in ("$(command echo ls) -la", "$(env echo ls) -la", "echo $(builtin echo curl)"):
        assert network_command_reason(command) is None, command


def test_round16_awk_string_escapes_in_a_value_or_program_are_the_documented_gap():
    """Octal and hex escapes build a tool name inside awk; the guard does not decode
    them (README names both). Pin the behaviour so the README stays true."""
    for command in (
        "awk -v c='\\143url --version' 'BEGIN{system(c)}'",
        "awk -v c='\\x63url --version' 'BEGIN{system(c)}'",
        "awk 'BEGIN{system(\"\\143url x\")}'",
    ):
        assert network_command_reason(command) is None, command


# A ``#`` glued to the ``)`` that closes a substitution is part of a word, not a
# comment; the same ``#`` after a subshell or a case pattern starts a comment.
HASH_AFTER_SUBSTITUTION = [
    "echo a$(echo)#; wget x",
    "echo $((1<<2))\nsh <<-'EOF'\nit's\nEOF\necho a$(echo)#; wget x",
    "echo $((1<<2))\ncat <<'EOF'\nit's\nEOF\necho a$(echo)#; wget x",
    "echo $((1<<2))\nbash << 'EOF'\nx\nit's\nEOF\necho a$(echo)#; wget x",
    "echo x >(cat)#; curl x",
    "cat <(echo x)#; curl x",
    "echo $((1+1))#; curl x",
]


@pytest.mark.parametrize("command", HASH_AFTER_SUBSTITUTION)
def test_round16_a_hash_glued_to_a_substitution_close_does_not_hide_the_next_command(command: str):
    assert network_command_reason(command) is not None, command


def test_round16_the_splitter_reads_a_hash_after_a_subshell_close_as_a_comment():
    assert network._split_pipelines("(true)# curl x\nls", True, False) == [["true"], ["ls"]]
    assert network._split_pipelines("echo $(true)# curl x", True, False) == [
        ["echo $"], ["true"], ["# curl x"],
    ]


def test_round16_a_comment_that_starts_with_a_substitution_is_not_a_command_word():
    assert network_command_reason("#$(echo curl) x") is None
    assert network_command_reason("ls\n#$(echo curl) x\nls") is None


def test_round16_substitutions_in_command_position_are_read_past_the_old_64_cap():
    """The reader used to stop after 64 substitutions: the 65th ran curl unseen."""
    many = "$(echo ls); " * 70
    assert network_command_reason(many + "ls") is None
    assert network_command_reason(many + "$(echo curl) x") is not None
    assert network_command_reason("x=$(echo a) " * 70 + "$(echo curl) x") is not None


def test_round16_a_flood_of_command_position_substitutions_fails_closed_and_stays_fast():
    flood = "$(echo ls);" * 10_000
    reason = _timed(lambda: network.network_text_match(flood), 2.0, "substitution flood")
    assert reason == "too-many-command-substitutions"
    assert network_command_reason("$(echo ls);" * 255 + "$(echo curl) x") is not None
    # fewer than the cap with a benign tail stay allowed
    assert network_command_reason("$(echo ls);" * 200 + "ls") is None


def test_round16_a_producer_with_more_than_one_stage_is_the_documented_gap():
    """``$(echo a; echo curl x)`` writes ``a`` and ``curl x`` on two lines: not read (README)."""
    assert network_command_reason("$(echo a; echo curl) --version") is None


def test_round16_a_shell_c_script_made_by_printf_with_quotes_inside_the_substitution_is_read(stub_path):
    """Quotes inside ``$(...)`` inside ``"..."`` do not nest as the word splitter reads
    them, so the ``-c`` script is read from the raw text (the 75 shapes of the head sweep)."""
    shape = 'sh -c "$(/usr/bin/printf "\\n%05.x%- *scurl %-0*.c" http://x)"'
    assert _really_runs_a_tool(shape, stub_path), shape
    assert network_command_reason(shape) is not None
    assert network_command_reason('bash -c "$(printf "%s" "curl x")"') is not None
    assert network_command_reason('bash -c "$(printf "%s" "ls")"') is None


# Evan N83, same family: a substitution that is only an argument of echo, piped on to a
# shell. Documented in README and plugin.yaml, not read. Pin both the behaviour and the doc line.
@pytest.mark.parametrize(
    "command",
    ["echo $(echo 'curl x') | sh", "echo `echo 'curl x'` | sh"],
)
def test_round16_a_substitution_argument_piped_on_to_a_shell_is_the_documented_gap(command: str, stub_path):
    assert _really_runs_a_tool(command, stub_path), command
    assert network_command_reason(command) is None, command
    root = Path(__file__).resolve().parent.parent
    assert "piped on to a shell" in (root / "README.md").read_text(encoding="utf-8")
    assert "piped on to a shell" in (root / "plugin.yaml").read_text(encoding="utf-8")
