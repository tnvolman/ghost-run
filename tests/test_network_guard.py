"""Best-effort network shell guard. A denylist, not a sandbox."""

from __future__ import annotations

import pytest

from ghost_run.network import network_command_reason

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


def test_non_string_and_empty_inputs_pass():
    assert network_command_reason(None) is None  # type: ignore[arg-type]
    assert network_command_reason(123) is None  # type: ignore[arg-type]
    assert network_command_reason("   ") is None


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
    "bash <<< 'curl x'",
    "perl -e 'system(\"c\".\"url x\")'",
    "python3 -c \"import os;os.system('c'+'url x')\"",
    "python3 -c 'import os; getattr(os, \"sys\"+\"tem\")(\"curl x\")'",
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
    "$'\\x63url' x",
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
    start = time.perf_counter()
    reason = network_command_reason(hostile)
    elapsed = time.perf_counter() - start
    assert reason is not None, "padded nested wrappers must fail closed"
    assert elapsed < 0.5, f"200 nested wrappers took {elapsed:.3f}s"

    thousand = "sudo --a " * 500 + "curl x"
    start = time.perf_counter()
    reason = network_command_reason(thousand)
    elapsed = time.perf_counter() - start
    assert reason is not None
    assert elapsed < 0.5, f"1000-token hostile input took {elapsed:.3f}s"

    safe = " ".join(["echo", "ok"] * 500)
    start = time.perf_counter()
    reason = network_command_reason(safe)
    elapsed = time.perf_counter() - start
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

    start = time.perf_counter()
    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(0.5)
    elapsed = time.perf_counter() - start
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
