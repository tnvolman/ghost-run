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
