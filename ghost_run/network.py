"""Detect network-touching tools and shell commands during Ghost Mode.

This is a best-effort guard. It is not a sandbox and it is not network
isolation: tool names and shell command text are matched against denylists,
so a script, a variable, an alias or a compiled program can still reach the
network. A tool name that is built from strings inside an interpreter
(``"cu" + "rl"``, ``getattr(os, "sys" + "tem")``, ``chr(99)``, ``join``, perl
``.``, node ``execSync``) is not caught. For real isolation use the host's
sandbox (Claude Code or Cursor sandboxing, a container or a VM).
"""

from __future__ import annotations

import functools
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path
from typing import FrozenSet, List, Optional, Tuple

# Built-in Hermes tools that reach the network (or a remote browser).
NETWORK_TOOLS: FrozenSet[str] = frozenset(
    {
        "web_search",
        "web_extract",
        "browser_exec",
        "browser_cdp",
        "browser_dialog",
        "browser_vault",
        "x_search",
        "computer_use",  # can drive remote/desktop network surfaces
        "image_generate",
        "video_generate",
        "text_to_speech",
    }
)

# ---------------------------------------------------------------------------
# Shell command guard.
#
# BEST-EFFORT, NOT A SANDBOX. The guard reads the command *text* only. It
# splits the text into simple commands the way a shell would (quotes,
# ``;`` ``&&`` ``||`` ``|`` ``&``, newlines, subshells, ``$(...)``,
# backticks), drops wrappers such as ``sudo`` / ``env`` / ``timeout``,
# looks at the program's base name (so ``/usr/bin/curl`` counts), and checks
# it against a denylist of network programs and network subcommands.
#
# It cannot see what a script, a variable (``c=curl; $c x``), an alias, a
# compiled program or a file the agent just wrote will do when it runs. It
# does not undo most shell expansion or encoding either: ``curl${IFS}x``,
# brace expansion (``{curl,x}``), globs (``/usr/bin/cu?l``) and
# ``base64 -d | sh`` all get past it (ANSI-C ``$'...'`` is decoded). Use a real
# sandbox (Claude Code or Cursor sandboxing, a container, a VM) when you need
# isolation.
# ---------------------------------------------------------------------------

# Programs that talk to the network whatever their arguments are.
_NETWORK_PROGRAMS: FrozenSet[str] = frozenset(
    {
        "curl", "wget", "http", "https", "httpie", "xh", "aria2c", "lynx", "w3m",
        "links", "elinks",
        "nc", "ncat", "netcat", "socat", "telnet", "ftp", "tftp", "sftp", "scp",
        "ssh", "rsync", "mosh",
        "ping", "ping6", "traceroute", "tracepath", "mtr", "dig", "nslookup",
        "host", "whois", "nmap",
        "gh", "aws", "gcloud", "az", "npx", "uvx", "pipx", "bunx",
    }
)

# Programs that are network only for certain subcommands.
_NETWORK_SUBCOMMANDS = {
    "git": {"clone", "fetch", "pull", "push", "ls-remote", "remote", "submodule"},  # remote/submodule: see _NESTED
    "pip": {"install", "download", "wheel", "index"},
    "uv": {"add", "sync", "lock", "pip", "tool", "self", "python"},  # pip/tool/self/python: see _NESTED
    "poetry": {"add", "install", "update", "publish", "lock"},
    "npm": {"install", "i", "ci", "add", "update", "upgrade", "publish", "view",
            "info", "search", "exec", "audit", "outdated", "login", "install-test"},
    "yarn": {"add", "install", "publish", "upgrade", "dlx", "info"},
    "pnpm": {"add", "install", "i", "update", "up", "publish", "dlx", "view"},
    "bun": {"add", "install", "i", "update", "publish", "x"},
    "cargo": {"install", "add", "publish", "fetch", "search", "update"},
    "go": {"get", "install"},
    "gem": {"install", "update", "push", "fetch"},
    "brew": {"install", "update", "upgrade", "fetch", "reinstall"},
    "apt": {"install", "update", "upgrade", "download", "full-upgrade"},
    "apt-get": {"install", "update", "upgrade", "download", "dist-upgrade"},
    "aptitude": {"install", "update", "upgrade", "download"},
    "dnf": {"install", "update", "upgrade", "download"},
    "yum": {"install", "update", "upgrade", "download"},
    "apk": {"add", "update", "upgrade", "fetch"},
    "conda": {"install", "update", "create"},
    "mamba": {"install", "update", "create"},
    "docker": {"pull", "push", "login", "search"},
}
# Subcommands that are network only for some of their own subcommands.
_NESTED = {
    ("git", "remote"): {"update", "prune", "add"},
    ("git", "submodule"): {"update", "add", "sync"},
    ("uv", "pip"): {"install", "sync", "download"},
    ("uv", "tool"): {"install", "run", "upgrade"},
    ("uv", "self"): {"update"},
    ("uv", "python"): {"install", "upgrade"},
}
# Options that take a separate value before the subcommand (``git -C dir push``).
_SUBCOMMAND_VALUE_OPTS = {
    "git": {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path"},
}

# Wrappers that run the rest of the line as a command.
_WRAPPERS: FrozenSet[str] = frozenset(
    {
        "sudo", "doas", "env", "command", "builtin", "time", "nohup", "exec",
        "nice", "ionice", "timeout", "stdbuf", "setsid", "xargs", "watch", "chronic",
        "busybox", "parallel", "su", "script", "strace", "chroot",
        "runuser", "taskset", "chrt", "setpriv", "systemd-run",
        "torsocks", "proxychains", "proxychains4", "pkexec", "firejail", "bwrap",
        "valgrind", "fakeroot", "nix-shell", "expect", "spawn", "unbuffer",
        "catchsegv", "tsp", "rlwrap", "dbus-launch",
    }
)
_WRAPPER_VALUE_OPTS = {
    "sudo": {"-u", "-g", "-h", "-p", "-C", "-r", "-t", "-U", "-D", "-R"},
    "doas": {"-u", "-C"},
    "env": {"-u", "-C", "-S"},
    "nice": {"-n"},
    "ionice": {"-c", "-n", "-p"},
    "timeout": {"-s", "-k"},
    "xargs": {"-n", "-P", "-I", "-L", "-s", "-d", "-a", "-E"},
    "watch": {"-n", "-d"},
    "stdbuf": {"-i", "-o", "-e"},
    "exec": {"-a"},
    "su": {"-c", "-s", "--command", "--shell"},
    "script": {"-c", "--command"},
    "strace": {"-e", "-o", "-p", "-s", "-S", "-u", "-P", "-a"},
    "chroot": {"-u", "-g", "--userspec", "--groups"},
    "runuser": {"-u", "-g", "-G", "-s", "-c", "--user", "--group", "--supp-group", "--shell", "--command"},
    "taskset": {"-c", "--cpu-list"},
    "systemd-run": {"-p", "-E", "-u", "-H", "-M"},
    "torsocks": {"-a", "-P", "-u", "-p"},
    "proxychains": {"-f"},
    "proxychains4": {"-f"},
    "pkexec": {"--user"},
    "nix-shell": {"-p", "-I", "-A", "--attr", "--arg", "--argstr"},
    "expect": {"-c", "-f", "-b"},
    "bwrap": {
        "--tmpfs", "--proc", "--dev", "--mqueue", "--dir", "--chdir", "--uid", "--gid",
        "--hostname", "--unsetenv", "--cap-add", "--cap-drop", "--seccomp", "--sync-fd",
        "--userns", "--userns2", "--pidns", "--block-fd", "--userns-block-fd",
        "--info-fd", "--json-status-fd", "--lock-file", "--exec-label", "--file-label",
        "--overlay-src", "--tmp-overlay", "--ro-overlay", "--args", "--perms", "--size",
    },
}
# bwrap options that take two (or three) operands before the command.
_WRAPPER_VALUE_COUNT = {
    "bwrap": {
        "--bind": 2, "--bind-try": 2, "--dev-bind": 2, "--dev-bind-try": 2,
        "--ro-bind": 2, "--ro-bind-try": 2, "--symlink": 2, "--setenv": 2,
        "--file": 2, "--bind-data": 2, "--ro-bind-data": 2, "--chmod": 2,
        "--overlay": 3,
    },
}
# ``taskset MASK cmd`` and ``chrt PRIORITY cmd`` take a leading operand that is
# not the command, so the guard tries both readings.
_WRAPPER_SKIP_POSITIONAL = frozenset({"taskset", "chrt"})
# -c on su/script is a command *string*, scanned like env -S.
_WRAPPER_COMMAND_OPTS = {
    "su": frozenset({"-c", "--command"}),
    "script": frozenset({"-c", "--command"}),
    "runuser": frozenset({"-c", "--command"}),
    "nix-shell": frozenset({"--run", "--command"}),
    "expect": frozenset({"-c"}),
}
_SHELLS: FrozenSet[str] = frozenset({
    "sh", "bash", "zsh", "dash", "ksh", "fish", "ash", "rbash", "csh", "tcsh",
})
_KEYWORDS: FrozenSet[str] = frozenset(
    {"if", "then", "else", "elif", "while", "until", "do", "!", "{", "}", "fi", "done"}
)

# Interpreters: block inline code (``-c`` / ``-e``) or stdin code that looks
# like it uses the network, and a few network ``-m`` modules.
_INTERPRETER = re.compile(
    r"^(?:pythonw?[-0-9.]*[dtm]{0,2}|pypy[-0-9.]*|node[0-9.]*|nodejs[0-9.]*|deno|bun|"
    r"j?ruby[-0-9.]*|perl[-0-9.]*|php(?:-cli|-cgi)?[-0-9.]*|lua[-0-9.]*|luajit[-0-9.]*|rscript|r|pwsh|powershell)$"
)
_INLINE_FLAGS = {"-c", "-e", "-E", "-r", "-p", "--eval", "--print", "-command", "-Command"}
_NETWORK_PY_MODULES = (
    "http.server", "http.client", "urllib", "smtplib", "ftplib", "telnetlib",
    "imaplib", "poplib", "socketserver", "xmlrpc", "ensurepip", "webbrowser",
)
_NODE_NET = r"(?:node:)?(?:https?|http2|net|tls|dgram|dns(?:/promises)?)"
_NETWORK_CODE = re.compile(
    r"(?i)(urllib|urlopen|requests\b|httpx|aiohttp|http\.client|http\.server|"
    r"socket|smtplib|ftplib|telnetlib|imaplib|poplib|paramiko|websocket|"
    r"xmlhttprequest|\bfetch\s*\(|download\.file|\bcurl::|"
    r"require\(\s*['\"`]" + _NODE_NET + r"['\"`]\s*\)|"
    r"import\(\s*['\"`]" + _NODE_NET + r"['\"`]|"
    r"import\s*['\"`]" + _NODE_NET + r"['\"`]|"
    r"from\s+['\"`]" + _NODE_NET + r"['\"`]|net/http|net::http|lwp|"
    r"io::socket|open-uri|open_uri|uri\.open|net/(?:http|https|ftp|smtp|imap|pop|telnet)|\bnet::|http::tiny|www::|mojo::useragent|file_get_contents\s*\(\s*['\"]https?|curl_init|fsockopen|"
    r"invoke-webrequest|invoke-restmethod|webclient|"
    r"\bDeno\.(?:connect(?:Tls)?|listen(?:Tls|Datagram)?|resolveDns|serve)\b|"
    r"(?:import|from)\s*(?:\(\s*)?['\"`]https?://)"
)
# R reaches the network without a spawn: url(), readLines("http..."), httr, curl.
# (socket* and download.file are already in _NETWORK_CODE.)
_R_NETWORK = re.compile(
    r"(?i)(?:\burl\s*\(|\b(?:readLines|read\.csv|read\.table|readRDS|source|"
    r"scan|load)\s*\(\s*['\"]https?://|\bhttr2?\b|\bcurl\s*::)"
)
# Inline interpreter code that spawns a network tool, or opens a connection.
# Two independent searches: a spawn API anywhere in the snippet, and a
# network tool name anywhere in the same snippet. There is no distance window.
#
# _SPAWN_CALL is for node and bun. Python has its own set below, with one
# alternative per API so that no token is covered twice.
_SPAWN_CALL = re.compile(r"(?i)(?:child_process\b|Bun\.spawn(?:Sync)?\b|Deno\.(?:run|Command)\b)")
_PYTHON_SPAWN = re.compile(
    r"(?i)(?:\b(?:system|popen|posix_spawnp?|exec[lv][pe]{0,2}|spawn[lv][pe]{0,2}|"
    r"getoutput|getstatusoutput|subprocess_(?:exec|shell))\b|"
    r"\bsubprocess\s*\.\s*\w+|\bpty\s*\.\s*spawn|ctypes\b|\bcreate_subprocess_\w+|"
    r"\b(?:pexpect|plumbum)\b|\b(?:from|import)\s+sh\b)"
)
# Aliased and indirect python spawns. Everything below is one pass over the
# snippet (no search per alias), so a flood of imports stays linear.
_PY_ALIAS_IMPORT = re.compile(r"\b(subprocess|pexpect|pty)\s+as\s+(\w+)")
_PY_FROM_IMPORT = re.compile(r"\bfrom\s+(subprocess|pty)\s+import\b")
_PY_IMPORT_TAIL = re.compile(r"[^;\n]*")
# pexpect and plumbum need no entry here: _PYTHON_SPAWN already matches the word.
_PY_STRING_IMPORT = re.compile(
    r"\(\s*['\"`]subprocess['\"`]\s*[,)]|"
    r"\(\s*['\"`]pty['\"`]\s*(?:,\s*)?\)\s*\.\s*spawn"
)
_PY_NAMES = re.compile(r"\w+|\*")
_WORD = re.compile(r"\w+")
_AFTER_OPEN_PAREN = re.compile(r"\s*\(")
_AFTER_DOT_MEMBER = re.compile(r"\s*\.\s*(\w+)")
_PY_SUBPROCESS_CALLS = (
    "run", "call", "Popen", "check_output", "check_call", "getoutput", "getstatusoutput",
)
_SPAWN_TOOL = re.compile(
    r"(?i)\b(?:curl|wget|nc|ncat|netcat|socat|ssh|aria2c)\b"
)
_ASYNCIO_CONNECT = re.compile(
    r"(?i)asyncio\.(?:open_connection|open_unix_connection|start_server)"
)
# perl -e: system/exec (with or without parens), qx//, backticks.
# open-pipe is a separate pair of searches (no distance window).
_PERL_SPAWN = re.compile(r"(?i)(?:\bsystem\b|\bexec\b|\bqx\b|`)")
_PERL_OPEN = re.compile(r"(?i)\bopen\b")
_PERL_PIPE = re.compile(r"(?:\|-|-\||(?<!\$)\|)")
_DEV_NET = re.compile(r"/dev/(?:tcp|udp)/")
_COMMAND_SUBST = re.compile(r"\$\(|`|[<>]\(")
_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_MAX_DEPTH = 6
# Shared across one network_text_match call. Hitting either cap fails closed.
_MAX_WRAPPER_STATES = 32
_MAX_WRAPPER_WORK = 64
# Hard bound on the command text the guard analyzes. Stdlib shlex is
# super-linear on a long quoted token (about 1 s at 250 KB, 11 s at 1 MB), so a
# longer command is blocked instead of analyzed. Every check below runs on at
# most this many characters.
_MAX_COMMAND_CHARS = 128 * 1024


_BLANKS = re.compile(r"[ \t\r\n]+")
_SHLEX_SPECIAL = re.compile(r"['\"\\#]")


def _decode_ansi_c_quotes(segment: str) -> str:
    """Rewrite each unquoted ``$'...'`` as the plain single-quoted text bash makes.

    Also removes the backslash of ``\\$`` and ``\\``` inside ``"..."``, as bash does.

    ``$'curl' x`` runs ``curl``; ``$'\x63url'`` too. Escapes are decoded as
    bash's ``$'...'`` does (the same table ``printf`` uses). Inside ``"..."``
    the ``$'`` is literal and is left alone. An unclosed ``$'`` is left as is.
    An unquoted ``$"..."`` is bash's locale string, which reads as ``"..."``,
    so the ``$`` is dropped (``$"curl" x`` runs ``curl``).
    """
    out: List[str] = []
    i, n = 0, len(segment)
    quote = ""
    while i < n:
        c = segment[i]
        if quote:
            if c == "\\" and quote == '"' and i + 1 < n:
                # Inside ``"..."`` bash turns ``\$`` and ``\``` into ``$`` and
                # a backquote: ``bash -c "\$'curl' x"`` runs ``$'curl' x``.
                if segment[i + 1] in "$`":
                    out.append(segment[i + 1])
                else:
                    out.append(segment[i : i + 2])
                i += 2
                continue
            out.append(c)
            if c == quote:
                quote = ""
            i += 1
            continue
        if c == "\\" and i + 1 < n:
            out.append(segment[i : i + 2])
            i += 2
            continue
        if c == "$" and i + 1 < n and segment[i + 1] == '"':
            i += 1
            continue
        if c == "$" and i + 1 < n and segment[i + 1] == "'":
            j = i + 2
            while j < n and segment[j] != "'":
                j += 2 if segment[j] == "\\" else 1
            if j >= n:
                out.append(segment[i:])
                break
            raw = segment[i + 2 : j].replace("\\'", "\ue000")
            text = _producer_unescape(raw) or raw
            # A NUL ends the word in bash (``$'curl\0 x'`` is ``curl``).
            text = text.split("\0", 1)[0].replace("\ue000", "'")
            out.append("'" + text.replace("'", "'\\''") + "'")
            i = j + 1
            continue
        if c in "'\"":
            quote = c
        out.append(c)
        i += 1
    return "".join(out)


@functools.lru_cache(maxsize=None)
def _tokens_cached(segment: str) -> tuple:
    # shlex is slow on a long segment (about 5 s for 500 KB). Without a quote,
    # backslash or comment character it only splits on blanks, so do that.
    if "$'" in segment or '$"' in segment or "\\$" in segment or "\\`" in segment:
        segment = _decode_ansi_c_quotes(segment)
    if not _SHLEX_SPECIAL.search(segment):
        return tuple(tok for tok in _BLANKS.split(segment) if tok)
    try:
        return tuple(shlex.split(segment, comments=True, posix=True))
    except ValueError:
        # Unbalanced quote: fall back to a plain split so we still look.
        return tuple(segment.replace("'", " ").replace('"', " ").split())


def _tokens(segment: str) -> List[str]:
    # The same segment is tokenized by the per-stage check, the pipe-to-shell
    # check and the echo rescan; the cache keeps that to one pass.
    return list(_tokens_cached(segment))


def _program_name(token: str) -> str:
    return token.rsplit("/", 1)[-1].lower()


def _subcommand(program: str, args: List[str]) -> str:
    value_opts = _SUBCOMMAND_VALUE_OPTS.get(program, set())
    skip = False
    for tok in args:
        if skip:
            skip = False
            continue
        if tok in value_opts:
            skip = True
            continue
        if tok.startswith("-"):
            continue
        return tok.lower()
    return ""


def _git_config_looks_like_network(args: List[str]) -> Optional[str]:
    """``git -c alias.x='!curl x' x``: a shell alias in a config override."""
    i, n = 0, len(args)
    while i < n:
        tok = args[i]
        value = None
        if tok in ("-c", "--config") and i + 1 < n:
            value = args[i + 1]
            i += 2
        elif tok.startswith("--config="):
            value = tok[9:]
            i += 1
        else:
            i += 1
            continue
        _, sep, text = value.partition("=")
        if not sep:
            continue
        # A ``!`` alias runs a shell command. ``core.sshCommand`` is already a
        # network hook; both are blocked when the value names a tool or ssh.
        # A backslash-newline in the value is joined the same way as elsewhere
        # (``git -c alias.x='!cu\<LF>rl x'``).
        candidates = (text, *_continuation_scripts(text))
        if any(
            c.lstrip().startswith("!")
            and (_SPAWN_TOOL.search(c) or "ssh" in c.lower())
            for c in candidates
        ):
            return "git -c"
        key = value[: len(value) - len(text) - 1].lower()
        if key.endswith("sshcommand") or key.endswith(".insteadof"):
            return "git -c"
        if _continuation_hides_a_tool(text):
            return f"git -c: {_CONTINUATION_CAUSE}"
    return None


_GIT_ENV_VALUE = re.compile(r"GIT_CONFIG_(?:VALUE_\d+|PARAMETERS)=", re.IGNORECASE)


def _consume_shell_word(text: str, i: int) -> Tuple[str, int]:
    """The next shell word starting at *i*, with quotes stripped."""
    n = len(text)
    if i >= n:
        return "", i
    if text[i] in "'\"":
        quote = text[i]
        i += 1
        chars: List[str] = []
        while i < n and text[i] != quote:
            if text[i] == "\\" and quote == '"' and i + 1 < n:
                # Inside double quotes bash removes ``\<LF>`` and keeps the
                # character after any other backslash.
                if text[i + 1] != "\n":
                    chars.append(text[i + 1])
                i += 2
                continue
            chars.append(text[i])
            i += 1
        if i < n:
            i += 1
        return "".join(chars), i
    start = i
    while i < n and text[i] not in " \t\n;&|":
        if text[i] == "\\" and i + 1 < n:
            i += 2
            continue
        i += 1
    return text[start:i], i


def _git_env_assignment_looks_like_network(command: str) -> Optional[str]:
    """``GIT_CONFIG_VALUE_0='!curl x' git x`` is a config alias, like ``git -c``.

    ``GIT_CONFIG_PARAMETERS="'alias.x'='!curl x'"`` is read the same way. A
    value that comes from a variable or a substitution (``"$v"``, ``$(...)``)
    cannot be read, so it is blocked (fail closed).
    """
    if "GIT_CONFIG_" not in command.upper():
        return None
    for match in _GIT_ENV_VALUE.finditer(command):
        value, _ = _consume_shell_word(command, match.end())
        if not value:
            continue
        if "$" in value or "`" in value:
            return "git -c: config value from a variable"
        candidates = (value, *_continuation_scripts(value))
        if any(
            c.lstrip().startswith("!")
            and (_SPAWN_TOOL.search(c) or "ssh" in c.lower())
            for c in candidates
        ):
            return "git -c"
        if _SPAWN_TOOL.search(value) or "ssh" in value.lower():
            return "git -c"
        if _continuation_hides_a_tool(value):
            return f"git -c: {_CONTINUATION_CAUSE}"
    return None


def _hash_starts_comment(command: str, i: int, comment_newline: int = -1) -> bool:
    """True when the ``#`` at *i* starts a shell comment in the raw text.

    A comment starts at the beginning of the command, or after an unescaped
    space, tab or newline, or after ``;``, ``&``, ``|``, ``(`` or ``)`` (bash
    reads ``(# c`` and ``(true)# c`` as comments; ``$(echo x)#`` is one word,
    which the no-comment reading of the union covers). It does not start after
    a backquote or after an escaped space (``a\\ #``). Escape is an odd number
    of backslashes immediately before the space, tab or newline.

    *comment_newline* is the index of the newline that ended the previous
    comment. Bash does not continue a comment with a backslash, so a ``\\<LF>``
    at the end of a comment line is a plain newline and the ``#`` after it starts
    a new comment (``# a \\<LF># b \\<LF>curl x`` runs ``curl x``).
    """
    if i <= 0:
        return i == 0
    prev = command[i - 1]
    if prev not in " \t\n;&|()":
        return False
    if prev == "\n" and i - 1 == comment_newline:
        return True
    if prev in " \t\n":
        slashes = 0
        j = i - 2
        while j >= 0 and command[j] == "\\":
            slashes += 1
            j -= 1
        if slashes % 2 == 1:
            return False
    return True


def _read_heredoc_delimiter(command: str, i: int) -> Tuple[str, int]:
    """Return ``(delimiter, index_after)`` for a ``<<`` / ``<<-`` operator.

    Quotes and a leading backslash are stripped, as the shell does
    (``<<'EOF'``, ``<<"EOF"``, ``<<\\EOF`` all delimit on ``EOF``).
    """
    n = len(command)
    chars: List[str] = []
    quote = ""
    while i < n:
        c = command[i]
        if quote:
            if c == quote:
                quote = ""
            else:
                chars.append(c)
            i += 1
            continue
        if c == "$" and i + 1 < n and command[i + 1] == "'":
            # ``<<$'EOF'`` delimits on ``EOF`` (escapes are rare here; an
            # undecoded one only makes the body run to the end, still scanned).
            i += 1
            continue
        if c in "'\"":
            quote = c
            i += 1
            continue
        if c == "\\" and i + 1 < n and command[i + 1] == "\n":
            i += 2  # a line continuation is removed, as bash does
            continue
        if c == "\\" and i + 1 < n:
            chars.append(command[i + 1])
            i += 2
            continue
        if c in " \t\n;&|()`<>":
            break
        chars.append(c)
        i += 1
    return "".join(chars), i


def _heredoc_body_end(command: str, start: int, delim: str, strip_tabs: bool) -> int:
    """Index just after the closing delimiter line (including its newline)."""
    n = len(command)
    i = start
    while i < n:
        nl = command.find("\n", i)
        line = command[i:] if nl < 0 else command[i:nl]
        end = n if nl < 0 else nl + 1
        compared = line.lstrip("\t") if strip_tabs else line
        if compared == delim:
            return end
        i = end
    return n


_HEREDOC_NESTING = 3


def _heredoc_starts_at(command: str, i: int) -> bool:
    """True when the unquoted ``<`` at *i* opens ``<<WORD`` / ``<<-WORD``.

    Not the here-string ``<<<`` (at its first, second or third ``<``). A shift
    inside ``$((...))`` or a pattern inside ``${...}`` is *not* excluded: it is
    read as a heredoc, and since every body line is read as shell text (whole,
    per line, and with continuations joined) that can only over-block. An
    arithmetic mask was tried and removed (round 15, N74): a stray ``((``,
    ``${`` or quote made it cover a real heredoc and hide the next command.
    """
    n = len(command)
    if not (command[i] == "<" and i + 1 < n and command[i + 1] == "<"):
        return False
    if i + 2 < n and command[i + 2] == "<":
        return False
    if i > 0 and command[i - 1] == "<":
        return False
    return True


def _split_heredoc_body(body: str, comments: bool, depth: int) -> List[List[str]]:
    """Read a heredoc body as shell text: once whole, and once line by line.

    A shell that reads the body (``bash <<EOF``, ``cat <<EOF | sh``,
    ``source /dev/stdin <<EOF``) runs every line, so every line is checked
    as a command. The whole-body reading keeps a quote or continuation that
    spans lines; the per-line reading keeps a stray quote on one line from
    hiding the next; a third reading removes backslash-newline first, as
    ``read`` without ``-r`` does. Data-only bodies are read the same way, which can
    over-block (a body line that starts with ``curl``).
    """
    out: List[List[str]] = []
    seen = set()

    def add(pipes: List[List[str]]) -> None:
        for pipe in pipes:
            key = tuple(pipe)
            if key not in seen:
                seen.add(key)
                out.append(pipe)

    if depth < _HEREDOC_NESTING:
        add(_split_pipelines(body, comments, True, depth + 1))
    for line in body.splitlines():
        if line.strip():
            add(_split_pipelines(line, comments, False, depth + 1))
    if "\\\n" in body:
        # ``read`` without ``-r`` joins ``cu\<LF>rl`` before ``eval`` sees it,
        # which neither reading above can when a stray quote is in the body.
        for line in body.replace("\\\n", "").splitlines():
            if line.strip():
                add(_split_pipelines(line, comments, False, depth + 1))
    return out


def _backtick_end(command: str, i: int) -> int:
    """Index of the backtick closing the one at *i*, or ``len(command)``.

    Inside backquotes bash looks only for the next unescaped backtick; quotes
    there do not count (`` `${x#"a` `` ends at the second backtick).
    """
    n = len(command)
    j = i + 1
    while j < n:
        if command[j] == "\\":
            j += 2
            continue
        if command[j] == "`":
            return j
        j += 1
    return n


_BACKTICK_NESTING = 8


def _split_pipelines(
    command: str, comments: bool = True, heredocs: bool = True, _depth: int = 0
) -> List[List[str]]:
    """Split *command* into pipelines (stages joined only by ``|``).

    With *heredocs*, a ``<<WORD`` body is cut out (quotes in it do not
    change quote state) and read as shell text on its own. A heredoc whose
    delimiter never appears takes the rest of the command as its body, which
    is then read the same way (scan the rest, not skip it).
    """
    pipelines: List[List[str]] = []
    pipeline: List[str] = []
    buf: List[str] = []
    quote = ""
    pending_heredocs: List[Tuple[str, bool]] = []
    comment_newline = -1
    # Which open parentheses are command or process substitutions (``$(``,
    # ``<(``, ``>(``, and the inner ``(`` of ``$((``), and where the last such
    # substitution closed: a ``#`` glued to that ``)`` is part of a word
    # (``echo $(echo)#; curl x``), while ``(true)# c`` starts a comment.
    paren_is_substitution: List[bool] = []
    substitution_closed_at = -2
    i, n = 0, len(command)

    def flush_stage() -> None:
        text = "".join(buf).strip()
        if text:
            pipeline.append(text)
        buf.clear()

    def flush_pipeline() -> None:
        flush_stage()
        if pipeline:
            pipelines.append(list(pipeline))
            pipeline.clear()

    while i < n:
        c = command[i]
        if not quote and c == "(":
            before = command[i - 1] if i else ""
            paren_is_substitution.append(
                before in "$<>" and before != ""
                or (before == "(" and bool(paren_is_substitution) and paren_is_substitution[-1])
            )
        elif not quote and c == ")" and paren_is_substitution:
            if paren_is_substitution.pop():
                substitution_closed_at = i
        if quote == "$'":
            # ANSI-C quoting: a backslash escapes the next character, so
            # ``$'\''`` is one quote and does not swallow ``; curl x``.
            buf.append(c)
            if c == "\\" and i + 1 < n:
                i += 1
                buf.append(command[i])
            elif c == "'":
                quote = ""
        elif quote == "'":
            buf.append(c)
            if c == "'":
                quote = ""
        elif quote == '"':
            # A backslash-newline is removed here (``"cu\<NL>rl"`` is ``"curl"``),
            # but stays literal in '...'.
            if c == "\\" and i + 1 < n and command[i + 1] == "\n":
                i += 1
            elif c == "\\" and i + 1 < n:
                buf.append(c)
                i += 1
                buf.append(command[i])
            elif c == "`":
                # A backquote inside "..." runs; a quote inside it does not
                # close the "...". Its text is read as commands too.
                j = _backtick_end(command, i)
                buf.append(command[i : j + 1])
                if _depth < _BACKTICK_NESTING:
                    pipelines.extend(
                        _split_pipelines(command[i + 1 : j], comments, heredocs, _depth + 1)
                    )
                i = j
            else:
                buf.append(c)
                if c == '"':
                    quote = ""
        elif c == "\\" and i + 1 < n and command[i + 1] == "\n":
            i += 1  # a line continuation is removed, not a space: ``cu\<NL>rl`` is ``curl``
        elif c == "\\" and i + 1 < n:
            buf.append(c)
            i += 1
            buf.append(command[i])
        elif (
            comments
            and c == "#"
            and i - 1 != substitution_closed_at
            and _hash_starts_comment(command, i, comment_newline)
        ):
            # A comment starts at a word boundary and ends at the newline.
            # Bash does not continue a comment with a backslash, and a quote
            # inside it must not change quote state (``# it's here\nwget``).
            j = command.find("\n", i)
            if j < 0:
                break
            comment_newline = j
            i = j
            continue
        elif heredocs and c == "<" and _heredoc_starts_at(command, i):
            # ``<<WORD`` / ``<<-WORD``, not the here-string ``<<<``. A quote
            # inside the body must not change quote state, or later commands
            # stay hidden (``cat <<EOF`` / ``it's`` / ``EOF`` / ``curl x``).
            op_at = i
            i += 2
            strip_tabs = False
            if i < n and command[i] == "-":
                strip_tabs = True
                i += 1
            while i < n and command[i] in " \t":
                i += 1
            word_at = i
            delim, i = _read_heredoc_delimiter(command, i)
            buf.append(command[op_at:i])
            # ``<<''`` is a real heredoc whose delimiter is the empty line;
            # a ``<<`` with no word at all is a syntax error and opens nothing.
            if delim or i > word_at:
                pending_heredocs.append((delim, strip_tabs))
            i -= 1
        elif c == "\n" and pending_heredocs:
            # Bodies start at the newline that ends the command line. Each body
            # is cut out without parsing its quotes, then read as shell text
            # (whole and line by line) so a shell reading it is still checked.
            flush_pipeline()
            i += 1
            for delim, strip_tabs in pending_heredocs:
                end = _heredoc_body_end(command, i, delim, strip_tabs)
                body = command[i:end]
                # Drop the closing delimiter line: it is not a command.
                lines = body.split("\n")
                if lines and lines[-1] == "":
                    lines.pop()
                if lines and (lines[-1].lstrip("\t") if strip_tabs else lines[-1]) == delim:
                    body = "\n".join(lines[:-1])
                # Not glued onto the command argv (``python3 - <<'EOF'`` plus
                # its body must still look like a stdin interpreter).
                if body.strip():
                    pipelines.extend(_split_heredoc_body(body, comments, _depth))
                i = end
            pending_heredocs.clear()
            continue
        elif c == "`":
            # Command substitution: split its text on its own, so a quote
            # inside it does not change the quote state out here.
            j = _backtick_end(command, i)
            flush_pipeline()
            if _depth < _BACKTICK_NESTING:
                pipelines.extend(
                    _split_pipelines(command[i + 1 : j], comments, heredocs, _depth + 1)
                )
            else:
                pipelines.append([command[i + 1 : j]])
            i = j
        elif c == "$" and i + 1 < n and command[i + 1] == "'":
            quote = "$'"
            buf.append("$'")
            i += 1
        elif c in "'\"":
            quote = c
            buf.append(c)
        elif c == "|" and (i + 1 >= n or command[i + 1] != "|"):
            flush_stage()
            if i + 1 < n and command[i + 1] == "&":
                i += 1  # ``|&`` is a pipe that also carries stderr
        elif c == "&" and (
            (buf and buf[-1] in "<>") or (i + 1 < n and command[i + 1] == ">")
        ):
            buf.append(c)  # ``2>&1``, ``<&0``, ``&>file`` are redirects, not ``&``
        elif c == "(" and pipeline and not any(part.strip() for part in buf):
            # ``echo 'curl x' | (sh)``: a subshell after ``|`` stays in the pipeline.
            pass
        elif c in ";&\n()`" or (c == "|" and i + 1 < n and command[i + 1] == "|"):
            flush_pipeline()
            if c == "|" and i + 1 < n and command[i + 1] == "|":
                i += 1
        else:
            buf.append(c)
        i += 1
    flush_pipeline()
    return pipelines


def _value_letters(wrapper: str) -> FrozenSet[str]:
    return frozenset(
        opt[1]
        for opt in _WRAPPER_VALUE_OPTS.get(wrapper, set())
        if len(opt) == 2 and opt.startswith("-") and not opt.startswith("--")
    )


def _consume_short_cluster(
    wrapper: str, tok: str, args: List[str], i: int
) -> tuple[int, List[str]]:
    """Advance past a short-option cluster such as ``-Eu`` or ``-iS``.

    A letter that takes a value uses the rest of the cluster, or the next
    token. ``env -S`` values are returned so the caller can rescan them.
    """
    extras: List[str] = []
    letters = _value_letters(wrapper)
    chars = tok[1:]
    k = 0
    while k < len(chars):
        ch = chars[k]
        if ch in letters:
            rest = chars[k + 1 :]
            if rest:
                if wrapper == "env" and ch == "S":
                    extras.append(rest)
                return i + 1, extras
            if i + 1 < len(args):
                if wrapper == "env" and ch == "S":
                    extras.append(args[i + 1])
                return i + 2, extras
            return i + 1, extras
        k += 1
    return i + 1, extras


def _command_opt_values(wrapper: str, args: List[str]) -> List[str]:
    """Command strings given with ``-c`` / ``--command`` anywhere in *args*."""
    opts = _WRAPPER_COMMAND_OPTS[wrapper]
    found: List[str] = []
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--":
            # ``su root -- -c CMD``: su passes -c on to the shell, so keep looking.
            i += 1
            continue
        if tok.startswith("--"):
            name, sep, value = tok.partition("=")
            if name in opts:
                if sep:
                    found.append(value)
                elif i + 1 < len(args):
                    found.append(args[i + 1])
                    i += 1
            i += 1
            continue
        if tok.startswith("-") and len(tok) > 1 and "c" in tok[1:]:
            rest = tok[tok.index("c", 1) + 1 :]
            if rest:
                found.append(rest)
            elif i + 1 < len(args):
                found.append(args[i + 1])
                i += 1
        i += 1
    return found


def _wrapper_targets(wrapper: str, args: List[str], budget: List[int]):
    """Return ``(candidates, extras, capped)`` for a wrapper.

    Each candidate is the wrapped command with the wrapper's own options and
    operands removed. A long option the table does not know (``sudo --user bob
    curl x``) may or may not take a separate value, so the guard fails closed:
    it tries both readings and blocks if either one is a network command.
    ``env -S STRING`` / ``--split-string`` hands a whole command line to env,
    so that string is returned in the extras and scanned as a command.

    Unique start indices are capped per call, and *budget* counts work across
    the whole ``network_text_match``. Hitting either cap sets *capped* so the
    caller fails closed instead of returning a partial miss.
    """
    value_opts = _WRAPPER_VALUE_OPTS.get(wrapper, set())
    candidates: List[List[str]] = []
    extras: List[str] = []
    work = [0]
    seen = set()
    capped = False
    while work:
        if len(seen) >= _MAX_WRAPPER_STATES or budget[0] >= _MAX_WRAPPER_WORK:
            capped = True
            break
        i = work.pop()
        if i in seen:
            continue
        seen.add(i)
        budget[0] += 1
        while i < len(args):
            tok = args[i]
            if wrapper == "env" and (tok == "-S" or tok == "--split-string"):
                if i + 1 < len(args):
                    extras.append(args[i + 1])
                i += 2
            elif wrapper == "env" and tok.startswith("--split-string="):
                extras.append(tok.split("=", 1)[1])
                i += 1
            elif wrapper == "env" and tok.startswith("-S") and len(tok) > 2 and not tok.startswith("--"):
                extras.append(tok[2:])
                i += 1
            elif wrapper in _WRAPPER_COMMAND_OPTS and (
                tok in _WRAPPER_COMMAND_OPTS[wrapper]
                or tok.split("=", 1)[0] in _WRAPPER_COMMAND_OPTS[wrapper]
            ):
                if "=" in tok and tok.startswith("--"):
                    extras.append(tok.split("=", 1)[1])
                    i += 1
                elif i + 1 < len(args):
                    extras.append(args[i + 1])
                    i += 2
                else:
                    i += 1
            elif (
                wrapper in _WRAPPER_COMMAND_OPTS
                and tok.startswith("-")
                and not tok.startswith("--")
                and any(ch == "c" for ch in tok[1:])
                and "-c" in _WRAPPER_COMMAND_OPTS[wrapper]
            ):
                # Clustered -qc: the command is the rest of the cluster or the next token.
                chars = tok[1:]
                pos = chars.find("c")
                rest = chars[pos + 1 :]
                if rest:
                    extras.append(rest)
                    i += 1
                elif i + 1 < len(args):
                    extras.append(args[i + 1])
                    i += 2
                else:
                    i += 1
            elif tok in _WRAPPER_VALUE_COUNT.get(wrapper, {}):
                i += 1 + _WRAPPER_VALUE_COUNT[wrapper][tok]
            elif tok in value_opts:
                i += 2
            elif tok.startswith("--") and tok != "--":
                if "=" not in tok:
                    # Unknown long option: it may take the next token as its value.
                    work.append(i + 2)
                i += 1
            elif tok.startswith("-") and tok != "--":
                i, more = _consume_short_cluster(wrapper, tok, args, i)
                extras.extend(more)
            elif tok == "--":
                i += 1
                break
            elif _ASSIGNMENT.match(tok) and wrapper == "env":
                i += 1
            elif wrapper == "timeout" and re.match(r"^\d+(?:\.\d+)?[smhd]?$", tok):
                i += 1
            elif wrapper == "nice" and re.match(r"^[+-]?\d+$", tok):
                i += 1
            else:
                break
        if wrapper == "chroot" and i < len(args):
            # chroot newroot [command ...]; skip the new root.
            i += 1
        candidates.append(args[i:])
        if wrapper in _WRAPPER_SKIP_POSITIONAL and i < len(args):
            candidates.append(args[i + 1 :])
    if wrapper in _WRAPPER_COMMAND_OPTS:
        # ``su root -c CMD`` and ``script /dev/null -c CMD``: the option can
        # follow the user or file operand, so look through every argument.
        for more in _command_opt_values(wrapper, args):
            if more not in extras:
                extras.append(more)
    return candidates, extras, capped


_REDIRECT = re.compile(
    r"^(?:[0-9]+|\{[A-Za-z_][A-Za-z0-9_]*\}|&)?"
    r"(?:>>|>\||>&|>|<<<|<<-|<<|<&|<>|<)(.*)$"
)


def _strip_redirects(args: List[str]) -> List[str]:
    """Drop every redirect (``2>``, ``>file``, ``> file``, ``<&0``, ``< /dev/stdin``, ``{fd}>&1``).

    ``echo curl | bash 2>&1`` and ``echo curl | bash - <&0`` still read their
    script from the pipe, so a redirect must never look like a script path. A
    ``bash < file`` that follows a pipe is therefore treated as reading the
    pipe too (it blocks when the piped text names a tool).
    """
    kept: List[str] = []
    skip = False
    for tok in args:
        if skip:
            skip = False
            continue
        redirect = _REDIRECT.match(tok)
        if redirect:
            skip = not redirect.group(1)
            continue
        kept.append(tok)
    return kept


def _is_bare_shell(args: List[str]) -> bool:
    """True when a shell reads its script from stdin (no ``-c``, no script file).

    Value-taking flags (``-o pipefail``, ``-euo pipefail``, ``--rcfile``) are
    skipped the same way as in ``_check_shell``. ``-s`` means stdin even when
    positional words follow (``bash -s -- a b``). A cluster that cannot be
    classified fails closed (treated as bare) so the piped text is scanned.
    """
    args = _strip_redirects(args)
    i = 0
    n = len(args)
    saw_s = False
    while i < n:
        tok = args[i]
        if tok == "--" or tok == "-":
            # ``-`` and ``--`` both end the options. ``bash -`` reads stdin.
            return saw_s or i + 1 >= n or (tok == "--" and args[i + 1] in _STDIN_PATHS)
        if _is_c_flag(tok):
            return False
        if _shell_value_opt(tok):
            j, ok = _take_values(args, i + 1, 1)
            i = j if ok else i + 1
            if not ok:
                return True
            continue
        kind = _short_cluster_kind(tok)
        if kind == "unknown":
            return True
        if isinstance(kind, tuple) and kind[0] == "values":
            j, ok = _take_values(args, i + 1, kind[1])
            i = j if ok else i + 1
            if not ok:
                return True
            continue
        if _is_option_token(tok):
            if tok.startswith("-") and not tok.startswith("--") and "s" in tok[1:]:
                saw_s = True
            i += 1
            continue
        return saw_s or tok in _STDIN_PATHS
    return True


def _stage_is_bare_shell(toks: List[str], depth: int, budget: List[int]) -> bool:
    """True when this pipeline stage is a shell (possibly behind wrappers) reading stdin."""
    if not toks or depth > _MAX_DEPTH:
        return bool(toks)
    program = _program_name(toks[0])
    if program in _SHELLS:
        return _is_bare_shell(toks[1:])
    if program == "xargs" and any(_program_name(tok) in _SHELLS for tok in toks[1:]):
        # ``printf 'curl x' | xargs -0 sh -c``: stdin becomes the script text.
        return True
    if program in (".", "source"):
        # ``source /dev/stdin`` runs the pipe in the current shell.
        operands = _strip_redirects(toks[1:])
        return bool(operands) and operands[0] in _STDIN_PATHS
    if program not in _WRAPPERS:
        return False
    candidates, extras, capped = _wrapper_targets(program, toks[1:], budget)
    if capped:
        return True
    # ``pkexec``, ``doas -s`` and ``firejail`` with no program start a shell.
    if program in ("pkexec", "doas", "firejail") and not any(candidates):
        return True
    # ``env -S 'sh -'`` and ``su -c sh`` hand a command line to the wrapper.
    for extra in extras:
        if _stage_is_bare_shell(_tokens(extra), depth + 1, budget):
            return True
    # ``su`` and ``sudo -s`` / ``sudo -i`` start a shell. With no command
    # string it reads the script from stdin.
    if program == "su" and not extras:
        return True
    if program == "runuser" and not extras and not any(
        t in ("-u", "--user") or t.startswith("--user=") for t in toks[1:]
    ):
        return True
    if program == "sudo" and _sudo_runs_shell(toks[1:]) and not any(candidates):
        return True
    for cand in candidates:
        if _stage_is_bare_shell(cand, depth + 1, budget):
            return True
    return False


def _stage_reads_awk_stdin(toks: List[str], depth: int, budget: List[int]) -> bool:
    """True when this stage is awk (possibly behind wrappers) with ``-f -`` / ``-f /dev/stdin``."""
    if not toks or depth > _MAX_DEPTH:
        return False
    program = _program_name(toks[0])
    if _AWK_PROGRAM.match(program):
        return _awk_parse(toks[1:])[2]
    if program not in _WRAPPERS:
        return False
    candidates, extras, _ = _wrapper_targets(program, toks[1:], budget)
    return any(_stage_reads_awk_stdin(c, depth + 1, budget) for c in candidates) or any(
        _stage_reads_awk_stdin(_tokens(e), depth + 1, budget) for e in extras
    )


def _echo_script_args(program: str, args: List[str]) -> List[str]:
    if program == "echo":
        while args and args[0].startswith("-") and args[0] != "-" and all(
            ch in "neE" for ch in args[0][1:]
        ):
            args = args[1:]
    elif program == "printf" and args and args[0] == "--":
        args = args[1:]
    return args


# Longer forms first so ``\u0063`` is one escape, not ``\u`` plus ``0063``.
_PRODUCER_ESCAPE = re.compile(
    r"\\(?:u[0-9A-Fa-f]{1,4}|U[0-9A-Fa-f]{1,8}|0?[0-7]{1,3}|x[0-9A-Fa-f]{1,2}|.)",
    re.S,
)
_PRODUCER_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "f": "\f", "v": "\v", "\\": "\\"}


def _producer_unescape(text: str) -> str:
    """*text* as ``printf`` (or ``echo -e``, or dash's ``echo``) writes it.

    ``printf '#\\n{print | "curl x"}'`` writes a newline, not ``\\n``, so the
    program after it is not a comment. Every operand is decoded, not only the
    format, which over-blocks a ``%s`` operand that only names a tool.
    """
    if "\\" not in text:
        return ""

    def one(match: "re.Match[str]") -> str:
        body = match.group(0)[1:]
        if body[0] == "x" and len(body) > 1:
            return chr(int(body[1:], 16))
        if body[0] in "uU" and len(body) > 1:
            # bash printf ``\uHHHH`` / ``\UHHHHHHHH`` (not POSIX). Invalid
            # code points stay as written, which can only over-block.
            try:
                return chr(int(body[1:], 16))
            except ValueError:
                return match.group(0)
        if body[0] in "01234567":
            return chr(int(body, 8) & 0xFF)
        return _PRODUCER_ESCAPES.get(body, match.group(0))

    return _PRODUCER_ESCAPE.sub(one, text)


# ``%%``, then a conversion: width/flags are skipped. Unknown conversions still
# consume an argument, which can only over-block.


def _printf_int_arg(text: str) -> int:
    """Width or precision from a printf ``*`` argument; 0 if it is not a number."""
    try:
        return int(text, 10)
    except ValueError:
        return 0


_PRINTF_CONVERSIONS = frozenset("diouxXfFeEgGaAcsSbq")
_PRINTF_NUMERIC = frozenset("diouxXfFeEgGaA")
_PRINTF_SPEC = re.compile(r"%(?:%|[-+#0 ]*(?:\*|\d+)?(?:\.(?:\*|\d*))?[hlLjzt]*[A-Za-z]?)")


def _printf_int_value(text: str) -> int:
    """The number bash's printf reads from *text* (``0x1f``, ``017``, ``'c``); 0 if none."""
    s = text.strip()
    if s[:1] in ("'", '"'):
        return ord(s[1]) if len(s) > 1 else 0
    sign = -1 if s[:1] == "-" else 1
    s = s.lstrip("+-")
    if s[:2].lower() == "0x":
        digits, base = re.match(r"[0-9A-Fa-f]*", s[2:]).group(0), 16
    elif s[:1] == "0":
        digits, base = re.match(r"[0-7]*", s).group(0), 8
    else:
        digits, base = re.match(r"[0-9]*", s).group(0), 10
    return sign * int(digits, base) if digits else 0


def _printf_number_text(conv: str, flags: str, width: int, precision, arg: str) -> str:
    """What C printf writes for one numeric conversion (``%x`` of 12 is ``c``)."""
    if precision is not None and conv in "diouxX":
        flags = flags.replace("0", "")  # C ignores ``0`` when a precision is given
    spec = "%" + flags + (str(min(width, 64)) if width else "")
    if precision is not None:
        spec += "." + str(max(0, min(precision, 64)))
    if conv in "diouxX":
        value = _printf_int_value(arg)
        if conv == "u":
            conv, value = "d", value % (1 << 64)
        elif conv in "oxX" and value < 0:
            value %= 1 << 64
        elif conv == "i":
            conv = "d"
        if precision == 0 and value == 0:
            # C writes no digits for a zero value at precision 0.
            return " " * min(width, 64) if width else ("+" if "+" in flags else " " if " " in flags else "")
        try:
            return (spec + conv) % value
        except (TypeError, ValueError):
            return ""
    try:
        value = float(arg.strip() or 0)
    except ValueError:
        value = float(_printf_int_value(arg))
    if conv in "aA":
        return value.hex()
    try:
        return (spec + conv) % value
    except (TypeError, ValueError, OverflowError):
        return ""


def _printf_skeletons(fmt: str) -> List[str]:
    """*fmt* with every conversion written as nothing.

    A conversion can write nothing (a missing argument, ``%.0s``, ``%.0d``
    of 0), so this reading catches a tool name joined across one
    (``cu%.0drl x``) whatever the argument parsing does. It can over-block
    ``printf 'cu%srl' X | sh``. The text before each conversion is read too, for
    a printf that stops at a conversion it rejects (``/usr/bin/printf 'curl%-.*brl'``
    writes ``curl`` and quits). That also over-blocks ``printf 'curl%dx' 3 | sh``.
    """
    if "%" not in fmt:
        return []

    def blank(text: str) -> str:
        return _PRINTF_SPEC.sub(lambda m: "%" if m.group(0) == "%%" else "", text)

    readings = [blank(fmt)]
    # A printf that stops at a conversion it rejects (coreutils' /usr/bin/printf
    # on ``%-.*b``) writes only what came before it: read each such prefix too.
    for count, spec in enumerate(_PRINTF_SPEC.finditer(fmt)):
        if count >= 16:
            break
        if spec.group(0) != "%%":
            head = blank(fmt[: spec.start()])
            if head and head not in readings:
                readings.append(head)
    return readings


def _printf_expanded(pieces: List[str]) -> str:
    """Best-effort reconstruction of what ``printf FORMAT ARGS...`` writes.

    ``printf 'cu%sl x' r`` writes ``curl x``. Precision (``%.2s``) truncates
    and a ``*`` width or precision consumes an extra argument, so
    ``printf '%.2s%s' cuxx 'rl x'`` and ``printf '%*s%s' 2 cu 'rl x'`` are
    read as ``curl x``. A missing argument is empty (and ``*`` is 0), and
    the rest of the format is still emitted, so ``printf '%scurl x' | sh``
    is read as ``curl x``. The format is reused until the arguments run out,
    as bash does. Formats we do not fully apply still consume an argument,
    which can only over-block.
    """
    if not pieces:
        return ""
    fmt, args = pieces[0], list(pieces[1:])
    if "%" not in fmt:
        return ""

    stopped = [False]

    def apply(ai: int) -> Tuple[List[str], int, int]:
        out: List[str] = []
        i, n = 0, len(fmt)
        consumed = 0

        def take() -> str:
            nonlocal ai, consumed
            if ai >= len(args):
                return ""
            value = args[ai]
            ai += 1
            consumed += 1
            return value

        while i < n:
            if fmt[i] != "%":
                out.append(fmt[i])
                i += 1
                continue
            if i + 1 < n and fmt[i + 1] == "%":
                out.append("%")
                i += 2
                continue
            i += 1
            left = False
            flag_start = i
            while i < n and fmt[i] in "-+#0 ":
                left = left or fmt[i] == "-"
                i += 1
            flags = fmt[flag_start:i]
            width = 0
            if i < n and fmt[i] == "*":
                width = _printf_int_arg(take())
                i += 1
            elif i < n and fmt[i].isdigit():
                start = i
                while i < n and fmt[i].isdigit():
                    i += 1
                width = int(fmt[start:i], 10)
            if width < 0:
                left, width = True, -width
            precision = None
            if i < n and fmt[i] == ".":
                i += 1
                if i < n and fmt[i] == "*":
                    precision = _printf_int_arg(take())
                    i += 1
                else:
                    start = i
                    while i < n and fmt[i].isdigit():
                        i += 1
                    precision = int(fmt[start:i], 10) if i > start else 0
            while i < n and fmt[i] in "hlLjzt":
                i += 1
            if i >= n:
                break
            conv = fmt[i]
            i += 1
            if conv not in _PRINTF_CONVERSIONS:
                # bash stops at an invalid conversion (``%5%``) and writes
                # nothing more, so the output ends here.
                stopped[0] = True
                break
            arg = take()
            if conv in _PRINTF_NUMERIC:
                out.append(_printf_number_text(conv, flags, width, precision, arg))
                continue
            if conv == "c":
                piece = arg[:1]
            elif conv == "b":
                piece = _producer_unescape(arg) or arg
            else:
                piece = arg
            if conv in "sSbq" and precision is not None and precision >= 0:
                piece = piece[:precision]
            # Width pads with spaces (``printf 'curl%9s' x`` writes
            # ``curl        x``, a separate word). The cap keeps a huge width
            # from building a huge string; a pad that long is still a pad.
            pad = " " * max(0, min(width, 64) - len(piece))
            out.append(piece + pad if left else pad + piece)
        return out, ai, consumed

    chunks: List[str] = []
    ai = 0
    first = True
    while first or ai < len(args):
        first = False
        part, ai, consumed = apply(ai)
        chunks.extend(part)
        if consumed == 0 or stopped[0]:
            break
    return "".join(chunks)


_PRODUCER_WRAPPERS = frozenset({"command", "builtin", "env", "exec", "nohup", "nice"})
_PRODUCER_WRAPPER_VALUE_OPTS = frozenset({"-u", "-n", "-C", "--unset", "--chdir", "--adjustment"})


def _strip_producer_wrappers(toks: List[str]) -> List[str]:
    """``command printf x``, ``env echo x``, ``builtin printf x``: the producer behind the wrapper."""
    toks = list(toks)
    for _ in range(8):
        if not toks or _program_name(toks[0]) not in _PRODUCER_WRAPPERS:
            break
        wrapper = _program_name(toks[0])
        i = 1
        while i < len(toks):
            tok = toks[i]
            if tok == "--":
                i += 1
                break
            if tok.startswith("-") and tok != "-":
                i += 2 if tok in _PRODUCER_WRAPPER_VALUE_OPTS and i + 1 < len(toks) else 1
                continue
            if wrapper == "env" and _ASSIGNMENT.match(tok):
                i += 1
                continue
            break
        toks = toks[i:]
    return toks


_HERE_STRING_TOKEN = re.compile(r"^(.*?)[0-9]*<<<(.*)$", re.DOTALL)
_HERE_STRING_READERS = _SHELLS | frozenset({"source", ".", "eval"})


def _check_here_strings(
    pipelines: List[List[str]], full: str, depth: int, budget: List[int]
) -> Optional[str]:
    """``bash <<<'curl x'``: a here-string is the same as ``echo 'curl x' | bash``.

    The word after ``<<<`` is scanned as shell text when a shell, ``source``,
    ``.`` or ``eval`` appears anywhere in the command (a group such as
    ``{ bash; } <<<...`` puts the reader and the here-string in different
    stages), and as an awk program when awk reads its program from stdin
    (``awk -f /dev/stdin``). A word with a command
    substitution or a variable is blocked, because its value cannot be read
    (fail closed: ``bash <<<"$v"`` is blocked).
    """
    words: List[str] = []
    programs = set()
    reader = awk = False
    for pipeline in pipelines:
        for segment in pipeline:
            toks = _tokens(segment)
            for idx, tok in enumerate(toks):
                match = _HERE_STRING_TOKEN.match(tok)
                if not match:
                    continue
                # ``bash<<<'curl x'``: the reader is glued to the operator.
                if match.group(1):
                    programs.add(_program_name(match.group(1)))
                word = match.group(2)
                if not word and idx + 1 < len(toks):
                    word = toks[idx + 1]
                elif not word:
                    # The splitter cut the stage at an unquoted backquote that
                    # opens the operand (``bash <<< `echo 'curl x'` ``): an
                    # expansion whose value cannot be read.
                    word = "`"
                words.append(word)
            programs.update(_program_name(tok) for tok in toks)
    if not words:
        return None
    for pipeline in pipelines:
        for segment in pipeline:
            toks = _tokens(segment)
            i = 0
            while i < len(toks) and (
                toks[i] in _KEYWORDS
                or _ASSIGNMENT.match(toks[i])
                or re.match(r"^[0-9]*[<>]", toks[i])
            ):
                i += 1
            if _stage_is_bare_shell(toks[i:], depth, budget):
                reader = True
            if toks[i:] and _stage_reads_awk_stdin(toks[i:], depth, budget):
                awk = True
    reader = reader or bool(programs & _HERE_STRING_READERS)
    if not (reader or awk):
        return None
    for word in words:
        if reader and ("$" in word or "`" in word):
            return "here-string with an expansion into a shell"
        if awk and _check_awk([], [word]):
            return "awk"
        if reader:
            hit = network_text_match(word, depth + 1, budget)
            if hit:
                return hit
    return None


def _producer_texts(prog: str, toks: List[str]) -> List[str]:
    """Every text an ``echo`` / ``printf`` stage may write, as scripts to scan."""
    pieces = _echo_script_args(prog, toks[1:])
    if not pieces:
        return []
    texts = [" ".join(pieces)] + pieces
    # Also read the text as the producer writes it (escapes decoded). Each decoded
    # text is no longer than its source, so the extra scans stay under the cap.
    texts += [d for d in map(_producer_unescape, texts) if d]
    if prog == "printf":
        expanded = _printf_expanded(pieces)
        extra = ([expanded] if expanded else []) + _printf_skeletons(pieces[0])
        for text in extra:
            texts.append(text)
            decoded = _producer_unescape(text)
            if decoded:
                texts.append(decoded)
    # A shell reading its script drops NUL bytes (``printf '\\0curl x' | sh`` runs
    # ``curl x``), so read each decoded text with them removed as well.
    texts += [text.replace("\x00", "") for text in texts if "\x00" in text]
    return texts


_MAX_SUBSTITUTIONS = 256
# A shell's ``-c`` script is run as commands: ``sh -c "$(echo curl x)"``. The
# script is read from the raw text here because the quotes inside ``$(...)``
# inside ``"..."`` do not nest the way the word splitter reads them.
_SUBSTITUTION_RUNS = re.compile(
    r"\b(?:ba|z|da|k|a)?sh[ \t]+(?:-[^ \t]*[ \t]+)*-[A-Za-z]*c[A-Za-z]*[ \t]+\"?$"
)
# Words that may stand in front of the command word without being it: the
# operand of ``eval``, ``exec`` and the wrappers is the command that runs.
_COMMAND_PREFIX_WORDS = _WRAPPERS | _PRODUCER_WRAPPERS | frozenset({"eval", "exec", "time"})
_REDIRECT_ONLY = re.compile(r"^[0-9]*(?:[<>]{1,2}|[<>]&|&>{1,2})$")
_REDIRECT_WORD = re.compile(r"^[0-9]*(?:[<>]|&>)")


def _substitutions_in_command_words(command: str) -> List[Tuple[int, int, int]]:
    """``(open, word_start, word_end)`` for every ``$(`` or backquote inside a command word.

    A command word is the first word of a simple command once keywords
    (``if``, ``then``, ``!``, ``{``), ``NAME=value`` assignments, redirections
    and wrappers (``env``, ``command``, ``nohup``, ``time``, ``xargs``,
    ``eval``, ``exec`` and their ``-x`` options) are skipped. A simple command
    starts at the beginning, a newline, ``;``, ``&``, ``|``, ``(`` or ``)`` (a
    ``case`` pattern ends with one). The scan is one pass over the text.
    """
    found: List[Tuple[int, int, int]] = []
    n = len(command)
    i = 0
    at_cmd = True  # no command word seen yet in this simple command
    wrapped = False
    redirect_next = False
    word: List[str] = []
    in_word = False
    start_here = False  # at_cmd when the current word began
    word_start = 0
    pending: List[int] = []

    def end_word(end: int) -> None:
        nonlocal at_cmd, wrapped, redirect_next, in_word, word
        if not in_word:
            return
        text = "".join(word)
        if start_here:
            if pending and not (_ASSIGNMENT.match(text) or redirect_next or _REDIRECT_WORD.match(text)):
                for open_at in pending:
                    found.append((open_at, word_start, end))
                at_cmd = False
            elif redirect_next:
                redirect_next = False
            elif text in _KEYWORDS or _ASSIGNMENT.match(text):
                pass
            elif _REDIRECT_ONLY.match(text):
                redirect_next = True
            elif _REDIRECT_WORD.match(text):
                pass
            elif _program_name(text) in _COMMAND_PREFIX_WORDS:
                wrapped = True
            elif wrapped and (text.startswith("-") or text.isdigit()):
                pass
            else:
                at_cmd = False
        pending.clear()
        word = []
        in_word = False

    def new_command() -> None:
        nonlocal at_cmd, wrapped, redirect_next
        at_cmd, wrapped, redirect_next = True, False, False

    def skip_substitution(at: int) -> int:
        """Index after the ``$(...)`` that opens at *at*."""
        level, j = 1, at + 2
        stop = min(n, j + 4096)
        while j < stop and level:
            level += (command[j] == "(") - (command[j] == ")")
            j += 1
        return j

    while i < n:
        c = command[i]
        if not in_word and c == "#" and (i == 0 or command[i - 1] in " \t\n;&|()"):
            j = command.find("\n", i)
            if j < 0:
                break
            i = j
            continue
        if c in " \t":
            end_word(i)
            i += 1
            continue
        if c == "\n" or c in ";|()" or (
            c == "&" and not (i > 0 and command[i - 1] in "<>") and command[i + 1 : i + 2] != ">"
        ):
            end_word(i)
            new_command()
            i += 1
            continue
        if not in_word:
            in_word, start_here, word_start = True, at_cmd, i
        if c == "\\":
            i += 2
            continue
        if c == "'" or (c == "$" and command[i + 1 : i + 2] == "'"):
            ansi = c == "$"
            i += 2 if ansi else 1
            while i < n and command[i] != "'":
                i += 2 if (ansi and command[i] == "\\") else 1
            i += 1
            continue
        if c == '"' or (c == "$" and command[i + 1 : i + 2] == '"'):
            i += 2 if c == "$" else 1
            while i < n and command[i] != '"':
                if command[i] == "\\":
                    i += 2
                elif command.startswith("$(", i):
                    pending.append(i)
                    i = skip_substitution(i)
                elif command[i] == "`":
                    pending.append(i)
                    i = _backtick_end(command, i) + 1
                else:
                    i += 1
            i += 1
            continue
        if command.startswith("$(", i):
            pending.append(i)
            i = skip_substitution(i)
            continue
        if c == "`":
            pending.append(i)
            i = _backtick_end(command, i) + 1
            continue
        word.append(c)
        i += 1
    end_word(min(i, n))
    return found


def _substitution_body(command: str, open_at: int) -> Tuple[str, int]:
    """The text inside the ``$(...)`` or backquote at *open_at*, and the index after it."""
    if command[open_at] == "`":
        end = _backtick_end(command, open_at)
        return command[open_at + 1 : end], end + 1
    level, j = 1, open_at + 2
    stop = min(len(command), j + 4096)  # bound the work on a flood of ``;$(``
    while j < stop and level:
        level += (command[j] == "(") - (command[j] == ")")
        j += 1
    return command[open_at + 2 : j - 1 if level == 0 else j], j


def _producer_of(body: str) -> Optional[Tuple[str, List[str]]]:
    """``(program, tokens)`` when *body* is exactly one ``echo`` or ``printf`` stage."""
    toks = _strip_producer_wrappers(_tokens(body))
    if not toks or _program_name(toks[0]) not in {"echo", "printf"}:
        return None
    if any(ch in body for ch in "|;&\n"):
        return None
    return _program_name(toks[0]), toks


def _written_text(prog: str, toks: List[str]) -> str:
    """What a single ``echo`` / ``printf`` stage writes, as far as it can be told."""
    pieces = _echo_script_args(prog, toks[1:])
    if prog == "printf":
        return _printf_expanded(pieces) or (pieces[0] if pieces else "")
    return " ".join(pieces)


def _check_producer_substitutions(
    command: str, depth: int, budget: List[int]
) -> Optional[str]:
    """``eval "$(printf 'curl x')"``, ``$(echo curl) x``: the producer's text is run.

    A substitution whose body is one ``echo`` or ``printf`` stage and whose
    output is run is read: when it sits in the command word (after keywords,
    assignments, redirections and wrappers, see ``_substitutions_in_command_words``).
    The ``-c`` script of a shell (``sh -c "$(echo curl x)"``) is read too. A command word built from several
    pieces (``$(echo cu)rl``, ``"$(echo c)$(echo url)"``) is read as the word
    they make. A longer body or a variable is the documented gap.
    """
    if "$(" not in command and "`" not in command:
        return None
    in_words = _substitutions_in_command_words(command)
    candidates = {open_at for open_at, _, _ in in_words}
    for match in re.finditer(r"\$\(|`", command):
        if _SUBSTITUTION_RUNS.search(command[max(0, match.start() - 64) : match.start()]):
            candidates.add(match.start())
    if len(candidates) > _MAX_SUBSTITUTIONS:
        # Reading each one costs a scan; a command with this many in command
        # position is not a command anyone types, so fail closed.
        return "too-many-command-substitutions"
    for start in sorted(candidates):
        body, _ = _substitution_body(command, start)
        producer = _producer_of(body)
        if producer is None:
            continue
        for text in _producer_texts(producer[0], producer[1]):
            hit = network_text_match(text, depth + 1, budget)
            if hit:
                return hit
    # A command word made of pieces: read the word with each producer's output in place.
    words = {}
    for open_at, word_start, word_end in in_words:
        words.setdefault((word_start, word_end), []).append(open_at)
    for (word_start, word_end), opens in words.items():
        pieces: List[str] = []
        k = word_start
        for open_at in opens:
            pieces.append(command[k:open_at])
            body, k = _substitution_body(command, open_at)
            producer = _producer_of(body)
            pieces.append(_written_text(*producer) if producer else "\0")
            k = min(k, word_end)
        pieces.append(command[k:word_end])
        composed = "".join(pieces)
        if "\0" not in composed and composed.strip():
            hit = network_text_match(composed.split()[0], depth + 1, budget)
            if hit:
                return hit
    return None


def _check_pipe_to_shell(
    pipeline: List[str], full: str, depth: int, budget: List[int]
) -> Optional[str]:
    """``echo curl x | sh``: treat echo/printf operands as a script for a bare shell."""
    shell_at = None
    awk_stdin = False
    for idx, segment in enumerate(pipeline):
        toks = _tokens(segment)
        i = 0
        while i < len(toks) and (
            toks[i] in _KEYWORDS
            or _ASSIGNMENT.match(toks[i])
            or re.match(r"^[0-9]*[<>]", toks[i])
        ):
            i += 1
        toks = toks[i:]
        if toks and _stage_is_bare_shell(toks, depth, budget):
            shell_at = idx
            break
        if toks and _stage_reads_awk_stdin(toks, depth, budget):
            # ``echo 'BEGIN{...}' | awk -f -``: awk reads its program from stdin.
            shell_at = idx
            awk_stdin = True
            break
    if shell_at is None or shell_at == 0:
        return None
    for segment in pipeline[:shell_at]:
        toks = _strip_producer_wrappers(_tokens(segment))
        if not toks:
            continue
        prog = _program_name(toks[0])
        if prog not in {"echo", "printf"}:
            continue
        texts = _producer_texts(prog, toks)
        if not texts:
            continue
        if awk_stdin:
            if any(_check_awk([], [text]) for text in texts):
                return "awk"
            continue
        for text in texts:
            hit = network_text_match(text, depth + 1, budget)
            if hit:
                return hit
    return None


def _check_find_exec(
    args: List[str], full: str, depth: int, budget: List[int]
) -> Optional[str]:
    i = 0
    while i < len(args):
        tok = args[i]
        if tok in ("-exec", "-execdir", "-ok", "-okdir"):
            cmd: List[str] = []
            j = i + 1
            while j < len(args) and args[j] not in (";", "\\;", "+"):
                cmd.append(args[j])
                j += 1
            if cmd:
                hit = _check_tokens(cmd, full, depth + 1, budget)
                if hit:
                    return hit
            i = j + 1
            continue
        i += 1
    return None


# Shell flags that take a separate value (bash/sh/dash/zsh/ksh).
# Attached long options (``--rcfile=PATH``) are one token and need no extra skip.
_SHELL_VALUE_OPTS = frozenset({
    "-o", "-O", "+o", "+O",
    "--rcfile", "--init-file",
})


def _is_c_flag(tok: str) -> bool:
    if tok == "--command" or tok.startswith("--command="):
        return True
    return bool(tok.startswith("-") and not tok.startswith("--") and "c" in tok[1:])


def _shell_value_opt(tok: str) -> bool:
    """True when *tok* is a known value-taking flag whose value is the next token."""
    if "=" in tok and tok.startswith("--"):
        return False
    return tok in _SHELL_VALUE_OPTS or tok.split("=", 1)[0] in _SHELL_VALUE_OPTS


def _short_cluster_kind(tok: str):
    """Classify a shell short-option cluster.

    Returns ``("values", n)`` when every ``o``/``O`` is in a trailing suffix
    of length *n* (``-euo`` → 1, ``-oO`` → 2). Returns ``"unknown"`` when a
    value letter is followed by some other letter (``-oe``, ``-eou``,
    ``-eopipefail``), so the caller fails closed. Returns ``"skip"`` for a
    short cluster with no ``o``/``O``. Returns ``None`` when *tok* is not a
    short cluster.
    """
    if not tok or tok[0] not in "-+" or tok in ("-", "+", "--") or tok.startswith("--"):
        return None
    chars = tok[1:]
    if not chars:
        return None
    n = 0
    seen_value = False
    for ch in chars:
        if ch in "oO":
            seen_value = True
            n += 1
        elif seen_value:
            return "unknown"
    if n:
        return ("values", n)
    return "skip"


def _take_values(args: list, start: int, count: int) -> tuple[int, bool]:
    """Try to consume *count* following non-option tokens starting at *start*.

    Returns ``(new_index, ok)``. *ok* is False when a value is missing or the
    next token looks like an option (so the caller can fail closed).
    """
    j = start
    taken = 0
    n = len(args)
    while taken < count and j < n and args[j] != "--" and not _is_option_token(args[j]):
        j += 1
        taken += 1
    return (j, taken == count)


def _is_option_token(tok: str) -> bool:
    return (tok.startswith("-") or tok.startswith("+")) and tok not in ("-", "+", "--")


def _scan_shell_texts(texts: List[str], depth: int, budget: List[int]) -> Optional[str]:
    for text in texts:
        hit = network_text_match(text, depth + 1, budget)
        if hit:
            return hit
    return None


def _candidates_after_c(args: List[str]) -> List[str]:
    """Command-word candidates after a ``-c`` flag, including option values.

    After ``-c``, later options (or ``--``) may sit before the script. Value-taking
    flags such as ``-o posix`` must not hide the real command: every remaining
    non-option token and every option value is scanned.
    """
    candidates: List[str] = []
    i = 0
    n = len(args)
    while i < n:
        tok = args[i]
        if tok == "--":
            candidates.extend(args[i + 1 :])
            break
        if _shell_value_opt(tok):
            if i + 1 < n:
                candidates.append(args[i + 1])
            i += 2
            continue
        if _is_option_token(tok):
            i += 1
            continue
        candidates.append(tok)
        i += 1
    return candidates


def _check_shell(args: List[str], depth: int, budget: List[int]) -> Optional[str]:
    """Inspect a shell invocation for a ``-c`` command, failing closed when unsure.

    Known value-taking flags (``-o``, ``-O``, ``+o``, ``+O``, ``--rcfile``,
    ``--init-file``) and short clusters that contain ``o`` or ``O`` (``-euo``,
    ``-oe``, ``-oO``) consume one following token per value letter, then the
    walk continues looking for ``-c``. If the next token is itself an option
    (``bash -O -c``, ``zsh -eopipefail -c``), or a cluster cannot be
    classified, the walk fails closed and keeps scanning. An unknown long
    option is the same. A script-file invocation with no ``-c`` and no
    ambiguity still returns None.
    """
    i = 0
    n = len(args)
    ambiguous = False
    while i < n:
        tok = args[i]
        if tok == "--":
            if ambiguous:
                return _scan_shell_texts(args[i + 1 :], depth, budget)
            return None
        if _is_c_flag(tok):
            return _scan_shell_texts(_candidates_after_c(args[i + 1 :]), depth, budget)
        if _shell_value_opt(tok):
            j, ok = _take_values(args, i + 1, 1)
            if ok:
                i = j
                continue
            # Missing value, or the next token is an option such as -c.
            # Do not swallow -c as a shopt name; fail closed and keep walking.
            ambiguous = True
            i += 1
            continue
        kind = _short_cluster_kind(tok)
        if kind == "unknown":
            ambiguous = True
            i += 1
            continue
        if isinstance(kind, tuple) and kind[0] == "values":
            j, ok = _take_values(args, i + 1, kind[1])
            if ok:
                i = j
                continue
            ambiguous = True
            i += 1
            continue
        if tok.startswith("--") and "=" not in tok:
            # Unknown long option may or may not take the next token. Fail closed.
            ambiguous = True
            i += 1
            continue
        if _is_option_token(tok):
            i += 1
            continue
        # A non-option here is a script path, not ``-c``, unless we already
        # hit an ambiguous option and must scan the rest.
        if ambiguous:
            return _scan_shell_texts(args[i:], depth, budget)
        return None
    if ambiguous:
        return _scan_shell_texts(args, depth, budget)
    return None


# ``-o FILE`` is handled with the other shells' value flags in _check_shell.
_FISH_VALUE_LETTERS = "CcdDf"
_FISH_VALUE_LONG = frozenset({"--debug", "--debug-output", "--debug-stack-frames", "--features"})


def _fish_init_commands(args: List[str]) -> tuple:
    """Split fish's ``-C`` / ``-c`` / ``--init-command`` / ``--command`` values out of *args*.

    Other fish flags that take a value (``-d CATEGORIES``,
    ``-D N``, ``-f FEATURES`` and their long forms (``-o`` is left to the shared shell walk)) are dropped with their
    value, so that value is not mistaken for a script path. A short cluster
    such as ``-iC``, ``-iCcmd`` or ``-cCMD`` is split at its first value letter;
    the letters before it are boolean flags and carry nothing to scan.
    """
    inits: List[str] = []
    rest: List[str] = []
    i = 0
    n = len(args)
    while i < n:
        tok = args[i]
        if tok == "--":
            rest.extend(args[i:])
            break
        if tok == "--init-command" and i + 1 < n:
            inits.append(args[i + 1])
            i += 2
        elif tok.startswith("--init-command="):
            inits.append(tok.split("=", 1)[1])
            i += 1
        elif tok.startswith("--command="):
            inits.append(tok.split("=", 1)[1])
            i += 1
        elif tok.startswith("--"):
            if tok in _FISH_VALUE_LONG and i + 1 < n:
                i += 2
            else:
                rest.append(tok)
                i += 1
        elif tok.startswith("-") and len(tok) > 1:
            k = next((k for k in range(1, len(tok)) if tok[k] in _FISH_VALUE_LETTERS), 0)
            if not k:
                rest.append(tok)
                i += 1
                continue
            attached = tok[k + 1 :]
            value = attached if attached else (args[i + 1] if i + 1 < n else "")
            if tok[k] in "Cc" and value:
                inits.append(value)
            i += 1 if attached else 2
        else:
            rest.append(tok)
            i += 1
    return inits, rest


def _check_tokens(
    tokens: List[str], full: str, depth: int, budget: List[int]
) -> Optional[str]:
    """Return the matched program/pattern name when *tokens* is a network command."""
    if depth > _MAX_DEPTH:
        return "wrapper-parse-limit"
    # Drop keywords, env assignments and redirections before the program.
    i = 0
    while i < len(tokens) and (
        tokens[i] in _KEYWORDS
        or _ASSIGNMENT.match(tokens[i])
        or re.match(r"^[0-9]*[<>]", tokens[i])
    ):
        i += 1
    tokens = tokens[i:]
    if not tokens:
        return None

    program = _program_name(tokens[0])
    args = tokens[1:]

    if program in _NETWORK_PROGRAMS:
        return program

    if program in _WRAPPERS:
        candidates, extras, capped = _wrapper_targets(program, args, budget)
        if program == "sudo" and _sudo_runs_shell(args):
            for cand in candidates:
                if cand:
                    extras.append(" ".join(cand))
        for extra in extras:
            hit = network_text_match(extra, depth + 1, budget)
            if hit:
                return hit
        for cand in candidates:
            hit = _check_tokens(cand, full, depth + 1, budget)
            if hit:
                return hit
        if capped:
            return "wrapper-parse-limit"
        return None

    if program == "eval":
        return network_text_match(" ".join(args), depth + 1, budget)

    if program in _SHELLS:
        if program == "fish":
            # fish runs ``-C CMD`` / ``--init-command CMD`` before anything else.
            inits, args = _fish_init_commands(args)
            hit = _scan_shell_texts(inits, depth, budget)
            if hit:
                return hit
        return _check_shell(args, depth, budget)

    if program == "find":
        return _check_find_exec(args, full, depth, budget)

    if program == "git":
        git_c = _git_config_looks_like_network(args)
        if git_c:
            return git_c

    base = program.rstrip("0123456789.") if program.startswith("pip") else program
    if base in _NETWORK_SUBCOMMANDS:
        sub = _subcommand(base, args)
        if sub in _NETWORK_SUBCOMMANDS[base]:
            nested = _NESTED.get((base, sub))
            if nested is not None:
                rest = args[args.index(sub) + 1 :] if sub in args else []
                inner = _subcommand(base, rest)
                return f"{base} {sub} {inner}" if inner in nested else None
            return f"{base} {sub}"
        # bun -e (and similar) is an interpreter, not a package-manager subcommand.

    if _AWK_PROGRAM.match(program):
        return _check_awk(args, None, full)

    if _INTERPRETER.match(program):
        # jruby takes ruby's flags and code, so check it as ruby.
        return _check_interpreter(program[1:] if program.startswith("jruby") else program, args, full)
    return None


_PERL_MODULE_FLAG = re.compile(r"^-[Mm](.+)$")
_RUBY_REQUIRE_FLAG = re.compile(r"^-r(.+)$")


_RUBY_PHP_SPAWN = re.compile(
    r"(?i)(?:\bsystem\b|\bexec\b|\bshell_exec\b|\bpassthru\b|"
    r"\bpopen\b|\bproc_open\b|\bpcntl_exec\b|\bspawn\b|\bIO\.popen\b|\bOpen3\b|%x[^\w]|`)"
)
_R_SPAWN = re.compile(r"(?i)\b(?:system2?|shell|pipe)\s*\(")
_LUA_SPAWN = re.compile(r"(?i)(?:os\.execute|io\.popen)")
_AWK_SPAWN = re.compile(r"(?i)(?:\bsystem\b|\bpopen\b)")


def _paren_end(code: str, pos: int) -> int:
    """Index of the ``)`` closing the import list at *pos*; ``#`` comments are skipped.

    One pass: *close* is searched again only after the scan passes it.
    """
    n = len(code)
    close = code.find(")", pos)
    while close >= 0:
        hash_at = code.find("#", pos, close)
        if hash_at < 0:
            return close
        eol = code.find("\n", hash_at)
        if eol < 0:
            return n
        pos = eol
        if close < pos:
            close = code.find(")", pos)
    return n


def _import_names(code: str, start: int) -> tuple:
    """Names in the tail of a ``from X import ...`` statement, and where it ends.

    The tail runs to the next ``;`` or newline, or, for ``(``, to the closing
    ``)`` (or the end of the snippet). The caller resumes searching after it,
    so every character is read once. There is no length cap: a cap would let
    padding push the real name past it.
    """
    pos = start
    while pos < len(code) and code[pos] in " \t":
        pos += 1
    if pos < len(code) and code[pos] == "(":
        end = _paren_end(code, pos)
    else:
        end = _PY_IMPORT_TAIL.match(code, pos).end()
    return _PY_NAMES.findall(code[pos:end]), max(end, start + 1)


def _python_alias_spawn(code: str) -> bool:
    """True when *code* spawns through subprocess/pexpect/pty under another name."""
    if _PY_STRING_IMPORT.search(code):
        return True
    aliases = {alias: mod for mod, alias in _PY_ALIAS_IMPORT.findall(code)}
    bound = set()
    pos = 0
    while True:
        match = _PY_FROM_IMPORT.search(code, pos)
        if match is None:
            break
        names, pos = _import_names(code, match.end())
        if match.group(1) == "pty":
            if "*" in names or "spawn" in names:
                return True
        else:
            bound.update(names)
            if "*" in names:
                bound.update(_PY_SUBPROCESS_CALLS)
    if not aliases and not bound:
        return False
    for word in _WORD.finditer(code):
        name = word.group()
        if name in bound and _AFTER_OPEN_PAREN.match(code, word.end()):
            return True
        mod = aliases.get(name)
        if mod is not None:
            member = _AFTER_DOT_MEMBER.match(code, word.end())
            if member and (mod != "pty" or member.group(1) == "spawn"):
                return True
    return False


# A backslash plus one of these is a line continuation in python, node and awk
# strings (CRLF must come before CR, or ``\\\r\n`` would leave a stray LF).
_LINE_CONTINUATION = re.compile(r"\\(?:\r\n|\r|\n|\u2028|\u2029)")


def _join_continuations_by_context(text: str) -> str:
    """Join line continuations the way the languages mostly do.

    Inside quoted strings (including python triple quotes and backticks), the
    backslash and the terminator are deleted. In a ``#`` or ``//`` comment, the
    backslash is dropped and the newline is kept, so the comment still ends.
    In a block comment, the continuation is deleted. Everywhere else it is
    replaced by a space, so ``import\\<NL>subprocess`` stays two words and
    ``x=1\\<NL>system`` still contains the word ``system``.
    """
    n = len(text)
    out: List[str] = []
    i = 0
    quote: Optional[str] = None
    comment: Optional[str] = None
    while i < n:
        if comment == "/*":
            if text.startswith("*/", i):
                out.append("*/")
                i += 2
                comment = None
                continue
            out.append(text[i])
            i += 1
            continue
        if comment in ("#", "//"):
            m = _LINE_CONTINUATION.match(text, i)
            if m:
                out.append(m.group(0)[1:])
                i = m.end()
                comment = None
                continue
            ch = text[i]
            out.append(ch)
            i += 1
            if ch in "\n\r\u2028\u2029":
                if ch == "\r" and i < n and text[i] == "\n":
                    out.append("\n")
                    i += 1
                comment = None
            continue
        m = _LINE_CONTINUATION.match(text, i)
        if m:
            if not quote:
                out.append(" ")
            i = m.end()
            continue
        if quote is None:
            if text.startswith('"""', i):
                quote = '"""'
                out.append('"""')
                i += 3
                continue
            if text.startswith("'''", i):
                quote = "'''"
                out.append("'''")
                i += 3
                continue
            ch = text[i]
            if ch in "\"'`":
                quote = ch
                out.append(ch)
                i += 1
                continue
            if ch == "#":
                comment = "#"
                out.append(ch)
                i += 1
                continue
            if text.startswith("//", i):
                comment = "//"
                out.append("//")
                i += 2
                continue
            if text.startswith("/*", i):
                comment = "/*"
                out.append("/*")
                i += 2
                continue
            out.append(ch)
            i += 1
            continue
        # Inside a quoted string: keep escaped non-continuation pairs, close the quote.
        if text[i] == "\\" and i + 1 < n and _LINE_CONTINUATION.match(text, i) is None:
            out.append(text[i])
            out.append(text[i + 1])
            i += 2
            continue
        if text.startswith(quote, i):
            out.append(quote)
            i += len(quote)
            quote = None
            continue
        out.append(text[i])
        i += 1
    return "".join(out)


@functools.lru_cache(maxsize=None)
def _continuation_scripts(text: str) -> Tuple[str, ...]:
    """Joined readings of *text* when it contains a line continuation.

    Returns the context-aware join, the uniform-delete join, the uniform-space
    join, and a reading that drops only the backslash (so a comment still ends).
    """
    if not text or _LINE_CONTINUATION.search(text) is None:
        return ()
    deleted = _LINE_CONTINUATION.sub("", text)
    spaced = _LINE_CONTINUATION.sub(" ", text)
    keep_nl = _LINE_CONTINUATION.sub(lambda m: m.group(0)[1:], text)
    context = _join_continuations_by_context(text)
    out: List[str] = []
    seen = {text}
    for v in (context, deleted, spaced, keep_nl):
        if v and v not in seen:
            seen.add(v)
            out.append(v)
    return tuple(out)


_CONTINUATION_CAUSE = "line continuation plus tool name"


_INET = re.compile(r"/inet[46]?/")


_AWK_NUMERIC_ESCAPE = re.compile(r"\\(?:x([0-9a-fA-F]{1,2})|([0-7]{1,3}))")


def _awk_decode_numeric_escapes(text: str) -> str:
    """``\\057inet`` and ``\\x2finet`` read as ``/inet`` inside an awk string."""
    return _AWK_NUMERIC_ESCAPE.sub(
        lambda m: chr(int(m.group(1) or m.group(2), 16 if m.group(1) else 8) & 0xFF), text
    )


def _has_inet(text: str) -> bool:
    """gawk special files ``/inet/``, ``/inet4/`` and ``/inet6/`` open sockets."""
    return "/inet" in text and _INET.search(text) is not None


# A tool name used as a variable or attribute (``nc = 3``, ``nc + 1``,
# ``nc.variables``, ``zeros(nc)``). Each of these, run as a command, is a
# different word (``curl.x``, ``curl=1``) or curl/nc/ssh with no target
# (``$(curl)``). ``,`` (brace expansion), ``<`` / ``>`` (a redirect before the
# URL) and ``*`` (a glob) are not on the list: those can still run the tool.
_TOOL_AS_IDENTIFIER = re.compile(r"[ \t]*[=+/.)\]\[:%!]")


def _names_a_tool(text: str) -> bool:
    """A denylisted tool name that is not only a variable or attribute."""
    for match in _SPAWN_TOOL.finditer(text):
        start = match.start()
        if start and text[start - 1] in ".$":
            continue  # ``np.nc`` or ``$nc``
        if _TOOL_AS_IDENTIFIER.match(text, match.end()):
            continue
        return True
    return False


def _continuation_hides_a_tool(*texts: str) -> bool:
    """True when a continuation is present and a denylisted tool appears in any reading.

    A tool name only used as a variable or attribute (``nc = 3``) does not
    count, so ordinary code with a continuation is not blocked for it.
    """
    for text in texts:
        if not text or _LINE_CONTINUATION.search(text) is None:
            continue
        if _names_a_tool(text) or _has_inet(text):
            return True
        for variant in _continuation_scripts(text):
            if _names_a_tool(variant) or _has_inet(variant):
                return True
    return False


_LUA_Z = re.compile(r"\\z\s*")


def _code_network_hit(code: str, program: str, label: str) -> Optional[str]:
    """Label for inline code that looks network-touching, with the fail-closed cause."""
    if _code_looks_like_network_once(code, program):
        return label
    variants = _continuation_scripts(code)
    if any(_code_looks_like_network_once(v, program) for v in variants):
        return label
    if _continuation_hides_a_tool(code):
        return f"{label}: {_CONTINUATION_CAUSE}"
    if program.startswith("lua") and "\\z" in code:
        # Lua 5.2+ ``\z`` in a string skips the following whitespace
        # (``"cu\z   rl x"`` is ``"curl x"``).
        if _code_looks_like_network_once(_LUA_Z.sub("", code), program):
            return label
    return None


def _code_looks_like_network(code: str, program: str = "") -> bool:
    return _code_network_hit(code, program, program or "code") is not None


def _code_looks_like_network_once(code: str, program: str = "") -> bool:
    if _NETWORK_CODE.search(code) or _ASYNCIO_CONNECT.search(code):
        return True
    if program in ("rscript", "r") and _R_NETWORK.search(code):
        return True
    if _SPAWN_CALL.search(code) and _SPAWN_TOOL.search(code):
        return True
    if program.startswith(("python", "pypy")) and _SPAWN_TOOL.search(code) and (
        _PYTHON_SPAWN.search(code) or _python_alias_spawn(code)
    ):
        return True
    if not _SPAWN_TOOL.search(code):
        return False
    if program.startswith("perl"):
        if _PERL_SPAWN.search(code):
            return True
        if _PERL_OPEN.search(code) and _PERL_PIPE.search(code):
            return True
        return False
    if program.startswith(("ruby", "php")) and _RUBY_PHP_SPAWN.search(code):
        return True
    if program.startswith("lua") and _LUA_SPAWN.search(code):
        return True
    if program in ("rscript", "r") and _R_SPAWN.search(code):
        return True
    return False


def _program_family(program: str) -> str:
    """The interpreter family ``_code_looks_like_network`` tells apart."""
    if program.startswith(("python", "pypy")):
        return "python"
    if program in ("rscript", "r"):
        return "r"
    for family in ("perl", "ruby", "lua"):
        if program.startswith(family):
            return family
    return "php" if program.startswith("php") else ""


@functools.lru_cache(maxsize=None)
def _stdin_code_looks_like_network(full: str, family: str) -> bool:
    """Scan the whole command once per family, however many stages ask (``perl;`` x N)."""
    return _code_looks_like_network(full, family)


def _first_python_command(args: List[str]):
    """Return ``('c', code)`` or ``('m', module, rest)`` for the first ``-c``/``-m``."""
    i = 0
    n = len(args)
    while i < n:
        tok = args[i]
        if tok == "--":
            return None
        if tok.startswith("--"):
            i += 1
            continue
        if not tok.startswith("-") or tok == "-":
            return None
        chars = tok[1:]
        k = 0
        consume_next = False
        while k < len(chars):
            ch = chars[k]
            if ch in "cm":
                attached = chars[k + 1 :]
                if ch == "c":
                    if attached:
                        rest = " ".join(args[i + 1 :])
                        return ("c", attached + ((" " + rest) if rest else ""))
                    return ("c", " ".join(args[i + 1 :]))
                if attached:
                    return ("m", attached, args[i + 1 :])
                return ("m", args[i + 1] if i + 1 < n else "", args[i + 2 :])
            if ch in "WX":
                consume_next = not chars[k + 1 :]
                break
            k += 1
        i += 2 if consume_next else 1
    return None


def _sudo_runs_shell(args: List[str]) -> bool:
    """True when sudo will run a shell (``-s`` / ``-i`` / ``--shell`` / ``--login``)."""
    for tok in args:
        if tok in {"--shell", "--login"}:
            return True
        if tok.startswith("--"):
            continue
        if tok.startswith("-") and any(ch in "si" for ch in tok[1:]):
            return True
    return False


_AWK_SHORT_VALUE = frozenset("vFfWilEe")
_AWK_LONG_VALUE = frozenset({
    "--assign", "--field-separator", "--file", "--include", "--load",
    "--source", "--exec",
})
# Awk programs are read by one linear lexer (_awk_lex) that tracks string
# literals, regex literals and escapes together, so a quote inside /regex/ never
# shifts the string pairing and an unterminated string costs one pass.
#   print | "curl x"            "curl x" | getline        print |& "/inet/tcp/0/h/80"
#   cmd = "curl x"; cmd | getline        print | cmd
#   -v cmd=curl ... print | cmd         print | "sh"   (with a tool named in the program)
_STDIN_PATHS = frozenset({"/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"})
_AWK_PROGRAM = re.compile(r"^(?:[gmn]?awk|original-awk)(?:-[0-9.]+)?$")

_K_STR, _K_RE, _K_WORD, _K_PIPE, _K_EQ, _K_OTHER = range(6)
_AWK_SPACE = re.compile(r"[ \t\r\n]+")
_AWK_WORD = re.compile(r"[0-9][0-9A-Za-z_.]*|[A-Za-z_][A-Za-z0-9_]*")
_AWK_STR_BODY = re.compile(r'[^"\\\n]*')
_AWK_RE_BODY = re.compile(r"[^/\\\n\[]*")
_AWK_BRACKET_BODY = re.compile(r"[^\]\\\n]*")
# After these words a ``/`` starts a regex; after any other word it divides.
_AWK_REGEX_AFTER = frozenset({"print", "printf", "return", "else", "do", "case"})
_AWK_CONTROL = frozenset({"if", "while", "for"})
_SLASH_DIVIDES, _SLASH_REGEX, _SLASH_UNSURE = range(3)


def _awk_lex(script: str):
    """One pass over an awk program. Returns ``(tokens, uncertain)``.

    Tokens are ``(kind, start, end)``. A ``/`` is a regex after nothing, an
    operator, ``{ } ; ( ,`` or a keyword such as ``print``, and a division after
    a name, number, string, ``)`` or ``]``. When the lexer cannot tell (``x++ /
    y``), a regex with ``/`` inside brackets, an unterminated string or regex,
    or a string that runs into a newline, it sets *uncertain* so the caller
    can fail closed.
    """
    toks: List[tuple] = []
    uncertain = False
    n = len(script)
    i = 0
    mode = _SLASH_REGEX
    parens: List[bool] = []
    control_next = False
    while i < n:
        c = script[i]
        if c in " \t\r\n":
            end = _AWK_SPACE.match(script, i).end()
            if script.find("\n", i, end) >= 0:
                # A newline ends the statement, so the next ``/`` opens a regex.
                mode = _SLASH_REGEX
                if i > 0 and script[i - 1] == "\\":
                    uncertain = True  # an awk line continuation: read it as a break
            i = end
            continue
        if c == "#":
            # A comment ends at the newline. If it ends in a backslash (awks differ
            # on that), the newline branch above sees the backslash and flags it.
            j = script.find("\n", i)
            i = n if j < 0 else j
            continue
        start = i
        if c == '"':
            j = i + 1
            while True:
                j = _AWK_STR_BODY.match(script, j).end()
                if j >= n:
                    uncertain = True
                    j = n
                    break
                ch = script[j]
                if ch == '"':
                    j += 1
                    break
                if ch == "\\":
                    j += 2
                    continue
                uncertain = True  # a newline inside a string literal
                break
            i = min(j, n)
            toks.append((_K_STR, start, i))
            mode = _SLASH_DIVIDES
            control_next = False
            continue
        if c == "/" and mode == _SLASH_UNSURE:
            uncertain = True  # ``x++ / y`` or ``++ /re/``: read it as division, flag it
        if c == "/" and mode == _SLASH_REGEX:
            j = i + 1
            terminated = False
            while not terminated:
                j = _AWK_RE_BODY.match(script, j).end()
                if j >= n:
                    j = n
                    break
                ch = script[j]
                if ch == "/":
                    j += 1
                    terminated = True
                elif ch == "\\":
                    j += 2
                elif ch == "[":
                    bracket = j
                    j += 1
                    if j < n and script[j] == "^":
                        j += 1
                    if j < n and script[j] == "]":
                        j += 1
                    while True:
                        j = _AWK_BRACKET_BODY.match(script, j).end()
                        if j >= n:
                            break
                        if script[j] == "]":
                            j += 1
                            break
                        if script[j] == "\\":
                            j += 2
                            continue
                        break  # newline inside brackets
                    if j >= n or script[j - 1] != "]" or script.find("/", bracket, j) >= 0:
                        uncertain = True
                else:
                    break  # newline inside a regex
            if not terminated:
                uncertain = True
            i = min(j, n)
            toks.append((_K_RE, start, i))
            mode = _SLASH_DIVIDES
            control_next = False
            continue
        word = _AWK_WORD.match(script, i)
        if word:
            i = word.end()
            text = word.group()
            toks.append((_K_WORD, start, i))
            mode = _SLASH_REGEX if text in _AWK_REGEX_AFTER else _SLASH_DIVIDES
            control_next = text in _AWK_CONTROL
            continue
        nxt = script[i + 1] if i + 1 < n else ""
        i += 1
        kind = _K_OTHER
        mode = _SLASH_REGEX
        if c == "|":
            if nxt == "|":
                i += 1
            else:
                kind = _K_PIPE
                if nxt == "&":
                    i += 1
        elif c == "(":
            parens.append(control_next)
        elif c == ")":
            mode = _SLASH_REGEX if (parens.pop() if parens else False) else _SLASH_DIVIDES
        elif c == "]":
            mode = _SLASH_DIVIDES
        elif c in "+-" and nxt == c:
            i += 1
            mode = _SLASH_UNSURE
        elif c == "=":
            kind = _K_EQ
        control_next = False
        toks.append((kind, start, i))
    return toks, uncertain


def _awk_pipe_target_runs_code(text: str) -> bool:
    """True when a piped awk command string is a shell or interpreter reading stdin."""
    toks = _tokens(text)
    if _stage_is_bare_shell(toks, 1, [0]):
        return True
    return _stage_is_stdin_interpreter(toks, 1, [0])


def _stage_is_stdin_interpreter(toks: List[str], depth: int, budget: List[int]) -> bool:
    """``python3``, ``env python3 -``, ``busybox perl``: an interpreter that reads stdin."""
    if not toks or depth > _MAX_DEPTH:
        return False
    program = _program_name(toks[0])
    if _INTERPRETER.match(program):
        return not [tok for tok in toks[1:] if not tok.startswith("-")]
    if program not in _WRAPPERS:
        return False
    candidates, _, _ = _wrapper_targets(program, toks[1:], budget)
    return any(_stage_is_stdin_interpreter(c, depth + 1, budget) for c in candidates)


def _awk_network_pipe(script: str, cmd_vars: set, inet_vars: frozenset = frozenset()) -> bool:
    tool_anywhere = bool(_SPAWN_TOOL.search(script)) or _has_inet(script)
    may_redirect = '"' in script and (
        "getline" in script or "|&" in script or ">" in script
    )
    if not tool_anywhere and not cmd_vars and not may_redirect:
        return False
    toks, uncertain = _awk_lex(script)
    if may_redirect and not tool_anywhere:
        # ``"/in" "et/tcp/0/h/80"``: awk joins adjacent strings. Join every
        # literal and fail closed if a gawk socket path appears.
        joined = "".join(script[s + 1 : e - 1] for kind, s, e in toks if kind == _K_STR)
        if _has_inet(joined) or _has_inet(_awk_decode_numeric_escapes(joined)):
            return True
    cmd_vars = set(cmd_vars)
    # Variables that hold a gawk socket path; only these make ``> v`` a hit
    # (``f = "curl.txt"; print > f`` is a file named after the tool).
    inet_vars = set(inet_vars)
    count = len(toks)

    def is_getline(index: int) -> bool:
        kind, s, e = toks[index]
        return kind == _K_WORD and script[s:e] == "getline"

    def is_paren(index: int, char: str) -> bool:
        kind, s, _ = toks[index]
        return kind == _K_OTHER and script[s] == char

    def before(index: int) -> int:
        """Index of the token before *index*, looking through ``(``: ``| ("curl x")``."""
        index -= 1
        while index >= 0 and is_paren(index, "("):
            index -= 1
        return index

    def piped_to(index: int) -> bool:
        prev = before(index)
        return prev >= 0 and toks[prev][0] == _K_PIPE

    def piped_from(index: int) -> bool:
        after = index + 1
        while after < count and is_paren(after, ")"):
            after += 1
        return (
            after + 1 < count
            and toks[after][0] == _K_PIPE
            and is_getline(after + 1)
        )

    for idx, (kind, s, e) in enumerate(toks):
        if kind != _K_STR:
            continue
        body = script[s:e]
        tool_in = bool(_SPAWN_TOOL.search(body)) or _has_inet(body)
        eq = before(idx)
        if (
            tool_in
            and eq >= 1
            and toks[eq][0] == _K_EQ
            and toks[eq - 1][0] == _K_WORD
        ):
            cmd_vars.add(script[toks[eq - 1][1] : toks[eq - 1][2]])
            if _has_inet(body):
                inet_vars.add(script[toks[eq - 1][1] : toks[eq - 1][2]])
        # gawk ``getline l < "/inet/tcp/0/h/80"`` is a redirect, not a pipe.
        if tool_in and _has_inet(body):
            prev = before(idx)
            if prev >= 0 and script[toks[prev][1] : toks[prev][2]] in ("<", ">", ">>"):
                return True
        if not (piped_to(idx) or piped_from(idx)):
            continue
        if tool_in:
            return True
        if tool_anywhere and _awk_pipe_target_runs_code(body.strip('"')):
            return True
    if cmd_vars:
        # ``c = "curl x"; d = c; print 1 | d`` (also ``d = (c)``): copy a
        # command variable. One pass builds rhs -> lhs edges, then a worklist
        # walks them, so a long chain stays linear.
        copies: dict = {}
        for idx, (kind, s, e) in enumerate(toks):
            if kind != _K_WORD or idx + 2 >= count or toks[idx + 1][0] != _K_EQ:
                continue
            j = idx + 2
            opened = 0
            while j < count and is_paren(j, "("):
                opened += 1
                j += 1
            if j >= count or toks[j][0] != _K_WORD:
                continue
            closed = 0
            k = j + 1
            while closed < opened and k < count and is_paren(k, ")"):
                closed += 1
                k += 1
            if closed != opened:
                continue
            rhs = script[toks[j][1] : toks[j][2]]
            copies.setdefault(rhs, []).append(script[s:e])
        for names in (cmd_vars, inet_vars):
            work = list(names)
            while work:
                for lhs in copies.get(work.pop(), ()):
                    if lhs not in names:
                        names.add(lhs)
                        work.append(lhs)
        for idx, (kind, s, e) in enumerate(toks):
            if kind == _K_WORD and script[s:e] in cmd_vars and (
                piped_to(idx) or piped_from(idx)
            ):
                return True
            # ``s = "/inet/tcp/0/h/80"; getline l < s`` or ``print > s``.
            if kind == _K_WORD and script[s:e] in inet_vars:
                prev = before(idx)
                if prev >= 0 and script[toks[prev][1] : toks[prev][2]] in ("<", ">", ">>"):
                    return True
    if tool_anywhere or cmd_vars:
        # The command a pipe runs is an expression, not only one string:
        # ``(c " --version") | getline x``, ``print x | s`` with ``s = "sh"``,
        # ``"cu" "rl" | getline``. Read the whole operand: a string that names
        # a tool, a variable that holds one, or (after ``print ... |``) a
        # variable that holds a shell, blocks.
        shell_vars = set()
        if tool_anywhere:
            for idx, (kind, s, e) in enumerate(toks):
                if kind != _K_STR:
                    continue
                eq = before(idx)
                if (
                    eq >= 1
                    and toks[eq][0] == _K_EQ
                    and toks[eq - 1][0] == _K_WORD
                    and _awk_pipe_target_runs_code(script[s:e].strip('"'))
                ):
                    shell_vars.add(script[toks[eq - 1][1] : toks[eq - 1][2]])

        def operand(first: int, step: int) -> List[int]:
            """Token indexes of the expression that starts at *first* and runs in *step* direction."""
            out: List[int] = []
            j = first
            depth = 0
            open_c, close_c = ("(", ")") if step > 0 else (")", "(")
            while 0 <= j < count and len(out) < 64:  # bounded: stays linear on a flood
                kind_j = toks[j][0]
                if kind_j == _K_OTHER and is_paren(j, open_c):
                    depth += 1
                elif kind_j == _K_OTHER and is_paren(j, close_c):
                    if depth == 0:
                        break
                    depth -= 1
                elif kind_j not in (_K_STR, _K_WORD) and depth == 0:
                    break
                out.append(j)
                j += step
                if depth == 0 and out and kind_j != _K_OTHER and not (
                    0 <= j < count and toks[j][0] in (_K_STR, _K_WORD)
                ):
                    break
            return out

        for idx, (kind, _s, _e) in enumerate(toks):
            if kind != _K_PIPE:
                continue
            reading = idx + 1 < count and is_getline(idx + 1)
            run = operand(idx - 1, -1) if reading else operand(idx + 1, 1)
            for j in run:
                kind_j, s_j, e_j = toks[j]
                text_j = script[s_j:e_j]
                if kind_j == _K_STR and (_SPAWN_TOOL.search(text_j) or _has_inet(text_j)):
                    return True
                if kind_j == _K_WORD and text_j != "getline" and (
                    text_j in cmd_vars or (not reading and text_j in shell_vars)
                ):
                    return True
    if tool_anywhere:
        # ``print 1 | f()``: the command comes from a function. Fail closed
        # when the program also names a tool.
        for idx, (kind, s, e) in enumerate(toks):
            if (
                kind == _K_WORD
                and piped_to(idx)
                and idx + 1 < count
                and is_paren(idx + 1, "(")
                and script[s:e] != "getline"
            ):
                return True
    # The lexer could not classify the program cleanly: block whenever a tool
    # name and a pipe or getline both appear anywhere in it.
    # The check reads the raw text because an unclassified region may hide tokens.
    return uncertain and ("|" in script or "getline" in script)


_AWK_OPERAND_ASSIGN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")


def _awk_join_adjacent_strings(script: str) -> Optional[str]:
    """*script* with each run of adjacent string literals joined into one.

    awk concatenates ``"cu" "rl x"`` into ``"curl x"``; the token checks see
    one literal per token, so the joined reading is scanned as well. Returns
    None when no two literals are adjacent.
    """
    if script.count('"') < 4:
        return None
    toks, _ = _awk_lex(script)
    out: List[str] = []
    last = 0
    changed = False
    idx = 0
    count = len(toks)
    while idx < count:
        kind, s, e = toks[idx]
        if kind != _K_STR:
            idx += 1
            continue
        j = idx
        while (
            j + 1 < count
            and toks[j + 1][0] == _K_STR
            and not script[toks[j][2] : toks[j + 1][1]].strip()
        ):
            j += 1
        if j > idx:
            out.append(script[last:s])
            out.append('"' + "".join(script[a + 1 : b - 1] for _, a, b in toks[idx : j + 1]) + '"')
            last = toks[j][2]
            changed = True
        idx = j + 1
    if not changed:
        return None
    out.append(script[last:])
    return "".join(out)


def _awk_parse(args: List[str]) -> tuple:
    """Split awk arguments into program texts, ``-v`` assignments, stdin-program flag."""
    i = 0
    n = len(args)
    scripts: List[str] = []
    assigns: List[str] = []
    stdin_program = False
    program_operand = None  # the operand that is the program text (no -f / -e)
    flag_program = False  # the program came from -f / -e, so every operand is data
    while i < n:
        tok = args[i]
        if tok == "--":
            i += 1
            if i < n:
                scripts.append(args[i])
                if not flag_program:
                    program_operand = args[i]
            break
        if tok.startswith("--"):
            name, sep, value = tok.partition("=")
            if name in _AWK_LONG_VALUE:
                if not sep and i + 1 < n:
                    value = args[i + 1]
                    i += 1
                if name in {"--source", "--exec", "--file"}:
                    flag_program = True
                if name in {"--source", "--exec"}:
                    scripts.append(value)
                elif name == "--assign":
                    assigns.append(value)
                elif name == "--file" and (value == "-" or value in _STDIN_PATHS):
                    stdin_program = True
            i += 1
            continue
        if tok.startswith("-") and tok != "-":
            letter = tok[1]
            if letter in _AWK_SHORT_VALUE:
                value = tok[2:]
                if not value and i + 1 < n:
                    value = args[i + 1]
                    i += 1
                if letter in "ef":
                    flag_program = True
                if letter == "e":
                    scripts.append(value)
                elif letter == "v":
                    assigns.append(value)
                elif letter == "f" and (value == "-" or value in _STDIN_PATHS):
                    stdin_program = True
            i += 1
            continue
        # The first operand is scanned even after -f/-e: it is a data file in
        # real awk, but a program text there should not slip through.
        if not flag_program:
            program_operand = tok
        scripts.append(tok)
        break
    # Later operands of the form NAME=VALUE are assignments awk makes before
    # reading the next file (``awk '{print > p}' p=/inet/tcp/0/h/80``).
    for tok in args[i + 1 :]:
        if _AWK_OPERAND_ASSIGN.match(tok):
            assigns.append(tok)
    return scripts, assigns, stdin_program, program_operand


def _check_awk(
    args: List[str], extra_scripts: Optional[List[str]] = None, full: str = ""
) -> Optional[str]:
    """Scan an awk program for a spawn of a network tool.

    Flags that take a value (``-v a=1``, ``-F :``, ``-f prog``, ``-i inplace``,
    ``-W posix``, ``-e TEXT``, the long forms, and the attached forms ``-va=1``
    and ``-F:``) are consumed so their value is not read as the program. A
    ``-v`` value that names a tool counts too, because the program may run it
    (``-v c=curl 'BEGIN{system(c)}'``, ``-v c=curl '...print | c'``).
    *extra_scripts* are program texts that arrive on stdin (``-f -``).
    """
    scripts, assigns, stdin_program, program_operand = _awk_parse(args)
    scripts = scripts + list(extra_scripts or [])
    # A here-string's program text is a following token (``<<< "BEGIN{...}"``).
    # That is not the same as scanning *full*: a shell ``-v c=curl`` is only
    # visible as an awk assignment when we parse args, not when the whole
    # command is lexed as an awk program. A heredoc body is not in args, so
    # those stages also scan *full*, once per command (cached): N stdin stages
    # must not rescan the command N times.
    need_full = False
    if stdin_program:
        for idx, tok in enumerate(args):
            if tok == "<<<" and idx + 1 < len(args):
                scripts.append(args[idx + 1])
            elif tok.startswith("<<"):
                need_full = True
    cmd_vars = set()
    inet_vars = set()
    assign_texts: List[str] = []
    for value in assigns:
        name, sep, text = value.partition("=")
        if not sep:
            continue
        # A ``-v`` value also joins a backslash-newline (``-v c='cu\\<NL>rl x'``).
        assign_texts.append(text)
        assign_texts.extend(_continuation_scripts(text))
        for candidate in (text, *_continuation_scripts(text)):
            if candidate and (_SPAWN_TOOL.search(candidate) or _has_inet(candidate)):
                cmd_vars.add(name)
                if _has_inet(candidate):
                    inet_vars.add(name)
                break
    if _continuation_hides_a_tool(*assigns, *scripts):
        return f"awk: {_CONTINUATION_CAUSE}"
    scan_scripts = list(scripts)
    for script in scripts:
        scan_scripts.extend(_continuation_scripts(script))
    for script in list(scan_scripts):
        joined = _awk_join_adjacent_strings(script)
        if joined is not None:
            scan_scripts.append(joined)
    if any(_has_inet(arg) and arg != program_operand for arg in args):
        # ``gawk '{print}' /inet/tcp/0/host/80``: a file operand opens a socket,
        # also when the program comes from ``-f`` / ``-e`` (``gawk -f p.awk /inet/...``).
        return "awk"
    for script in scan_scripts:
        if _awk_network_pipe(script, cmd_vars, frozenset(inet_vars)):
            return "awk"
        if "|&" in script and ("sprintf" in script or "ENVIRON" in script or "ARGV" in script):
            # A gawk coprocess whose target is built at run time: fail closed.
            return "awk"
        if "sprintf" in script and "|" in script and _SPAWN_TOOL.search(script):
            # ``print | sprintf("%s x", "curl")``: a built command. Only a pipe runs
            # one (``system`` is checked above), so fail closed when a tool is named.
            return "awk"
        if _AWK_SPAWN.search(script) and (
            _SPAWN_TOOL.search(script) or any(_SPAWN_TOOL.search(v) for v in assign_texts)
        ):
            return "awk"
    if need_full and full and _awk_text_is_network(full):
        return "awk"
    return None


@functools.lru_cache(maxsize=None)
def _awk_text_is_network(script: str) -> bool:
    """Scan *script* once as an awk program. Cached for multi-stage stdin awk."""
    return bool(_check_awk([], [script], full=""))


def _bundled_inline_code(
    tok: str, args: List[str], start: int, program: str = ""
) -> Optional[str]:
    """Return inline code after a clustered eval flag such as ``-le`` or ``-pe``.

    The first ``e`` or ``E`` in a short cluster starts the code: the rest of
    the cluster, if any, plus the arguments from *start* on. Exact flags such as
    ``-e`` are handled separately.
    """
    if not tok.startswith("-") or tok.startswith("--") or tok in _INLINE_FLAGS or len(tok) < 3:
        return None
    chars = tok[1:]
    # php takes its code with -r, so ``php -nr 'system(...)'`` is a bundled cluster.
    letters = "eEr" if program.startswith("php") else "eE"
    for k, ch in enumerate(chars):
        if ch in letters:
            attached = chars[k + 1 :]
            # Slice only now: slicing per token made a long flag list quadratic.
            pieces = ([attached] if attached else []) + args[start:]
            code = " ".join(pieces)
            return code or None
    return None


def _check_interpreter(program: str, args: List[str], full: str) -> Optional[str]:

    is_python = program.startswith(("python", "pypy"))
    if is_python:
        first = _first_python_command(args)
        if first is not None and first[0] == "m":
            _, module, rest = first
            module = module.lower()
            if module.split(".")[0] == "pip":
                if _subcommand("pip", rest) in _NETWORK_SUBCOMMANDS["pip"]:
                    return "pip install"
                return None
            if any(module == m or module.startswith(m + ".") for m in _NETWORK_PY_MODULES):
                return f"{program} -m {module}"
            return None
        if first is not None and first[0] == "c":
            code = first[1]
            return _code_network_hit(code, program, f"{program} -c")
    if program == "deno" and args[:1] == ["eval"]:
        code = " ".join(args[1:])
        return _code_network_hit(code, program, program)
    if program.startswith("perl"):
        for idx, tok in enumerate(args):
            lib = ""
            if tok in ("-M", "-m") and idx + 1 < len(args):
                lib = args[idx + 1]
            else:
                m = _PERL_MODULE_FLAG.match(tok)
                if m:
                    lib = m.group(1)
            if lib and _NETWORK_CODE.search(lib):
                return f"perl {tok}"
    if program.startswith("lua"):
        for idx, tok in enumerate(args):
            lib = ""
            if tok == "-l" and idx + 1 < len(args):
                lib = args[idx + 1]
            elif tok.startswith("-l") and len(tok) > 2:
                lib = tok[2:]
            if lib and _NETWORK_CODE.search(lib):
                return f"{program} -l {lib}"
    if program.startswith("ruby"):
        for idx, tok in enumerate(args):
            lib = ""
            if tok == "-r" and idx + 1 < len(args):
                lib = args[idx + 1]
            else:
                m = _RUBY_REQUIRE_FLAG.match(tok)
                if m:
                    lib = m.group(1)
            if lib and _NETWORK_CODE.search(lib):
                return f"ruby -r {lib}"
    for idx, tok in enumerate(args):
        if tok in _INLINE_FLAGS and idx + 1 < len(args):
            code = " ".join(args[idx + 1 :])
            return _code_network_hit(code, program, f"{program} {tok}")
        bundled = _bundled_inline_code(tok, args, idx + 1, program)
        if bundled is not None:
            return _code_network_hit(bundled, program, f"{program} {tok}")
    # Redirects are not script files, and ``/dev/stdin`` is stdin: the code still
    # arrives on the pipe (``python3 2>&1 /dev/stdin``, ``perl < /dev/stdin``).
    positional = []
    skip_value = False
    for tok in _strip_redirects(args):
        if skip_value:
            skip_value = False  # the value of ``python3 -W ignore`` is not a script
        elif is_python and tok in ("-W", "-X"):
            skip_value = True
        elif (not tok.startswith("-") or tok == "-") and tok not in _STDIN_PATHS:
            positional.append(tok)
    if not positional or positional == ["-"]:
        # Code arrives on stdin (pipe or heredoc): look at the whole command.
        if _stdin_code_looks_like_network(full, _program_family(program)):
            return f"{program} (stdin)"
    return None


def _clear_analysis_caches() -> None:
    """Drop per-command scan caches so the next command starts clean.

    The caches are unbounded for the current command (a flood of distinct
    stages must not evict earlier work). They are cleared at each top-level
    analysis so in-process callers do not hold every command forever.
    """
    _tokens_cached.cache_clear()
    _continuation_scripts.cache_clear()
    _stdin_code_looks_like_network.cache_clear()
    _awk_text_is_network.cache_clear()


def network_text_match(
    command: str, depth: int = 0, _budget: Optional[List[int]] = None
) -> Optional[str]:
    """Return a label for the first network-looking simple command, else None."""
    if not command or not isinstance(command, str):
        return None
    if depth == 0 and _budget is None:
        _clear_analysis_caches()
    if depth > _MAX_DEPTH:
        return "wrapper-parse-limit"
    if len(command) > _MAX_COMMAND_CHARS:
        return "command-too-long"
    if _budget is None:
        _budget = [0]
    git_env = _git_env_assignment_looks_like_network(command)
    if git_env:
        return git_env
    if _DEV_NET.search(command):
        return "/dev/tcp"
    # Command substitution and process substitution run even inside "...".
    # The text after the earliest marker also contains every later marker, so
    # one extra pass is enough (and keeps the cost linear on hostile input).
    hit = _check_producer_substitutions(command, depth, _budget)
    if hit:
        return hit
    first = _COMMAND_SUBST.search(command)
    if first:
        hit = _scan_pipelines(command[first.end() :], command, depth, _budget)
        if hit:
            return hit
    return _scan_pipelines(command, command, depth, _budget)


def _scan_pipelines(
    text: str, full: str, depth: int, budget: List[int]
) -> Optional[str]:
    """Scan *text* with ``#`` comments stripped, then again as ordinary text.

    A ``#`` that is not a comment in bash (escaped space, ``${x:- #y}``, a
    hash glued to ``$(...)`` or backticks) must not hide the following
    command: if either reading finds a network tool, the command is blocked.
    """

    def scan(pipelines: List[List[str]]) -> Optional[str]:
        for pipeline in pipelines:
            for segment in pipeline:
                hit = _check_tokens(_tokens(segment), full, depth, budget)
                if hit:
                    return hit
            hit = _check_pipe_to_shell(pipeline, full, depth, budget)
            if hit:
                return hit
        if "<<<" in text:
            return _check_here_strings(pipelines, full, depth, budget)
        return None

    hit = scan(_split_pipelines(text, comments=True))
    if hit or ("#" not in text and "<<" not in text):
        return hit
    # Plain reading: no comments and no heredoc parsing (a misread ``#`` or
    # ``<<`` must not hide the following command).
    return scan(_split_pipelines(text, comments=False, heredocs=False))


# These tools run code, message someone, spawn another agent, or schedule
# work on the host. They are not remapped into the ghost copy, so Ghost Mode
# blocks them instead of pretending the dry run covers them.
BYPASS_TOOLS: FrozenSet[str] = frozenset(
    {
        "execute_code",
        "send_message",
        "delegate_task",
        "cronjob",
    }
)


def bypass_tool_reason(tool_name: str) -> Optional[str]:
    """Block tools that would act outside the ghost copy."""
    if tool_name in BYPASS_TOOLS:
        return (
            f"ghost-run: blocked {tool_name!r} while Ghost Mode is on "
            "(it bypasses the ghost copy)"
        )
    return None


def is_network_tool(tool_name: str) -> bool:
    if not tool_name or not isinstance(tool_name, str):
        return False
    if tool_name in NETWORK_TOOLS:
        return True
    lower = tool_name.lower()
    # Built-in and connector names: any browser_* tool, plus WebFetch / web_fetch.
    if lower.startswith("browser_"):
        return True
    if lower in {"webfetch", "web_fetch"}:
        return True
    # MCP tools that look like web/browser/http.
    if lower.startswith("mcp__") and any(
        tok in lower for tok in ("web", "http", "browser", "fetch", "search")
    ):
        return True
    return False


# ---------------------------------------------------------------------------
# Watchdog. Python's ``re`` holds the GIL for the whole of one search, so a
# worker *thread* cannot be abandoned and a timer cannot interrupt it. The
# analysis therefore runs in a separate interpreter process that the caller
# kills when the budget runs out. A timeout, a crash and a malformed reply all
# BLOCK the command: the guard never answers "allow" because it ran out of time.
# ---------------------------------------------------------------------------

_WATCHDOG_SECONDS = 2.0
_WORKER_PREFIX = "GHOST-RUN-RESULT:"


def _source_at_import() -> bytes:
    """The contents of this file when it was imported, or empty if unreadable."""
    try:
        return Path(__file__).read_bytes()
    except OSError:
        return b""


# The worker execs this snapshot, not the copy on disk, so overwriting
# ``network.py`` mid-session cannot disarm the guard.
_FROZEN_SOURCE = _source_at_import()

# Reads SOURCE + NUL + COMMAND on stdin and runs the analysis from SOURCE.
_WORKER_BOOTSTRAP = "\n".join((
    "import sys",
    "raw = sys.stdin.buffer.read()",
    "nul = raw.find(b'\\0')",
    "if nul < 0: raise SystemExit(2)",
    "ns = {'__name__': 'ghost_run.network', '__file__': 'frozen:network.py'}",
    "exec(compile(raw[:nul], 'frozen:network.py', 'exec'), ns)",
    "cmd = raw[nul + 1:].decode('utf-8', 'surrogatepass')",
    "hit = ns['network_text_match'](cmd) or ''",
    "sys.stdout.write(ns['_WORKER_PREFIX'] + hit.replace('\\n', ' ') + '\\n')",
))


# Resolved at import so a mid-session swap of a user-owned venv
# ``bin/python`` symlink cannot change the worker. A user-writable base
# interpreter or standard library (some uv, pyenv, or conda installs)
# can still disarm it.
_WORKER_EXECUTABLE = os.path.realpath(sys.executable)


def _worker_command() -> List[str]:
    """Argv for the analysis process: a short -c bootstrap, source on stdin."""
    return [_WORKER_EXECUTABLE, "-I", "-S", "-c", _WORKER_BOOTSTRAP]


def _run_in_worker(
    command: str,
    seconds: Optional[float] = None,
    argv: Optional[List[str]] = None,
) -> str:
    """Run the network analysis in a worker process under a wall-clock budget.

    Returns the label of the first network-looking command, ``""`` for none,
    ``"analysis-timeout"`` when the budget ran out (the worker is killed), or
    ``"guard-error"`` when the worker could not start, crashed or answered
    with anything but one result line. The default worker execs the source
    captured at import, not the file on disk.
    """
    budget = _WATCHDOG_SECONDS if seconds is None else seconds
    if argv is None:
        payload = _FROZEN_SOURCE + b"\0" + command.encode("utf-8", "surrogatepass")
        argv = _worker_command()
    else:
        payload = command.encode("utf-8", "surrogatepass")
    try:
        done = subprocess.run(
            argv,
            input=payload,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=budget,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return "analysis-timeout"
    except Exception:
        return "guard-error"
    lines = done.stdout.decode("utf-8", "replace").splitlines()
    if done.returncode != 0 or len(lines) != 1 or not lines[0].startswith(_WORKER_PREFIX):
        return "guard-error"
    return lines[0][len(_WORKER_PREFIX) :]


def _worker_main() -> int:
    command = sys.stdin.buffer.read().decode("utf-8", "surrogatepass")
    hit = network_text_match(command) or ""
    sys.stdout.write(_WORKER_PREFIX + hit.replace("\n", " ") + "\n")
    return 0


_LABEL_CHARS = 24


def _short_label(hit: str) -> str:
    """The first word of the analysis label (``curl``, ``awk``, ``ruby``), at most 24
    characters. Later words can come from the command (``ruby -r <lib>``), so they
    are dropped. A fail-closed continuation cause is kept, without the command text.
    """
    cause = ""
    if _CONTINUATION_CAUSE in hit:
        cause = _CONTINUATION_CAUSE
        hit = hit.replace(": " + _CONTINUATION_CAUSE, "").replace(_CONTINUATION_CAUSE, "").rstrip(": ")
    word = hit.split(" ", 1)[0]
    label = word if len(word) <= _LABEL_CHARS else word[:_LABEL_CHARS] + "…"
    return f"{label}; {cause}" if cause else label


def _reason_for(command: str, hit: str) -> Optional[str]:
    """Turn an analysis label into the block message (None when there is no hit)."""
    if hit == "command-too-long":
        return (
            f"ghost-run: blocked a {len(command)}-character shell command while Ghost "
            f"Mode is on (the network guard analyzes at most {_MAX_COMMAND_CHARS:,} "
            "characters; split the command or turn Ghost Mode off)"
        )
    if hit == "analysis-timeout":
        return (
            "ghost-run: blocked a shell command while Ghost Mode is on (the network "
            f"guard could not finish analyzing it within {_WATCHDOG_SECONDS:g} seconds; "
            "simplify or split the command, or turn Ghost Mode off)"
        )
    if hit == "guard-error":
        return (
            "ghost-run: blocked a shell command while Ghost Mode is on (guard-error: the "
            "network guard checks each command in a separate Python process that "
            "runs the analysis source captured at import (not the copy on disk), "
            "and that process could not start, crashed or gave no answer; Ghost Mode "
            "needs to be able to start it, so fix the Python the host runs or turn "
            "Ghost Mode off)"
        )
    if hit:
        return (
            "ghost-run: blocked network-touching shell command while Ghost Mode "
            f"is on ({_short_label(hit)}; the {len(command)}-character command is not "
            "repeated here, since it may hold a secret)"
        )
    return None


def _command_reason_in_process(command: str) -> Optional[str]:
    """The analysis alone, with no watchdog. For tests and the worker's own use."""
    if not isinstance(command, str):
        return terminal_command_reason(command)
    if not command:
        return None
    try:
        hit = network_text_match(command)
    except Exception:
        hit = "guard-error"
    return _reason_for(command, hit or "")


def network_command_reason(command: str) -> Optional[str]:
    """Return a block reason if *command* looks network-touching, else None.

    Every entry point (``hooks.py``, ``middleware.py``) calls this. The analysis
    runs in a worker process under a wall-clock budget (``_WATCHDOG_SECONDS``);
    a command that is too long, or whose analysis times out or errors, is
    blocked. Best-effort: see the module docstring. A ``None`` result does not
    mean the command cannot reach the network. A value that is not a string
    is not skipped: it goes through ``terminal_command_reason`` (an argv list
    is checked, anything else is blocked).
    """
    if not isinstance(command, str):
        return terminal_command_reason(command)
    if not command:
        return None
    if len(command) > _MAX_COMMAND_CHARS:
        return _reason_for(command, "command-too-long")
    return _reason_for(command, _run_in_worker(command))


def terminal_command_reason(command: object) -> Optional[str]:
    """Block reason for the ``command`` argument of a terminal call.

    A string is analyzed. A list or tuple of strings is an argv: it is joined
    with ``shlex.join`` and analyzed. Anything else (bytes, a number, a dict,
    ``None``) cannot be analyzed, so it is blocked rather than skipped.
    """
    if isinstance(command, str):
        return network_command_reason(command)
    if isinstance(command, (list, tuple)) and all(isinstance(a, str) for a in command):
        return network_command_reason(shlex.join(command))
    return (
        "ghost-run: blocked a terminal command that is not text "
        f"(got {type(command).__name__}) while Ghost Mode is on"
    )


if __name__ == "__main__":
    if sys.argv[1:] == ["--worker"]:
        raise SystemExit(_worker_main())
    raise SystemExit("usage: network.py --worker (reads one shell command on stdin)")
