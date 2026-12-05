"""Detect network-touching tools and shell commands during Ghost Mode.

This is a best-effort guard. It is not a sandbox and it is not network
isolation: tool names and shell command text are matched against denylists,
so a script, a variable, an alias or a compiled program can still reach the
network. For real isolation use the host's sandbox (Claude Code or Cursor
sandboxing, a container or a VM).
"""

from __future__ import annotations

import re
import shlex
from typing import FrozenSet, List, Optional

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
# does not undo shell expansion or encoding either: ``curl${IFS}x``, brace
# expansion (``{curl,x}``), ANSI-C quoting (``$'\\x63url'``), globs
# (``/usr/bin/cu?l``) and ``base64 -d | sh`` all get past it. Use a real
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
        "gh", "aws", "gcloud", "az", "npx", "uvx", "pipx",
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
}
_SHELLS: FrozenSet[str] = frozenset({"sh", "bash", "zsh", "dash", "ksh", "fish", "ash"})
_KEYWORDS: FrozenSet[str] = frozenset(
    {"if", "then", "else", "elif", "while", "until", "do", "!", "{", "}", "fi", "done"}
)

# Interpreters: block inline code (``-c`` / ``-e``) or stdin code that looks
# like it uses the network, and a few network ``-m`` modules.
_INTERPRETER = re.compile(
    r"^(?:python[0-9.]*|pypy[0-9.]*|node|nodejs|deno|bun|ruby|perl|php|lua|"
    r"rscript|pwsh|powershell)$"
)
_INLINE_FLAGS = {"-c", "-e", "-E", "-r", "-p", "--eval", "--print", "-command", "-Command"}
_NETWORK_PY_MODULES = (
    "http.server", "http.client", "urllib", "smtplib", "ftplib", "telnetlib",
    "imaplib", "poplib", "socketserver", "xmlrpc", "ensurepip", "webbrowser",
)
_NETWORK_CODE = re.compile(
    r"(?i)(urllib|urlopen|requests\b|httpx|aiohttp|http\.client|http\.server|"
    r"socket|smtplib|ftplib|telnetlib|imaplib|poplib|paramiko|websocket|"
    r"xmlhttprequest|\bfetch\s*\(|require\(['\"](?:node:)?(?:https?|net|tls|dgram)['\"]\)|"
    r"from\s+['\"](?:node:)?(?:https?|net|tls|dgram)['\"]|net/http|net::http|lwp|"
    r"io::socket|open-uri|open_uri|uri\.open|net/(?:http|https|ftp|smtp|imap|pop|telnet)|\bnet::|http::tiny|www::|mojo::useragent|file_get_contents\s*\(\s*['\"]https?|curl_init|fsockopen|"
    r"invoke-webrequest|invoke-restmethod|webclient)"
)
_DEV_NET = re.compile(r"/dev/(?:tcp|udp)/")
_COMMAND_SUBST = re.compile(r"\$\(|`|[<>]\(")
_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_MAX_DEPTH = 6


def _split_segments(command: str) -> List[str]:
    """Split *command* into simple-command strings on unquoted separators."""
    command = command.replace("\\\n", " ")
    segments: List[str] = []
    buf: List[str] = []
    quote = ""
    i, n = 0, len(command)

    def flush() -> None:
        text = "".join(buf).strip()
        if text:
            segments.append(text)
        buf.clear()

    while i < n:
        c = command[i]
        if quote == "'":
            buf.append(c)
            if c == "'":
                quote = ""
        elif quote == '"':
            buf.append(c)
            if c == "\\" and i + 1 < n:
                i += 1
                buf.append(command[i])
            elif c == '"':
                quote = ""
        elif c == "\\" and i + 1 < n:
            buf.append(c)
            i += 1
            buf.append(command[i])
        elif c in "'\"":
            quote = c
            buf.append(c)
        elif c in ";&|\n()`":
            flush()
        else:
            buf.append(c)
        i += 1
    flush()
    return segments


def _tokens(segment: str) -> List[str]:
    try:
        return shlex.split(segment, comments=True, posix=True)
    except ValueError:
        # Unbalanced quote: fall back to a plain split so we still look.
        return segment.replace("'", " ").replace('"', " ").split()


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


_MAX_WRAPPER_STATES = 32


def _wrapper_targets(wrapper: str, args: List[str]):
    """Return ``(candidate commands, extra command strings)`` for a wrapper.

    Each candidate is the wrapped command with the wrapper's own options and
    operands removed. A long option the table does not know (``sudo --user bob
    curl x``) may or may not take a separate value, so the guard fails closed:
    it tries both readings and blocks if either one is a network command.
    ``env -S STRING`` / ``--split-string`` hands a whole command line to env,
    so that string is returned in the extras and scanned as a command.
    """
    value_opts = _WRAPPER_VALUE_OPTS.get(wrapper, set())
    candidates: List[List[str]] = []
    extras: List[str] = []
    work = [0]
    seen = set()
    while work and len(seen) < _MAX_WRAPPER_STATES:
        i = work.pop()
        if i in seen:
            continue
        seen.add(i)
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
            elif tok in value_opts:
                i += 2
            elif tok.startswith("--") and tok != "--":
                if "=" not in tok:
                    # Unknown long option: it may take the next token as its value.
                    work.append(i + 2)
                i += 1
            elif tok.startswith("-") and tok != "--":
                i += 1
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
        candidates.append(args[i:])
    return candidates, extras


def _check_tokens(tokens: List[str], full: str, depth: int) -> Optional[str]:
    """Return the matched program/pattern name when *tokens* is a network command."""
    if depth > _MAX_DEPTH:
        return None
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
        candidates, extras = _wrapper_targets(program, args)
        for extra in extras:
            hit = network_text_match(extra, depth + 1)
            if hit:
                return hit
        for cand in candidates:
            hit = _check_tokens(cand, full, depth + 1)
            if hit:
                return hit
        return None

    if program == "eval":
        return network_text_match(" ".join(args), depth + 1)

    if program in _SHELLS:
        for idx, tok in enumerate(args):
            if tok.startswith("-") and not tok.startswith("--") and "c" in tok[1:]:
                if idx + 1 < len(args):
                    return network_text_match(args[idx + 1], depth + 1)
                break
        return None

    base = re.sub(r"[0-9.]+$", "", program) if program.startswith("pip") else program
    if base in _NETWORK_SUBCOMMANDS:
        sub = _subcommand(base, args)
        if sub not in _NETWORK_SUBCOMMANDS[base]:
            return None
        nested = _NESTED.get((base, sub))
        if nested is not None:
            rest = args[args.index(sub) + 1 :] if sub in args else []
            inner = _subcommand(base, rest)
            return f"{base} {sub} {inner}" if inner in nested else None
        return f"{base} {sub}"

    if _INTERPRETER.match(program):
        return _check_interpreter(program, args, full)
    return None


_PERL_MODULE_FLAG = re.compile(r"^-[Mm](.+)$")
_RUBY_REQUIRE_FLAG = re.compile(r"^-r(.+)$")


def _check_interpreter(program: str, args: List[str], full: str) -> Optional[str]:
    is_python = program.startswith(("python", "pypy"))
    # python runs the first of -c / -m and hands the rest to it, so a -m that
    # comes after -c is only an argument of the inline code.
    for idx, tok in enumerate(args):
        if is_python and (tok == "-m" or (tok.startswith("-m") and len(tok) > 2 and tok[2] != "-")):
            if tok == "-m":
                if idx + 1 >= len(args):
                    return None
                module, rest = args[idx + 1].lower(), args[idx + 2 :]
            else:
                module, rest = tok[2:].lower(), args[idx + 1 :]
            if module.split(".")[0] == "pip":
                if _subcommand("pip", rest) in _NETWORK_SUBCOMMANDS["pip"]:
                    return "pip install"
                return None
            if any(module == m or module.startswith(m + ".") for m in _NETWORK_PY_MODULES):
                return f"{program} -m {module}"
            return None
        if tok in _INLINE_FLAGS:
            break
    if program == "deno" and args[:1] == ["eval"]:
        code = " ".join(args[1:])
        return program if _NETWORK_CODE.search(code) else None
    if program == "perl":
        for tok in args:
            m = _PERL_MODULE_FLAG.match(tok)
            if m and _NETWORK_CODE.search(m.group(1)):
                return f"perl {tok}"
    if program == "ruby":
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
            return f"{program} {tok}" if _NETWORK_CODE.search(code) else None
    positional = [
        t for t in args
        if (not t.startswith("-") or t == "-") and not re.match(r"^[0-9]*[<>]", t)
    ]
    if not positional or positional == ["-"]:
        # Code arrives on stdin (pipe or heredoc): look at the whole command.
        if _NETWORK_CODE.search(full):
            return f"{program} (stdin)"
    return None


def network_text_match(command: str, depth: int = 0) -> Optional[str]:
    """Return a label for the first network-looking simple command, else None."""
    if depth > _MAX_DEPTH or not command or not isinstance(command, str):
        return None
    if _DEV_NET.search(command):
        return "/dev/tcp"
    # Command substitution and process substitution run even inside "...".
    # The text after the earliest marker also contains every later marker, so
    # one extra pass is enough (and keeps the cost linear on hostile input).
    first = _COMMAND_SUBST.search(command)
    if first:
        for segment in _split_segments(command[first.end() :]):
            hit = _check_tokens(_tokens(segment), command, depth)
            if hit:
                return hit
    for segment in _split_segments(command):
        hit = _check_tokens(_tokens(segment), command, depth)
        if hit:
            return hit
    return None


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
    if not tool_name:
        return False
    if tool_name in NETWORK_TOOLS:
        return True
    # MCP tools that look like web/browser/http.
    lower = tool_name.lower()
    if lower.startswith("mcp__") and any(
        tok in lower for tok in ("web", "http", "browser", "fetch", "search")
    ):
        return True
    return False


def network_command_reason(command: str) -> Optional[str]:
    """Return a block reason if *command* looks network-touching, else None.

    Best-effort: see the module docstring. A ``None`` result does not mean the
    command cannot reach the network.
    """
    if not command or not isinstance(command, str):
        return None
    hit = network_text_match(command)
    if hit:
        return (
            "ghost-run: blocked network-touching shell command while Ghost Mode "
            f"is on ({hit}): {command!r}"
        )
    return None
