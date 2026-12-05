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
        "busybox", "parallel", "su", "script", "strace", "chroot",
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
}
# -c on su/script is a command *string*, scanned like env -S.
_WRAPPER_COMMAND_OPTS = {
    "su": frozenset({"-c", "--command"}),
    "script": frozenset({"-c", "--command"}),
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
    r"xmlhttprequest|\bfetch\s*\(|require\(['\"](?:node:)?(?:https?|net|tls|dgram|dns)['\"]\)|"
    r"import\(\s*['\"](?:node:)?(?:https?|net|tls|dgram|dns)['\"]|"
    r"from\s+['\"](?:node:)?(?:https?|net|tls|dgram|dns)['\"]|net/http|net::http|lwp|"
    r"io::socket|open-uri|open_uri|uri\.open|net/(?:http|https|ftp|smtp|imap|pop|telnet)|\bnet::|http::tiny|www::|mojo::useragent|file_get_contents\s*\(\s*['\"]https?|curl_init|fsockopen|"
    r"invoke-webrequest|invoke-restmethod|webclient)"
)
# Inline interpreter code that spawns a network tool, or opens a connection.
# Two independent searches: a spawn API anywhere in the snippet, and a
# network tool name anywhere in the same snippet. There is no distance window.
_SPAWN_CALL = re.compile(
    r"(?i)(?:os\.(?:system|popen|execv[pe]?|posix_spawn|spawn[a-z]*)|subprocess\.\w+|child_process\b|"
    r"pty\.spawn|asyncio\.create_subprocess_\w+)"
)
_PYTHON_SPAWN = re.compile(
    r"(?i)(?:os\.(?:system|popen|execv[pe]?|posix_spawn|spawn[a-z]*)|subprocess\.\w+|"
    r"pty\.spawn|ctypes\b|asyncio\.create_subprocess_\w+|\bsystem\b|\bpopen\b|\bPopen\b|"
    r"\bposix_spawn\b)"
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


def _split_pipelines(command: str) -> List[List[str]]:
    """Split *command* into pipelines (stages joined only by ``|``)."""
    command = command.replace("\\\n", " ")
    pipelines: List[List[str]] = []
    pipeline: List[str] = []
    buf: List[str] = []
    quote = ""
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
        elif c == "|" and (i + 1 >= n or command[i + 1] != "|"):
            flush_stage()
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
    return candidates, extras, capped


def _is_bare_shell(args: List[str]) -> bool:
    """True when a shell reads its script from stdin (no ``-c``, no script file).

    Value-taking flags (``-o pipefail``, ``-euo pipefail``, ``--rcfile``) are
    skipped the same way as in ``_check_shell``. ``-s`` means stdin even when
    positional words follow (``bash -s -- a b``). A cluster that cannot be
    classified fails closed (treated as bare) so the piped text is scanned.
    """
    i = 0
    n = len(args)
    saw_s = False
    while i < n:
        tok = args[i]
        if tok == "--":
            return saw_s or i + 1 >= n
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
        return saw_s
    return True


def _stage_is_bare_shell(toks: List[str], depth: int, budget: List[int]) -> bool:
    """True when this pipeline stage is a shell (possibly behind wrappers) reading stdin."""
    if not toks or depth > _MAX_DEPTH:
        return bool(toks)
    program = _program_name(toks[0])
    if program in _SHELLS:
        return _is_bare_shell(toks[1:])
    if program not in _WRAPPERS:
        return False
    candidates, _extras, capped = _wrapper_targets(program, toks[1:], budget)
    if capped:
        return True
    for cand in candidates:
        if _stage_is_bare_shell(cand, depth + 1, budget):
            return True
    return False


def _echo_script_args(program: str, args: List[str]) -> List[str]:
    if program == "echo":
        while args and args[0].startswith("-") and args[0] != "-" and all(
            ch in "neE" for ch in args[0][1:]
        ):
            args = args[1:]
    elif program == "printf" and args and args[0] == "--":
        args = args[1:]
    return args


def _check_pipe_to_shell(
    pipeline: List[str], full: str, depth: int, budget: List[int]
) -> Optional[str]:
    """``echo curl x | sh``: treat echo/printf operands as a script for a bare shell."""
    shell_at = None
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
    if shell_at is None or shell_at == 0:
        return None
    for segment in pipeline[:shell_at]:
        toks = _tokens(segment)
        if not toks:
            continue
        prog = _program_name(toks[0])
        if prog not in {"echo", "printf"}:
            continue
        pieces = _echo_script_args(prog, toks[1:])
        if not pieces:
            continue
        hit = network_text_match(" ".join(pieces), depth + 1, budget)
        if hit:
            return hit
        for piece in pieces:
            hit = network_text_match(piece, depth + 1, budget)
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
        return _check_shell(args, depth, budget)

    if program == "find":
        return _check_find_exec(args, full, depth, budget)

    base = re.sub(r"[0-9.]+$", "", program) if program.startswith("pip") else program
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

    if program in {"awk", "gawk", "mawk", "nawk"}:
        return _check_awk(args)

    if _INTERPRETER.match(program):
        return _check_interpreter(program, args, full)
    return None


_PERL_MODULE_FLAG = re.compile(r"^-[Mm](.+)$")
_RUBY_REQUIRE_FLAG = re.compile(r"^-r(.+)$")


_RUBY_PHP_SPAWN = re.compile(
    r"(?i)(?:\bsystem\b|\bexec\b|\bshell_exec\b|\bpassthru\b|"
    r"\bpopen\b|\bproc_open\b|\bspawn\b|\bIO\.popen\b|\bOpen3\b|%x[({[])"
)
_LUA_SPAWN = re.compile(r"(?i)(?:os\.execute|io\.popen)")
_AWK_SPAWN = re.compile(r"(?i)(?:\bsystem\b|\bpopen\b)")


def _code_looks_like_network(code: str, program: str = "") -> bool:
    if _NETWORK_CODE.search(code) or _ASYNCIO_CONNECT.search(code):
        return True
    if _SPAWN_CALL.search(code) and _SPAWN_TOOL.search(code):
        return True
    if program.startswith(("python", "pypy")) and _PYTHON_SPAWN.search(code) and _SPAWN_TOOL.search(code):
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
    return False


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


def _check_awk(args: List[str]) -> Optional[str]:
    """Scan an awk script for system/popen to a network tool."""
    i = 0
    n = len(args)
    scripts: List[str] = []
    while i < n:
        tok = args[i]
        if tok in {"-e", "-E", "--source", "--exec"} and i + 1 < n:
            scripts.append(args[i + 1])
            i += 2
            continue
        if tok.startswith("--source=") or tok.startswith("--exec="):
            scripts.append(tok.split("=", 1)[1])
            i += 1
            continue
        if tok in {"-f", "--file"}:
            i += 2
            continue
        if tok.startswith("-") and tok not in ("-", "--"):
            i += 1
            continue
        if tok == "--":
            i += 1
            if i < n:
                scripts.append(args[i])
            break
        scripts.append(tok)
        break
    for script in scripts:
        if _AWK_SPAWN.search(script) and _SPAWN_TOOL.search(script):
            return "awk"
    return None


def _bundled_inline_code(tok: str, rest: List[str]) -> Optional[str]:

    """Return inline code after a clustered eval flag such as ``-le`` or ``-pe``.

    The first ``e`` or ``E`` in a short cluster starts the code: the rest of
    the cluster, if any, plus the remaining arguments. Exact flags such as
    ``-e`` are handled separately.
    """
    if not tok.startswith("-") or tok.startswith("--") or tok in _INLINE_FLAGS or len(tok) < 3:
        return None
    chars = tok[1:]
    for k, ch in enumerate(chars):
        if ch in "eE":
            attached = chars[k + 1 :]
            pieces = ([attached] if attached else []) + rest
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
            return f"{program} -c" if _code_looks_like_network(code, program) else None
    if program == "deno" and args[:1] == ["eval"]:
        code = " ".join(args[1:])
        return program if _code_looks_like_network(code, program) else None
    if program == "perl":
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
            return f"{program} {tok}" if _code_looks_like_network(code, program) else None
        bundled = _bundled_inline_code(tok, args[idx + 1 :])
        if bundled is not None:
            return f"{program} {tok}" if _code_looks_like_network(bundled, program) else None
    positional = [
        t for t in args
        if (not t.startswith("-") or t == "-") and not re.match(r"^[0-9]*[<>]", t)
    ]
    if not positional or positional == ["-"]:
        # Code arrives on stdin (pipe or heredoc): look at the whole command.
        if _code_looks_like_network(full, program):
            return f"{program} (stdin)"
    return None


def network_text_match(
    command: str, depth: int = 0, _budget: Optional[List[int]] = None
) -> Optional[str]:
    """Return a label for the first network-looking simple command, else None."""
    if not command or not isinstance(command, str):
        return None
    if depth > _MAX_DEPTH:
        return "wrapper-parse-limit"
    if _budget is None:
        _budget = [0]
    if _DEV_NET.search(command):
        return "/dev/tcp"
    # Command substitution and process substitution run even inside "...".
    # The text after the earliest marker also contains every later marker, so
    # one extra pass is enough (and keeps the cost linear on hostile input).
    first = _COMMAND_SUBST.search(command)
    if first:
        hit = _scan_pipelines(command[first.end() :], command, depth, _budget)
        if hit:
            return hit
    return _scan_pipelines(command, command, depth, _budget)


def _scan_pipelines(
    text: str, full: str, depth: int, budget: List[int]
) -> Optional[str]:
    for pipeline in _split_pipelines(text):
        for segment in pipeline:
            hit = _check_tokens(_tokens(segment), full, depth, budget)
            if hit:
                return hit
        hit = _check_pipe_to_shell(pipeline, full, depth, budget)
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


def network_command_reason(command: str) -> Optional[str]:
    """Return a block reason if *command* looks network-touching, else None.

    Best-effort: see the module docstring. A ``None`` result does not mean the
    command cannot reach the network.
    """
    if not command or not isinstance(command, str):
        return None
    try:
        hit = network_text_match(command)
    except Exception:
        hit = "guard-error"
    if hit:
        return (
            "ghost-run: blocked network-touching shell command while Ghost Mode "
            f"is on ({hit}): {command!r}"
        )
    return None
