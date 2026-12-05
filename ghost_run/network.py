"""Detect network-touching tools and shell commands during Ghost Mode.

This is a best-effort guard. It is not a sandbox and it is not network
isolation: tool names and shell command text are matched against denylists,
so a script, a variable, an alias or a compiled program can still reach the
network. For real isolation use the host's sandbox (Claude Code or Cursor
sandboxing, a container or a VM).
"""

from __future__ import annotations

import functools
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
}
# ``taskset MASK cmd`` and ``chrt PRIORITY cmd`` take a leading operand that is
# not the command, so the guard tries both readings.
_WRAPPER_SKIP_POSITIONAL = frozenset({"taskset", "chrt"})
# -c on su/script is a command *string*, scanned like env -S.
_WRAPPER_COMMAND_OPTS = {
    "su": frozenset({"-c", "--command"}),
    "script": frozenset({"-c", "--command"}),
    "runuser": frozenset({"-c", "--command"}),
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
    r"^(?:python[-0-9.]*[dtm]{0,2}|pypy[-0-9.]*|node[0-9.]*|nodejs[0-9.]*|deno|bun|"
    r"j?ruby[-0-9.]*|perl[-0-9.]*|php[-0-9.]*|lua[-0-9.]*|luajit[-0-9.]*|rscript|pwsh|powershell)$"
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
    r"invoke-webrequest|invoke-restmethod|webclient)"
)
# Inline interpreter code that spawns a network tool, or opens a connection.
# Two independent searches: a spawn API anywhere in the snippet, and a
# network tool name anywhere in the same snippet. There is no distance window.
#
# _SPAWN_CALL is for node and bun. Python has its own set below, with one
# alternative per API so that no token is covered twice.
_SPAWN_CALL = re.compile(r"(?i)(?:child_process\b|Bun\.spawn(?:Sync)?\b)")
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
    r"\(\s*['\"`]pty['\"`]\s*,?\s*\)\s*\.\s*spawn"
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


_BLANKS = re.compile(r"[ \t\r\n]+")
_SHLEX_SPECIAL = re.compile(r"['\"\\#]")


@functools.lru_cache(maxsize=8)
def _tokens_cached(segment: str) -> tuple:
    # shlex is slow on a long segment (about 5 s for 500 KB). Without a quote,
    # backslash or comment character it only splits on blanks, so do that.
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


_OUT_REDIRECT = re.compile(r"^[0-9&]*>>?(.*)$")


def _strip_output_redirects(args: List[str]) -> List[str]:
    """Drop ``2>``, ``>file`` and ``> file`` from a shell's arguments.

    ``echo curl | bash 2>&1`` still reads its script from stdin, so a
    redirect must not look like a script path.
    """
    kept: List[str] = []
    skip = False
    for tok in args:
        if skip:
            skip = False
            continue
        redirect = _OUT_REDIRECT.match(tok)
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
    args = _strip_output_redirects(args)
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
    if program not in _WRAPPERS:
        return False
    candidates, extras, capped = _wrapper_targets(program, toks[1:], budget)
    if capped:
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
        if toks and _AWK_PROGRAM.match(_program_name(toks[0])) and _awk_parse(toks[1:])[2]:
            # ``echo 'BEGIN{...}' | awk -f -``: awk reads its program from stdin.
            shell_at = idx
            awk_stdin = True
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
        if awk_stdin:
            if any(_check_awk([], [text]) for text in [" ".join(pieces)] + pieces):
                return "awk"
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


# ``-o FILE`` is handled with the other shells' value flags in _check_shell.
_FISH_VALUE_LETTERS = "CdDf"
_FISH_VALUE_LONG = frozenset({"--debug", "--debug-output", "--debug-stack-frames", "--features"})


def _fish_init_commands(args: List[str]) -> tuple:
    """Split fish's ``-C`` / ``--init-command`` values out of *args*.

    Other fish flags that take a value (``-d CATEGORIES``,
    ``-D N``, ``-f FEATURES`` and their long forms (``-o`` is left to the shared shell walk)) are dropped with their
    value, so that value is not mistaken for a script path. A short cluster
    such as ``-iC`` or ``-iCcmd`` is split at its first value letter.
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
            if tok[k] == "C" and value:
                inits.append(value)
            if k > 1:
                rest.append(tok[:k])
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

    if _AWK_PROGRAM.match(program):
        return _check_awk(args)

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
        end = code.find(")", pos)
        end = end if end >= 0 else len(code)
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


def _code_looks_like_network(code: str, program: str = "") -> bool:
    if _NETWORK_CODE.search(code) or _ASYNCIO_CONNECT.search(code):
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
    if program == "rscript" and _R_SPAWN.search(code):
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


_AWK_SHORT_VALUE = frozenset("vFfWilEe")
_AWK_LONG_VALUE = frozenset({
    "--assign", "--field-separator", "--file", "--include", "--load",
    "--source", "--exec",
})
# Awk programs, read in one linear pass over the string literals.
#   print | "curl x"            "curl x" | getline        print |& "/inet/tcp/0/h/80"
#   cmd = "curl x"; cmd | getline        print | cmd
#   -v cmd=curl ... print | cmd         print | "sh"   (with a tool named in the program)
_AWK_STRING = re.compile(r'"[^"\\\n]*(?:\\.[^"\\\n]*)*"')
_AWK_GETLINE = re.compile(r"\s*\|&?\s*getline\b")
_STDIN_PATHS = frozenset({"/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"})
_AWK_PROGRAM = re.compile(r"^(?:[gmn]?awk|original-awk)(?:-[0-9.]+)?$")


def _awk_pipe_before(script: str, pos: int) -> bool:
    """True when the previous non-blank text before *pos* is ``|`` or ``|&``."""
    j = pos - 1
    while j >= 0 and script[j] in " \t\r\n":
        j -= 1
    if j >= 0 and script[j] == "&":
        j -= 1
    return j >= 0 and script[j] == "|" and not (j > 0 and script[j - 1] == "|")


def _awk_assigned_name(script: str, pos: int) -> str:
    """Name in ``name = <pos>`` (not ``==``, ``!=``, ``<=``, ``>=``), else ''."""
    j = pos - 1
    while j >= 0 and script[j] in " \t\r\n":
        j -= 1
    if j < 0 or script[j] != "=" or (j > 0 and script[j - 1] in "=!<>"):
        return ""
    j -= 1
    while j >= 0 and script[j] in " \t\r\n":
        j -= 1
    end = j + 1
    while j >= 0 and (script[j].isalnum() or script[j] == "_"):
        j -= 1
    return script[j + 1 : end]


def _awk_network_pipe(script: str, cmd_vars: set) -> bool:
    tool_anywhere = bool(_SPAWN_TOOL.search(script)) or "/inet/" in script
    if not tool_anywhere and not cmd_vars:
        return False
    cmd_vars = set(cmd_vars)
    for lit in _AWK_STRING.finditer(script):
        body = lit.group()
        tool_in = bool(_SPAWN_TOOL.search(body)) or "/inet/" in body
        if tool_in:
            name = _awk_assigned_name(script, lit.start())
            if name:
                cmd_vars.add(name)
        if not (_awk_pipe_before(script, lit.start()) or _AWK_GETLINE.match(script, lit.end())):
            continue
        if tool_in:
            return True
        words = body.strip('"').split()
        if tool_anywhere and words and _program_name(words[0]) in _SHELLS:
            return True
    if cmd_vars:
        for word in _WORD.finditer(script):
            if word.group() in cmd_vars and (
                _awk_pipe_before(script, word.start())
                or _AWK_GETLINE.match(script, word.end())
            ):
                return True
    return False


def _awk_parse(args: List[str]) -> tuple:
    """Split awk arguments into program texts, ``-v`` assignments, stdin-program flag."""
    i = 0
    n = len(args)
    scripts: List[str] = []
    assigns: List[str] = []
    stdin_program = False
    while i < n:
        tok = args[i]
        if tok == "--":
            i += 1
            if i < n:
                scripts.append(args[i])
            break
        if tok.startswith("--"):
            name, sep, value = tok.partition("=")
            if name in _AWK_LONG_VALUE:
                if not sep and i + 1 < n:
                    value = args[i + 1]
                    i += 1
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
        scripts.append(tok)
        break
    return scripts, assigns, stdin_program


def _check_awk(args: List[str], extra_scripts: Optional[List[str]] = None) -> Optional[str]:
    """Scan an awk program for a spawn of a network tool.

    Flags that take a value (``-v a=1``, ``-F :``, ``-f prog``, ``-i inplace``,
    ``-W posix``, ``-e TEXT``, the long forms, and the attached forms ``-va=1``
    and ``-F:``) are consumed so their value is not read as the program. A
    ``-v`` value that names a tool counts too, because the program may run it
    (``-v c=curl 'BEGIN{system(c)}'``, ``-v c=curl '...print | c'``).
    *extra_scripts* are program texts that arrive on stdin (``-f -``).
    """
    scripts, assigns, _ = _awk_parse(args)
    scripts = scripts + list(extra_scripts or [])
    cmd_vars = set()
    for value in assigns:
        name, sep, text = value.partition("=")
        if sep and (_SPAWN_TOOL.search(text) or "/inet/" in text):
            cmd_vars.add(name)
    for script in scripts:
        if _awk_network_pipe(script, cmd_vars):
            return "awk"
        if _AWK_SPAWN.search(script) and (
            _SPAWN_TOOL.search(script) or any(_SPAWN_TOOL.search(v) for v in assigns)
        ):
            return "awk"
    return None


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
            return f"{program} -c" if _code_looks_like_network(code, program) else None
    if program == "deno" and args[:1] == ["eval"]:
        code = " ".join(args[1:])
        return program if _code_looks_like_network(code, program) else None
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
            return f"{program} {tok}" if _code_looks_like_network(code, program) else None
        bundled = _bundled_inline_code(tok, args, idx + 1, program)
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
