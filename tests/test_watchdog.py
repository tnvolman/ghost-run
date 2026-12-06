"""The network guard runs in a worker process under a wall-clock budget.

A runaway analysis must BLOCK the command, never hang the caller and never
answer "allow". Slow analyzers are injected as worker commands, so the tests
exercise the real subprocess, timeout and kill path.
"""
from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import pytest

from ghost_run import network
from ghost_run.commands import turn_on
from ghost_run.hooks import on_pre_tool_call
from ghost_run.middleware import on_tool_request

SLEEPER = [sys.executable, "-I", "-S", "-c", "import time; time.sleep(60)"]
# Python's ``re`` holds the GIL, so a thread could never abandon this search.
REGEX_BOMB = [
    sys.executable, "-I", "-c",
    "import re; re.match(r'(a*)*b', 'a' * 60)",
]


@pytest.fixture
def slow_guard(monkeypatch):
    def install(argv, seconds=0.5):
        monkeypatch.setattr(network, "_worker_command", lambda: argv)
        monkeypatch.setattr(network, "_WATCHDOG_SECONDS", seconds)
    return install


def test_real_worker_allows_and_blocks_like_the_in_process_check():
    assert network.network_command_reason("ls -la") is None
    assert "curl" in network.network_command_reason("curl https://example.com")
    assert "(awk;" in network.network_command_reason("awk 'BEGIN{system(\"curl x\")}'")


@pytest.mark.parametrize("argv", [SLEEPER, REGEX_BOMB], ids=["sleeping", "regex-bomb"])
def test_a_runaway_analyzer_blocks_and_returns_within_the_budget(slow_guard, argv):
    slow_guard(argv, seconds=0.5)
    start = time.monotonic()
    reason = network.network_command_reason("echo harmless")
    elapsed = time.monotonic() - start
    assert reason and "could not finish analyzing" in reason
    assert "0.5 seconds" in reason
    assert "echo harmless" not in reason
    assert elapsed < 3


def test_the_timed_out_worker_is_killed(slow_guard, tmp_path):
    pidfile = tmp_path / "pid"
    slow_guard(
        [sys.executable, "-I", "-S", "-c",
         f"import os, time; open({str(pidfile)!r}, 'w').write(str(os.getpid())); time.sleep(60)"],
        seconds=1.0,
    )
    assert network.network_command_reason("echo hi")
    pid = int(pidfile.read_text())
    for _ in range(50):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.05)
    else:
        pytest.fail("worker still running after the watchdog fired")


@pytest.mark.parametrize(
    "argv",
    [
        [sys.executable, "-I", "-S", "-c", "import sys; sys.exit(3)"],
        [sys.executable, "-I", "-S", "-c", "print('allow')"],
        [sys.executable, "-I", "-S", "-c", "print('GHOST-RUN-RESULT:')\nprint('GHOST-RUN-RESULT:')"],
        [sys.executable, "-I", "-S", "-c", "raise RuntimeError"],
        ["/nonexistent/python-for-ghost-run"],
    ],
    ids=["nonzero-exit", "no-result-line", "two-result-lines", "crash", "cannot-start"],
)
def test_a_crash_garbage_or_missing_worker_blocks(slow_guard, argv):
    slow_guard(argv)
    reason = network.network_command_reason("echo hi")
    assert reason and "guard-error" in reason


@pytest.mark.parametrize("bad", [None, 7, b"curl x", {"c": "curl x"}, ["curl", 1]])
def test_the_public_check_blocks_a_value_that_is_not_text(bad):
    reason = network.network_command_reason(bad)
    assert reason and "not text" in reason


def test_the_public_check_reads_an_argv_list():
    assert network.network_command_reason(["curl", "x"]) is not None
    assert network.network_command_reason(["ls", "-la"]) is None


def test_a_host_that_cannot_start_the_worker_blocks_every_command_and_says_why(
    demo_project, monkeypatch
):
    # A packaged build whose resolved interpreter is not a usable Python fails closed.
    # The worker path is captured at import as ``_WORKER_EXECUTABLE``.
    monkeypatch.setattr(network, "_WORKER_EXECUTABLE", "")
    monkeypatch.setattr(network.sys, "executable", "")
    monkeypatch.setattr(network, "_WATCHDOG_SECONDS", 0.5)
    turn_on(demo_project)
    for command in ("echo SECRET-ARG", "ls -la"):
        blocked = on_pre_tool_call(tool_name="terminal", args={"command": command})
        assert blocked and blocked["action"] == "block"
        message = blocked["message"]
        assert "guard-error" in message and "captured at import" in message and "turn Ghost Mode off" in message
        assert "SECRET-ARG" not in message


def test_the_ordinary_block_message_does_not_repeat_the_command():
    secret = "ghp_" + "S3CR3T" * 8
    for command in (
        f"curl -H 'Authorization: token {secret}' https://x",
        f"TOKEN={secret} wget https://x",
        f"perl -M{secret} -e 1 ; curl x",
        f"ruby -r{secret}net/http -e 1",
    ):
        reason = network.network_command_reason(command)
        assert reason and "blocked network-touching shell command" in reason, command
        assert secret not in reason and "S3CR3T" not in reason, reason
        assert f"{len(command)}-character" in reason


def test_a_worker_that_crashes_after_answering_blocks(slow_guard):
    slow_guard([sys.executable, "-I", "-S", "-c", "print('GHOST-RUN-RESULT:'); raise SystemExit(3)"])
    reason = network.network_command_reason("echo hi")
    assert reason and "guard-error" in reason


def test_a_worker_that_says_allow_is_allowed(slow_guard):
    slow_guard([sys.executable, "-I", "-S", "-c", "print('GHOST-RUN-RESULT:')"])
    assert network.network_command_reason("echo hi") is None


def test_the_cap_blocks_without_starting_a_worker_and_does_not_echo(slow_guard):
    slow_guard(["/nonexistent/should-not-run"])
    command = "echo SECRET-TOKEN-" + "x" * network._MAX_COMMAND_CHARS
    reason = network.network_command_reason(command)
    assert reason and "131,072 characters" in reason
    assert "SECRET-TOKEN" not in reason and "guard-error" not in reason


def test_the_hook_blocks_when_analysis_runs_out_of_time(demo_project, slow_guard):
    turn_on(demo_project)
    slow_guard(SLEEPER, seconds=0.5)
    start = time.monotonic()
    blocked = on_pre_tool_call(tool_name="terminal", args={"command": "echo hi"})
    assert time.monotonic() - start < 3
    assert blocked and blocked["action"] == "block"
    assert "could not finish analyzing" in blocked["message"]


def test_the_middleware_blocks_when_analysis_runs_out_of_time(demo_project, slow_guard):
    turn_on(demo_project)
    slow_guard(SLEEPER, seconds=0.5)
    start = time.monotonic()
    result = on_tool_request(
        tool_name="terminal", args={"command": "echo hi"}, tool_call_id="slow"
    )
    assert time.monotonic() - start < 3
    assert result is None  # middleware cannot block; it queues the block
    # The hook pops the block the middleware queued; it does not need the worker.
    slow_guard(["/nonexistent/should-not-run"])
    blocked = on_pre_tool_call(
        tool_name="terminal", args={"command": "echo hi"}, tool_call_id="slow"
    )
    assert blocked and "could not finish analyzing" in blocked["message"]


def test_the_budget_is_two_seconds_and_the_worker_runs_frozen_source():
    assert network._WATCHDOG_SECONDS == 2.0
    argv = network._worker_command()
    assert argv[:4] == [os.path.realpath(sys.executable), "-I", "-S", "-c"]
    assert network._WORKER_EXECUTABLE == os.path.realpath(sys.executable)
    assert "frozen:network.py" in argv[4] and "network_text_match" in argv[4]
    assert b"def network_text_match" in network._FROZEN_SOURCE


def test_an_empty_frozen_source_blocks_as_a_guard_error(monkeypatch):
    """N66: an empty or unreadable snapshot must fail closed, not skip the guard."""
    monkeypatch.setattr(network, "_FROZEN_SOURCE", b"")
    reason = network.network_command_reason("echo ok")
    assert reason is not None and "guard-error" in reason


@pytest.mark.parametrize("bad", [b"curl x", 7, None, {"c": "curl x"}, ["curl", 1]])
def test_the_hook_blocks_a_terminal_command_that_is_not_text(demo_project, bad):
    turn_on(demo_project)
    blocked = on_pre_tool_call(tool_name="terminal", args={"command": bad})
    assert blocked and blocked["action"] == "block"
    assert "not text" in blocked["message"]


def test_the_hook_checks_an_argv_list_and_blocks_a_terminal_call_without_args(demo_project):
    turn_on(demo_project)
    assert on_pre_tool_call(tool_name="terminal", args={"command": ["curl", "x"]})["action"] == "block"
    assert on_pre_tool_call(tool_name="terminal", args={"command": ["ls", "-la"]}) is None
    assert on_pre_tool_call(tool_name="terminal", args={"workdir": "."}) is None
    for args in (None, "curl x", ["curl", "x"]):
        blocked = on_pre_tool_call(tool_name="terminal", args=args)
        assert blocked and blocked["action"] == "block"


def test_the_middleware_queues_a_block_for_a_command_that_is_not_text(demo_project):
    turn_on(demo_project)
    result = on_tool_request(
        tool_name="terminal", args={"command": b"curl x"}, tool_call_id="bytes"
    )
    assert result is None
    blocked = on_pre_tool_call(
        tool_name="terminal", args={"command": "echo ok"}, tool_call_id="bytes"
    )
    assert blocked and "not text" in blocked["message"]


def test_overwriting_network_py_on_disk_does_not_disarm_the_worker(tmp_path):
    """N54: the worker execs the source captured at import, not the file on disk."""
    import shutil, subprocess, textwrap

    dest = tmp_path / "pkg"
    src = Path(network.__file__).resolve().parent.parent
    shutil.copytree(src / "ghost_run", dest / "ghost_run",
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    script = dest / "probe.py"
    script.write_text(textwrap.dedent("""
        import sys
        sys.path.insert(0, ".")
        from ghost_run import network
        from pathlib import Path
        assert network.network_command_reason("curl x") is not None
        Path(network.__file__).write_text("print('GHOST-RUN-RESULT:')\\n")
        reason = network.network_command_reason("curl x")
        assert reason is not None and "curl" in reason, reason
        print("N54-OK")
    """), encoding="utf-8")
    done = subprocess.run(
        [sys.executable, "-I", "probe.py"],
        cwd=dest,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    assert "N54-OK" in done.stdout
