"""Plugin surface: attribution lock and slash args_hint includes ui."""

from __future__ import annotations

import importlib.util
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_plugin_yaml_parses_as_valid_yaml():
    """N60: the manifest must load as YAML, not only as raw text."""
    yaml = __import__("pytest").importorskip("yaml")
    data = yaml.safe_load((ROOT / "plugin.yaml").read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    assert data.get("name") == "ghost-run"
    issues = data.get("known_issues") or data.get("knownIssues")
    assert isinstance(issues, list) and issues


def _plugin_module():
    spec = importlib.util.spec_from_file_location(
        "ghost_run_plugin_entry", ROOT / "__init__.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Ctx:
    def __init__(self) -> None:
        self.command = None

    def register_middleware(self, *args, **kwargs) -> None:
        return None

    def register_hook(self, *args, **kwargs) -> None:
        return None

    def register_command(self, name, handler, description="", args_hint="") -> None:
        self.command = {
            "name": name,
            "description": description,
            "args_hint": args_hint,
        }

    def register_cli_command(self, *args, **kwargs) -> None:
        return None


def test_register_binds_host_llm_complete():
    from ghost_run import risk

    ctx = _Ctx()

    class LLM:
        def complete(self, messages, **kwargs):
            return "ok"

    ctx.llm = LLM()
    _plugin_module().register(ctx)
    try:
        bound = risk._llm_complete
        assert bound is not None
        assert bound.__self__ is ctx.llm
        assert bound.__func__ is LLM.complete
    finally:
        risk.unbind_llm_complete()


def test_args_hint_includes_ui_with_existing_subcommands():
    ctx = _Ctx()
    _plugin_module().register(ctx)
    assert ctx.command is not None
    hint = ctx.command["args_hint"]
    for token in ("on", "off", "status", "diff", "verify", "apply", "discard", "ui"):
        assert token in hint
    assert ctx.command["description"].rstrip().endswith("ui")


def test_attribution_and_homepage():
    plugin = (ROOT / "plugin.yaml").read_text(encoding="utf-8")
    project = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    license_text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert 'author: "Michael McClanahan (@tnvolman)"' in plugin
    assert 'homepage: "https://github.com/tnvolman/ghost-run"' in plugin
    assert 'name = "Michael McClanahan (@tnvolman)"' in project
    assert "Copyright (c) 2026 Michael McClanahan" in license_text
    for banned in ("Journey Digital", "TNVOLMAN Holdings"):
        assert banned not in plugin
        assert banned not in license_text


def test_demo_run_leftovers_are_untracked():
    gitignore = (ROOT / "demo" / ".gitignore").read_text(encoding="utf-8")
    assert "*.log" in gitignore
    assert "pane.png" in gitignore
    assert "*-sha.json" in gitignore
    tracked = subprocess.check_output(
        ["git", "ls-files", "demo"], cwd=ROOT, text=True
    ).splitlines()
    leftovers = {
        "demo/pane.png",
        "demo/demo-run.log",
        "demo/agent-raw.log",
        "demo/live2-agent.log",
        "demo/network-agent.log",
        "demo/before-sha.json",
        "demo/after-agent-sha.json",
        "demo/after-apply-sha.json",
    }
    assert leftovers.isdisjoint(tracked)
    # Historical write-up and the fixture stay tracked.
    assert "demo/live-run.md" in tracked
    assert "demo/fixture/scripts/ghost_verify.py" in tracked
    assert "demo/run_demo.sh" in tracked


def _tree_hash(root):
    import hashlib

    h = hashlib.sha256()
    for p in sorted(root.rglob("*")):
        if p.is_file():
            h.update(str(p.relative_to(root)).encode())
            h.update(p.read_bytes())
    return h.hexdigest()


def test_docs_do_not_overclaim_isolation():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    plugin = (ROOT / "plugin.yaml").read_text(encoding="utf-8")
    project = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    for text in (readme, plugin):
        low = text.lower()
        assert "stays untouched" not in low
        assert "real disk" not in low
        assert "not a sandbox" in low
        assert "host" in low
    assert "sandbox" not in [
        line.strip()[2:] for line in plugin.splitlines() if line.strip().startswith("- ")
    ]
    assert "not a sandbox" in project.lower()
    assert "best-effort" in readme.lower() or "best effort" in readme.lower()
    for pointer in ("Claude Code", "Cursor"):
        assert pointer in readme


def test_ghost_mode_itself_leaves_the_real_folder_unchanged(demo_project):
    from ghost_run.commands import turn_on
    from ghost_run.hooks import on_pre_tool_call
    from ghost_run.middleware import on_tool_request

    before = _tree_hash(demo_project)
    turn_on(demo_project)
    target = str(demo_project / "notes.txt")
    args = {"path": target, "content": "changed\n"}
    out = on_tool_request(tool_name="write_file", args=args, tool_call_id="t1")
    on_pre_tool_call(tool_name="write_file", args=(out or {}).get("args", args), tool_call_id="t1")
    ghost_args = (out or {}).get("args", args)
    from pathlib import Path

    Path(ghost_args["path"]).write_text("changed\n", encoding="utf-8")
    assert _tree_hash(demo_project) == before


def test_readme_documents_the_apply_race_gap_and_failure_reporting():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "Remaining gap" in readme
    assert "O_NOFOLLOW" in readme
    assert "failed <path>" in readme


def test_readme_does_not_promise_the_real_folder_is_unchanged_as_a_whole():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "Keep the real folder unchanged" not in readme


def test_no_user_facing_sandbox_wording_in_ui_and_prompt():
    for rel in ("ghost_run/ui_server.py", "ghost_run/risk.py"):
        text = (ROOT / rel).read_text(encoding="utf-8").lower()
        assert "sandbox" not in text, rel


def test_readme_names_the_evasions_the_guard_misses():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for needle in ("${IFS}", "brace expansion", "globs", "base64", "variable", "script"):
        assert needle in readme, f"README does not mention {needle!r}"
    # Round 14: ANSI-C quoting is decoded now; the README says so.
    assert "ANSI-C quoting (`$'curl'`, `$'\\x63url'`) is decoded" in readme


def test_plugin_yaml_names_the_same_network_gaps_as_the_readme():
    """D5: catalog known_issues must name the same network limits as README:180."""
    plugin = (ROOT / "plugin.yaml").read_text(encoding="utf-8")
    for needle in (
        "${IFS}",
        "brace expansion",
        "ANSI-C",
        "globs",
        "base64",
        "docker run",
        "cat file | sh",
        "script",
        "variable",
        "alias",
        "best-effort",
        "here-string",
        "500 KB",
        "getattr",
        "unshare",
        "process.binding",
        "ltrace",
        "pwsh",
        "(echo curl x) | bash -s",
        "bash < file",
        "-f FILE",
        "importlib.import_module",
        "131,072 characters",
        "1.25 s through the watchdog",
        "array element",
        "ENVIRON",
        "ARGV",
        "read x; eval $x",
        "cat file | sh",
        "prints and pipes to a shell",
        "gdb --args",
        "from sh import curl",
    ):
        assert needle in plugin, f"plugin.yaml known_issues does not mention {needle!r}"


def test_readme_and_plugin_yaml_state_the_same_cap_and_measured_worst_case():
    """Round 10: the timing claim is a length cap plus the worst case measured under it."""
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    plugin = (ROOT / "plugin.yaml").read_text(encoding="utf-8")
    for text in (readme, plugin):
        assert "131,072 characters" in text and "blocked with a message instead of analyzed" in text
        assert "1.25 s through the watchdog" in text and "355 shapes" in text
        assert "kills that process after 2 seconds" in text
        assert "0.3 seconds" not in text and "84 shapes" not in text
        assert "Every path is linear" not in text
        assert "2.8 seconds" not in text
        assert "the worst took 2.8" not in text
    assert "(echo curl x) | bash -s" in readme and "bash < file" in readme


def test_documented_cap_matches_the_code():
    from ghost_run import network

    assert network._MAX_COMMAND_CHARS == 131072


def test_readme_names_the_awk_and_env_s_gaps_left_open():
    """Round 11 (S7): the gaps the guard does not catch are listed, not hidden."""
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for needle in ("array element", 'ENVIRON["c"]', "ARGV[1]", "read x; eval", "no in-process fallback"):
        assert needle in readme, f"README does not mention {needle!r}"
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "Documented, not fixed" in changelog and "ENVIRON" in changelog


def test_docs_describe_the_continuation_and_escape_scans_and_their_over_block():
    """Say exactly which continuation forms the second scan covers, and that it can over-block."""
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    plugin = (ROOT / "plugin.yaml").read_text(encoding="utf-8")
    for text in (readme, plugin):
        for needle in ("CRLF", "U+2028", "U+2029", "escapes decoded", "over-block", "-v",
                       "captured at import", "two workers", "joined by context"):
            assert needle in text, needle
        assert "\\uHHHH" in text or "uHHHH" in text
    assert "python does not join U+2028" in readme
    assert "it's here" in readme and "cu%sl x" in readme
    assert "$(echo x)#" in readme and "d = c" in readme
    assert "checked statically, not executed" in readme
    assert "checked statically, not executed" in plugin


def test_the_string_built_tool_name_limit_is_up_front_and_nothing_claims_isolation():
    """Round 15: state the string-building gap plainly; never claim network isolation."""
    import re

    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    plugin = (ROOT / "plugin.yaml").read_text(encoding="utf-8")
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    report = (ROOT / "FIX-REPORT.md").read_text(encoding="utf-8")
    top = "\n".join(readme.splitlines()[:12])
    assert "Known limit: tool names built from strings" in top
    for needle in ('"cu"+"rl"', "getattr", "chr(99)", "execSync", "join"):
        assert needle in top, needle
    assert "not network isolation" in plugin and "execSync" in plugin
    for name, text in (("README", readme), ("plugin.yaml", plugin), ("CHANGELOG", changelog), ("FIX-REPORT", report)):
        for match in re.finditer(r"(?i)network[ -]isolat\w*|isolat\w* the network", text):
            before = text[max(0, match.start() - 60) : match.start()].lower()
            assert any(w in before for w in ("not ", "no ", "nor ", "never", "n't", "without", "claim", "keep the")), (
                name,
                text[max(0, match.start() - 80) : match.end() + 30],
            )


def test_the_variable_and_process_substitution_limits_are_named():
    """Round 15: attack3's executing-and-allowed shapes are documented, not hidden."""
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    plugin = (ROOT / "plugin.yaml").read_text(encoding="utf-8")
    for text in (readme, plugin):
        assert "process substitution" in text
        assert "holds a tool name" in text or "holding a tool name" in text


def test_round16_docs_state_what_the_command_word_and_comment_rules_do():
    """Round 16: the docs say exactly what the code reads, and no stale claim survives."""
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    plugin = (ROOT / "plugin.yaml").read_text(encoding="utf-8")
    for text in (readme, plugin):
        assert "in the command word" in text
        assert "$(echo cu)rl" in text
        assert "does not continue" in text
        assert "unquoted backquote operand" in text
        # cat <<< 'curl x' | sh is blocked (the here-string word is scanned); no doc says it passes
        assert "cat <<< 'curl x' | sh` and `cat file | sh` pass" not in text
        assert "(cat <<< 'curl x' | sh)" not in text
    assert "at the start of a command, after `eval`" not in readme
    assert "piped to a shell" in readme and "-f p.awk /inet/tcp" in readme
    demo = (ROOT / "demo" / "live-run.md").read_text(encoding="utf-8")
    assert "guard on the command text, not isolation" in demo
