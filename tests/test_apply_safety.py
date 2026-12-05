"""Apply must never write through a link, and must not apply by accident."""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

import pytest

from ghost_run.apply import apply_paths
from ghost_run.commands import slash_ghost, turn_on
from ghost_run.state import get_state

needs_posix_links = pytest.mark.skipif(
    sys.platform == "win32", reason="hard links and symlinks need POSIX"
)


def _project(tmp_path: Path) -> Path:
    root = tmp_path / "proj"
    (root / "src").mkdir(parents=True)
    (root / "f.txt").write_text("original\n", encoding="utf-8")
    (root / "src" / "g.txt").write_text("g-original\n", encoding="utf-8")
    return root


@needs_posix_links
def test_apply_does_not_write_through_a_real_side_hard_link(tmp_path: Path):
    root = _project(tmp_path)
    turn_on(root)
    state = get_state()
    assert state.ghost_root is not None
    # A pre-existing hard link in the user's project to a file outside it.
    # (Made after Ghost Mode starts: start-up itself refuses linked trees.)
    outside = tmp_path / "outside-victim.txt"
    os.link(root / "f.txt", outside)
    assert os.stat(root / "f.txt").st_nlink == 2
    (state.ghost_root / "f.txt").write_text("from ghost\n", encoding="utf-8")

    actions = apply_paths(state, ["f.txt"])

    assert outside.read_text(encoding="utf-8") == "original\n", "wrote through the hard link"
    assert (root / "f.txt").read_text(encoding="utf-8") == "original\n"
    assert any(a.startswith("refused f.txt") and "hard-linked" in a for a in actions)


@needs_posix_links
def test_apply_does_not_follow_a_symlink_destination(tmp_path: Path):
    root = _project(tmp_path)
    outside = tmp_path / "outside-target.txt"
    outside.write_text("outside\n", encoding="utf-8")
    turn_on(root)
    state = get_state()
    # Swap the real file for a symlink to an outside file after the copy.
    (root / "f.txt").unlink()
    (root / "f.txt").symlink_to(outside)
    (state.ghost_root / "f.txt").write_text("from ghost\n", encoding="utf-8")

    actions = apply_paths(state, ["f.txt"])

    assert outside.read_text(encoding="utf-8") == "outside\n"
    assert (root / "f.txt").is_symlink()
    assert any(a.startswith("refused f.txt") for a in actions)


@needs_posix_links
def test_apply_refuses_when_a_parent_directory_is_a_symlink(tmp_path: Path):
    root = _project(tmp_path)
    outside_dir = tmp_path / "outside-dir"
    outside_dir.mkdir()
    (outside_dir / "g.txt").write_text("outside\n", encoding="utf-8")
    turn_on(root)
    state = get_state()
    # Replace real src/ with a symlink to an outside directory.
    (root / "src" / "g.txt").unlink()
    (root / "src").rmdir()
    (root / "src").symlink_to(outside_dir)
    (state.ghost_root / "src" / "g.txt").write_text("from ghost\n", encoding="utf-8")

    actions = apply_paths(state, ["src/g.txt"])

    assert (outside_dir / "g.txt").read_text(encoding="utf-8") == "outside\n"
    assert any(a.startswith("refused src/g.txt") for a in actions)


def test_apply_replaces_the_file_atomically_and_keeps_mode(tmp_path: Path):
    root = _project(tmp_path)
    script = root / "run.sh"
    script.write_text("#!/bin/sh\necho a\n", encoding="utf-8")
    script.chmod(0o755)
    turn_on(root)
    state = get_state()
    (state.ghost_root / "run.sh").write_text("#!/bin/sh\necho b\n", encoding="utf-8")
    (state.ghost_root / "run.sh").chmod(0o755)
    (state.ghost_root / "f.txt").write_text("from ghost\n", encoding="utf-8")
    before = os.stat(root / "f.txt").st_ino

    actions = apply_paths(state, ["f.txt", "run.sh"])

    assert (root / "f.txt").read_text(encoding="utf-8") == "from ghost\n"
    assert (root / "run.sh").read_text(encoding="utf-8") == "#!/bin/sh\necho b\n"
    if sys.platform != "win32":
        assert stat.S_IMODE(os.stat(root / "run.sh").st_mode) == 0o755
        assert os.stat(root / "f.txt").st_ino != before  # new inode, not an in-place write
    leftovers = [p.name for p in root.rglob("*") if p.name.startswith(".ghost-run-tmp-")]
    assert leftovers == []
    assert all("applied" in a for a in actions)


@needs_posix_links
def test_apply_strips_setuid_setgid_and_sticky_bits(tmp_path: Path):
    root = _project(tmp_path)
    script = root / "run.sh"
    script.write_text("#!/bin/sh\necho a\n", encoding="utf-8")
    script.chmod(0o755)
    turn_on(root)
    state = get_state()
    ghost_script = state.ghost_root / "run.sh"
    ghost_script.write_text("#!/bin/sh\necho b\n", encoding="utf-8")
    os.chmod(ghost_script, 0o6755)
    ghost_txt = state.ghost_root / "f.txt"
    ghost_txt.write_text("from ghost\n", encoding="utf-8")
    os.chmod(ghost_txt, 0o1755)

    actions = apply_paths(state, ["run.sh", "f.txt"])

    assert all("applied" in a for a in actions)
    script_mode = stat.S_IMODE(os.stat(root / "run.sh").st_mode)
    txt_mode = stat.S_IMODE(os.stat(root / "f.txt").st_mode)
    assert script_mode == 0o755
    assert txt_mode == 0o755
    special = stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX
    assert os.stat(root / "run.sh").st_mode & special == 0
    assert os.stat(root / "f.txt").st_mode & special == 0


def test_failed_copy_leaves_no_temp_file_and_the_original(tmp_path: Path, monkeypatch):
    import ghost_run.apply as apply_mod

    root = _project(tmp_path)
    turn_on(root)
    state = get_state()
    (state.ghost_root / "f.txt").write_text("from ghost\n", encoding="utf-8")

    real_rename = os.rename

    def boom(*_a, **_k):
        raise OSError(28, "No space left on device")

    # The write path uses descriptor-relative os.rename.
    monkeypatch.setattr(apply_mod.os, "rename", boom)
    monkeypatch.setattr(apply_mod.os, "replace", boom)
    actions = apply_paths(state, ["f.txt"])
    monkeypatch.setattr(apply_mod.os, "rename", real_rename)

    assert any(a.startswith("failed f.txt") and "No space left" in a for a in actions)
    assert (root / "f.txt").read_text(encoding="utf-8") == "original\n"
    assert [p for p in root.rglob(".ghost-run-tmp-*")] == []


def test_one_failing_path_does_not_hide_the_others(tmp_path: Path):
    """A2: an I/O error on one path is reported; the rest are still applied and listed."""
    root = _project(tmp_path)
    (root / "x").mkdir()  # a real directory where the ghost will have a file
    (root / "x" / "keep.txt").write_text("keep\n", encoding="utf-8")
    turn_on(root)
    state = get_state()
    ghost = state.ghost_root
    (ghost / "a.txt").write_text("a\n", encoding="utf-8")
    (ghost / "f.txt").write_text("from ghost\n", encoding="utf-8")
    # ghost "x" is a file while real "x" is a directory.
    import shutil

    shutil.rmtree(ghost / "x")
    (ghost / "x").write_text("now a file\n", encoding="utf-8")
    (ghost / "z.txt").write_text("z\n", encoding="utf-8")

    actions = apply_paths(state, None, all_changes=True)

    assert (root / "a.txt").read_text(encoding="utf-8") == "a\n"
    assert (root / "f.txt").read_text(encoding="utf-8") == "from ghost\n"
    assert (root / "z.txt").read_text(encoding="utf-8") == "z\n"
    joined = "\n".join(actions)
    assert "applied a.txt" in joined and "applied z.txt" in joined
    from ghost_run.apply import summarize

    summary = summarize(actions)
    assert " applied" in summary and "failed" in summary
    assert not summary.startswith("0 applied")
    assert (root / "x").is_dir()  # the real directory was not clobbered by the file
    assert any(a.startswith("failed x ") for a in actions)
    assert [p for p in root.rglob(".ghost-run-tmp-*")] == []


def test_slash_apply_reports_applied_and_failed(tmp_path: Path):
    root = _project(tmp_path)
    (root / "x").mkdir()
    (root / "x" / "keep.txt").write_text("keep\n", encoding="utf-8")
    turn_on(root)
    state = get_state()
    import shutil

    (state.ghost_root / "f.txt").write_text("from ghost\n", encoding="utf-8")
    shutil.rmtree(state.ghost_root / "x")
    (state.ghost_root / "x").write_text("file\n", encoding="utf-8")

    text = slash_ghost("apply --all")

    assert "applied f.txt" in text
    assert "failed" in text.lower()
    assert "failed x" in text and "1 failed" in text


@needs_posix_links
def test_parent_swapped_for_symlink_after_the_check_cannot_redirect_the_write(
    tmp_path: Path, monkeypatch
):
    """A1: swap a parent dir for a symlink between the path check and the write."""
    import ghost_run.apply as apply_mod

    root = _project(tmp_path)
    outside_dir = tmp_path / "outside-dir"
    outside_dir.mkdir()
    turn_on(root)
    state = get_state()
    (state.ghost_root / "src" / "g.txt").write_text("from ghost\n", encoding="utf-8")

    real_check = apply_mod._dest_problem

    def check_then_swap(real_root, dest, *, writing):
        verdict = real_check(real_root, dest, writing=writing)
        if verdict is None and writing and dest.name == "g.txt":
            # The attacker wins the race: src/ becomes a symlink to an outside dir.
            (root / "src" / "g.txt").unlink()
            (root / "src").rmdir()
            (root / "src").symlink_to(outside_dir)
        return verdict

    monkeypatch.setattr(apply_mod, "_dest_problem", check_then_swap)
    actions = apply_paths(state, ["src/g.txt"])

    assert list(outside_dir.iterdir()) == [], "write landed in the outside directory"
    assert any(a.startswith("refused src/g.txt") for a in actions)
    assert [p for p in tmp_path.rglob(".ghost-run-tmp-*")] == []


@needs_posix_links
def test_destination_swapped_for_symlink_after_the_check_is_refused(
    tmp_path: Path, monkeypatch
):
    import ghost_run.apply as apply_mod

    root = _project(tmp_path)
    outside = tmp_path / "outside-target.txt"
    outside.write_text("outside\n", encoding="utf-8")
    turn_on(root)
    state = get_state()
    (state.ghost_root / "f.txt").write_text("from ghost\n", encoding="utf-8")
    real_check = apply_mod._dest_problem

    def check_then_swap(real_root, dest, *, writing):
        verdict = real_check(real_root, dest, writing=writing)
        if verdict is None and writing and dest.name == "f.txt":
            (root / "f.txt").unlink()
            (root / "f.txt").symlink_to(outside)
        return verdict

    monkeypatch.setattr(apply_mod, "_dest_problem", check_then_swap)
    actions = apply_paths(state, ["f.txt"])

    assert outside.read_text(encoding="utf-8") == "outside\n"
    assert (root / "f.txt").is_symlink(), "refusal must leave the symlink in place"
    assert any(a.startswith("refused f.txt") and "symlink" in a for a in actions)


def test_apply_creates_missing_parent_directories(tmp_path: Path):
    root = _project(tmp_path)
    turn_on(root)
    state = get_state()
    (state.ghost_root / "new" / "deep").mkdir(parents=True)
    (state.ghost_root / "new" / "deep" / "n.txt").write_text("n\n", encoding="utf-8")

    actions = apply_paths(state, ["new/deep/n.txt"])

    assert (root / "new" / "deep" / "n.txt").read_text(encoding="utf-8") == "n\n"
    assert any("applied new/deep/n.txt" in a for a in actions)


def test_delete_goes_through_the_same_checks(tmp_path: Path):
    root = _project(tmp_path)
    turn_on(root)
    state = get_state()
    (state.ghost_root / "src" / "g.txt").unlink()

    actions = apply_paths(state, ["src/g.txt"])

    assert not (root / "src" / "g.txt").exists()
    assert any("removed src/g.txt" in a for a in actions)


def test_path_not_in_the_diff_is_skipped_not_forced(tmp_path: Path):
    root = _project(tmp_path)
    turn_on(root)
    state = get_state()
    (state.ghost_root / "f.txt").write_text("from ghost\n", encoding="utf-8")

    # g.txt is identical in ghost and real, so it is not in the diff.
    actions = apply_paths(state, ["src/g.txt"])

    assert any(a.startswith("skipped src/g.txt") for a in actions)
    assert not any("forced" in a for a in actions)
    assert (root / "f.txt").read_text(encoding="utf-8") == "original\n"


def test_apply_with_no_paths_needs_all(tmp_path: Path):
    root = _project(tmp_path)
    turn_on(root)
    state = get_state()
    (state.ghost_root / "f.txt").write_text("from ghost\n", encoding="utf-8")
    (state.ghost_root / "new.txt").write_text("new\n", encoding="utf-8")

    for empty in (None, [], ["", "  "]):
        with pytest.raises(RuntimeError, match="--all") as exc:
            apply_paths(state, empty)
        assert "f.txt" in str(exc.value) and "new.txt" in str(exc.value)
    assert (root / "f.txt").read_text(encoding="utf-8") == "original\n"
    assert not (root / "new.txt").exists()

    actions = apply_paths(state, None, all_changes=True)
    assert (root / "f.txt").read_text(encoding="utf-8") == "from ghost\n"
    assert (root / "new.txt").read_text(encoding="utf-8") == "new\n"
    assert len(actions) == 2


def test_slash_apply_requires_all_and_accepts_it(tmp_path: Path):
    root = _project(tmp_path)
    turn_on(root)
    state = get_state()
    (state.ghost_root / "f.txt").write_text("from ghost\n", encoding="utf-8")

    text = slash_ghost("apply")
    assert "--all" in text and "f.txt" in text
    assert (root / "f.txt").read_text(encoding="utf-8") == "original\n"

    assert "applied" in slash_ghost("apply --all")
    assert (root / "f.txt").read_text(encoding="utf-8") == "from ghost\n"


def test_slash_apply_all_with_paths_is_an_error(tmp_path: Path):
    root = _project(tmp_path)
    turn_on(root)
    state = get_state()
    (state.ghost_root / "f.txt").write_text("from ghost\n", encoding="utf-8")
    text = slash_ghost("apply --all f.txt")
    assert "either" in text.lower()
    assert (root / "f.txt").read_text(encoding="utf-8") == "original\n"


def test_cli_apply_requires_all_and_accepts_it(tmp_path: Path, capsys):
    import argparse

    from ghost_run.commands import handle_cli, setup_cli

    root = _project(tmp_path)
    turn_on(root)
    state = get_state()
    (state.ghost_root / "f.txt").write_text("from ghost\n", encoding="utf-8")

    parser = argparse.ArgumentParser()
    setup_cli(parser)

    handle_cli(parser.parse_args(["apply"]))
    out = capsys.readouterr().out
    assert "--all" in out and "f.txt" in out
    assert (root / "f.txt").read_text(encoding="utf-8") == "original\n"

    handle_cli(parser.parse_args(["apply", "--all", "f.txt"]))
    assert "either" in capsys.readouterr().out.lower()
    assert (root / "f.txt").read_text(encoding="utf-8") == "original\n"

    handle_cli(parser.parse_args(["apply", "--all"]))
    assert "applied" in capsys.readouterr().out
    assert (root / "f.txt").read_text(encoding="utf-8") == "from ghost\n"


def test_apply_refuses_writes_when_fd_safe_apis_are_missing(tmp_path: Path, monkeypatch):
    """A4: without O_NOFOLLOW/dir_fd, refuse the write instead of a racy fallback."""
    import ghost_run.apply as apply_mod

    monkeypatch.setattr(apply_mod, "_FD_SAFE", False)
    root = _project(tmp_path)
    turn_on(root)
    state = get_state()
    (state.ghost_root / "f.txt").write_text("from ghost\n", encoding="utf-8")
    (state.ghost_root / "src" / "g.txt").unlink()

    actions = apply_paths(state, ["f.txt", "src/g.txt"])

    assert (root / "f.txt").read_text(encoding="utf-8") == "original\n"
    assert (root / "src" / "g.txt").exists()
    refused = [a for a in actions if a.startswith("refused")]
    assert len(refused) == 2
    assert all("no O_NOFOLLOW/dir_fd on this platform" in a for a in refused)


@needs_posix_links
def test_refused_fallback_does_not_follow_a_parent_swap(tmp_path: Path, monkeypatch):
    """A4: even if a parent is swapped after the path check, no FD-safe APIs means no write."""
    import ghost_run.apply as apply_mod

    monkeypatch.setattr(apply_mod, "_FD_SAFE", False)
    root = _project(tmp_path)
    outside_dir = tmp_path / "outside-dir"
    outside_dir.mkdir()
    turn_on(root)
    state = get_state()
    (state.ghost_root / "src" / "g.txt").write_text("from ghost\n", encoding="utf-8")

    real_check = apply_mod._dest_problem

    def check_then_swap(real_root, dest, *, writing):
        verdict = real_check(real_root, dest, writing=writing)
        if verdict is None and writing and dest.name == "g.txt":
            (root / "src" / "g.txt").unlink()
            (root / "src").rmdir()
            (root / "src").symlink_to(outside_dir)
        return verdict

    monkeypatch.setattr(apply_mod, "_dest_problem", check_then_swap)
    actions = apply_paths(state, ["src/g.txt"])

    assert list(outside_dir.iterdir()) == [], "write landed in the outside directory"
    assert any(a.startswith("refused src/g.txt") for a in actions)


@needs_posix_links
def test_pre_check_alone_refuses_a_symlink_destination(tmp_path: Path, monkeypatch):
    """Governor 5: the _dest_problem layer (apply.py:260) must refuse on its own.

    The fd-layer write is patched to fail if it is reached, so a pass cannot
    be credited to _atomic_replace_nofollow.
    """
    import ghost_run.apply as apply_mod

    root = _project(tmp_path)
    inside = root / "inside.txt"
    inside.write_text("inside\n", encoding="utf-8")
    turn_on(root)
    state = get_state()
    # An in-tree symlink: an outside target would be refused as "outside
    # project root" by contained_path before _dest_problem runs.
    (root / "f.txt").unlink()
    (root / "f.txt").symlink_to("inside.txt")
    (state.ghost_root / "f.txt").write_text("from ghost\n", encoding="utf-8")

    def fd_layer_must_not_run(*_a, **_k):
        raise AssertionError("pre-check should have refused before the fd layer")

    monkeypatch.setattr(apply_mod, "_atomic_replace_nofollow", fd_layer_must_not_run)
    actions = apply_paths(state, ["f.txt"])

    assert inside.read_text(encoding="utf-8") == "inside\n"
    assert (root / "f.txt").is_symlink()
    assert any(a.startswith("refused f.txt") and "destination is a symlink" in a for a in actions)

