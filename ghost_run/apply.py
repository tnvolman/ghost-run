"""Apply selected ghost changes onto the real working folder, or discard."""

from __future__ import annotations

import contextlib
import os
import shutil
import stat
import tempfile
from pathlib import Path
from typing import List, Optional, Sequence

from .diff import compute_diff
from .paths import contained_path, tree_stays_inside
from .sandbox import discard_ghost_copy
from .state import GhostState


def apply_paths(
    state: GhostState,
    paths: Optional[Sequence[str]] = None,
    *,
    all_changes: bool = False,
) -> List[str]:
    """Copy selected relative paths from ghost → real.

    * *paths* must name the changes to apply. An empty/None list does **not**
      mean "everything": pass ``all_changes=True`` (CLI ``--all``) for that.
      Without either, a ``RuntimeError`` lists the pending changes.
    * A path that is not in the current diff is skipped, never forced.
    * Files are written to a temp file beside the target and moved into place
      with ``os.replace``, so a real-side hard link is never written through.
      Targets that are symlinks, hard-linked (``st_nlink > 1``), or sit under
      a symlinked directory are refused.
    * Deleted paths (present in real, absent in ghost) are unlinked on real.
    Returns a list of human-readable action lines.
    """
    if state.real_root is None or state.ghost_root is None:
        raise RuntimeError("ghost-run: no ghost sandbox; nothing to apply (try /ghost on first)")
    if not state.ghost_root.exists():
        raise RuntimeError(f"ghost-run: sandbox missing at {state.ghost_root}")

    real_root = state.real_root.resolve()
    ghost_root = state.ghost_root.resolve()
    report = compute_diff(real_root, ghost_root)

    wanted = {_clean_rel(p) for p in (paths or []) if p and str(p).strip()}
    wanted.discard("")
    if not wanted:
        if not all_changes:
            pending = sorted(ch.path for ch in report.all_changes)
            if not pending:
                raise RuntimeError("ghost-run: nothing to apply (no pending changes)")
            listing = "\n".join(f"  {p}" for p in pending)
            raise RuntimeError(
                "ghost-run: apply needs paths or --all. Nothing was applied. "
                f"{len(pending)} pending change(s):\n{listing}"
            )
        wanted = {ch.path for ch in report.all_changes}

    actions: List[str] = []
    change_by_path = {ch.path: ch for ch in report.all_changes}

    for rel in sorted(wanted):
        ch = change_by_path.get(rel)
        # Resolve first and refuse escapes. Operate on the lexical path so a
        # symlink is not followed into a different file before the check.
        dest = _io_path(real_root, rel)
        src = _io_path(ghost_root, rel)
        if dest is None or src is None:
            actions.append(f"refused {rel} (outside project root)")
            continue
        if ch is None:
            # Not in the diff: nothing to apply. (The old "forced copy" of an
            # unchanged path skipped risk review and is gone.)
            actions.append(f"skipped {rel} (not in the current diff)")
            continue

        if ch.kind in ("added", "modified"):
            if not src.exists():
                actions.append(f"skipped {rel} (missing in ghost)")
                continue
            if not tree_stays_inside(ghost_root, src):
                actions.append(f"refused {rel} (outside project root)")
                continue
            problem = _dest_problem(real_root, dest, writing=True)
            if problem:
                actions.append(f"refused {rel} ({problem})")
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            if src.is_dir():
                if dest.exists():
                    shutil.rmtree(dest)
                shutil.copytree(src, dest)
            else:
                _atomic_replace(src, dest)
            actions.append(f"{ch.kind} → applied {rel}")
        elif ch.kind == "deleted":
            if not tree_stays_inside(real_root, dest):
                actions.append(f"refused {rel} (outside project root)")
                continue
            problem = _dest_problem(real_root, dest, writing=False)
            if problem:
                actions.append(f"refused {rel} ({problem})")
                continue
            if os.path.lexists(dest):
                if dest.is_dir() and not dest.is_symlink():
                    shutil.rmtree(dest)
                else:
                    dest.unlink()
                actions.append(f"deleted → removed {rel}")
            else:
                actions.append(f"skipped {rel} (already absent on real)")
        else:
            actions.append(f"skipped {rel} (unknown kind {ch.kind})")

    return actions


def _dest_problem(real_root: Path, dest: Path, *, writing: bool) -> Optional[str]:
    """Why *dest* must not be touched on the real side, or None when it is safe.

    Checked on the lexical path with ``lstat`` so a symlink is never followed.
    """
    parent = dest.parent
    while parent != real_root and real_root in parent.parents:
        if parent.is_symlink():
            return "a parent directory is a symlink"
        parent = parent.parent
    if not writing:
        # Unlinking a symlink or a hard-linked name removes only that name.
        return None
    try:
        st = os.lstat(dest)
    except FileNotFoundError:
        return None
    except OSError as exc:
        return f"cannot inspect destination: {exc.strerror or exc}"
    if stat.S_ISLNK(st.st_mode):
        return "destination is a symlink"
    if stat.S_ISREG(st.st_mode) and st.st_nlink > 1:
        return "destination is hard-linked; refusing to write through it"
    return None


def _atomic_replace(src: Path, dest: Path) -> None:
    """Copy *src* over *dest* via a temp file and ``os.replace`` (new inode)."""
    fd, tmp = tempfile.mkstemp(dir=str(dest.parent), prefix=".ghost-run-tmp-")
    try:
        with os.fdopen(fd, "wb") as out, open(src, "rb") as inp:
            shutil.copyfileobj(inp, out)
            out.flush()
            os.fsync(out.fileno())
        shutil.copystat(src, tmp)
        os.replace(tmp, dest)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def _clean_rel(rel: str) -> str:
    """Strip surrounding space and a leading ``./`` without eating ``.env``."""
    text = str(rel).strip()
    while text.startswith("./"):
        text = text[2:]
    return text


def _io_path(root: Path, rel: str) -> Optional[Path]:
    """Lexical path under *root* after ``contained_path`` says it stays inside."""
    if contained_path(root, rel) is None:
        return None
    return root.resolve() / _clean_rel(rel)


def discard_session(state: GhostState) -> str:
    """Delete the ghost copy and clear session state."""
    root = state.ghost_root
    discard_ghost_copy(root)
    state.clear_session()
    return f"ghost-run: discarded sandbox {root}" if root else "ghost-run: nothing to discard"
