"""Apply selected ghost changes onto the real working folder, or discard."""

from __future__ import annotations

import contextlib
import errno
import os
import secrets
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
        raise RuntimeError("ghost-run: no ghost copy; nothing to apply (try /ghost on first)")
    if not state.ghost_root.exists():
        raise RuntimeError(f"ghost-run: ghost copy missing at {state.ghost_root}")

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
        try:
            actions.append(_apply_one(real_root, ghost_root, rel, ch.kind, src, dest))
        except _Refused as exc:
            actions.append(f"refused {rel} ({exc})")
        except OSError as exc:
            # One bad path must not abort the batch or hide what was applied.
            reason = exc.strerror or str(exc)
            actions.append(f"failed {rel} ({type(exc).__name__}: {reason})")

    return actions


class _Refused(Exception):
    """A path was refused on safety grounds (not an I/O failure)."""


def summarize(actions: Sequence[str]) -> str:
    """One line counting applied, refused, failed and skipped actions."""
    applied = sum(1 for a in actions if "→ applied" in a or "→ removed" in a)
    refused = sum(1 for a in actions if a.startswith("refused"))
    failed = sum(1 for a in actions if a.startswith("failed"))
    skipped = sum(1 for a in actions if a.startswith("skipped"))
    return f"{applied} applied, {refused} refused, {failed} failed, {skipped} skipped"


def _apply_one(
    real_root: Path, ghost_root: Path, rel: str, kind: str, src: Path, dest: Path
) -> str:
    """Apply one change and return its action line. Raises ``_Refused`` / ``OSError``."""
    if kind in ("added", "modified"):
        if not src.exists():
            return f"skipped {rel} (missing in ghost)"
        if not tree_stays_inside(ghost_root, src):
            return f"refused {rel} (outside project root)"
        problem = _dest_problem(real_root, dest, writing=True)
        if problem:
            return f"refused {rel} ({problem})"
        if src.is_dir():
            dest.parent.mkdir(parents=True, exist_ok=True)
            if dest.exists():
                shutil.rmtree(dest)
            shutil.copytree(src, dest)
        elif _FD_SAFE:
            _atomic_replace_nofollow(real_root, rel, src)
        else:
            dest.parent.mkdir(parents=True, exist_ok=True)
            _atomic_replace(src, dest)
        return f"{kind} → applied {rel}"
    if kind == "deleted":
        if not tree_stays_inside(real_root, dest):
            return f"refused {rel} (outside project root)"
        problem = _dest_problem(real_root, dest, writing=False)
        if problem:
            return f"refused {rel} ({problem})"
        if not os.path.lexists(dest):
            return f"skipped {rel} (already absent on real)"
        if dest.is_dir() and not dest.is_symlink():
            shutil.rmtree(dest)
        elif _FD_SAFE:
            _unlink_nofollow(real_root, rel)
        else:
            dest.unlink()
        return f"deleted → removed {rel}"
    return f"skipped {rel} (unknown kind {kind})"


# Descriptor-relative, no-follow writes need these. Linux and macOS have them;
# Windows does not, and falls back to the path-based check (see README).
_FD_SAFE = (
    hasattr(os, "O_NOFOLLOW")
    and hasattr(os, "O_DIRECTORY")
    and all(
        fn in os.supports_dir_fd
        for fn in (os.open, os.stat, os.mkdir, os.unlink, os.rename)
    )
    and os.stat in os.supports_follow_symlinks
)


def _parts(rel: str) -> List[str]:
    parts = _clean_rel(rel).split("/")
    if not parts or any(p in ("", ".", "..") for p in parts):
        raise _Refused("unsafe path")
    return parts


def _open_parent_nofollow(real_root: Path, parts: List[str], *, create: bool) -> int:
    """Open the directory holding ``parts[-1]``, one component at a time.

    Each component is opened with ``O_NOFOLLOW`` relative to the previous
    directory descriptor, so a directory swapped for a symlink after the
    path-based check is refused instead of followed. Returns an open fd.
    """
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(str(real_root), os.O_RDONLY | os.O_DIRECTORY)
    try:
        for name in parts[:-1]:
            try:
                nfd = os.open(name, flags, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                os.mkdir(name, 0o777, dir_fd=fd)
                nfd = os.open(name, flags, dir_fd=fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise _Refused("a parent directory is a symlink or not a directory") from exc
                raise
            os.close(fd)
            fd = nfd
        return fd
    except BaseException:
        os.close(fd)
        raise


def _atomic_replace_nofollow(real_root: Path, rel: str, src: Path) -> None:
    """Write *src* over ``real_root/rel`` without following links at any level."""
    parts = _parts(rel)
    name = parts[-1]
    dfd = _open_parent_nofollow(real_root, parts, create=True)
    tmp: Optional[str] = None
    try:
        try:
            st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
        except FileNotFoundError:
            st = None
        if st is not None:
            if stat.S_ISLNK(st.st_mode):
                raise _Refused("destination is a symlink")
            if stat.S_ISREG(st.st_mode) and st.st_nlink > 1:
                raise _Refused("destination is hard-linked; refusing to write through it")
        tmp = f".ghost-run-tmp-{secrets.token_hex(8)}"
        fd = os.open(
            tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dfd
        )
        with os.fdopen(fd, "wb") as out, open(src, "rb") as inp:
            shutil.copyfileobj(inp, out)
            out.flush()
            os.fsync(out.fileno())
            sst = os.fstat(inp.fileno())
            os.fchmod(out.fileno(), stat.S_IMODE(sst.st_mode))
            with contextlib.suppress(OSError, NotImplementedError):
                os.utime(out.fileno(), ns=(sst.st_atime_ns, sst.st_mtime_ns))
        os.rename(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
        tmp = None
    finally:
        if tmp is not None:
            with contextlib.suppress(OSError):
                os.unlink(tmp, dir_fd=dfd)
        os.close(dfd)


def _unlink_nofollow(real_root: Path, rel: str) -> None:
    parts = _parts(rel)
    dfd = _open_parent_nofollow(real_root, parts, create=False)
    try:
        os.unlink(parts[-1], dir_fd=dfd)
    finally:
        os.close(dfd)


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
    return f"ghost-run: discarded ghost copy {root}" if root else "ghost-run: nothing to discard"
