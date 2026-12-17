"""
safescanarr/fileops.py

Filesystem helpers for safely moving / copying videos between the library
and the quarantine folder.  Stdlib only; no app imports.
"""

import contextlib
import ctypes
import errno
import fcntl
import hashlib
import logging
import os
import secrets
import shutil
import stat as _stat
import time
from pathlib import Path

log = logging.getLogger(__name__)

MOVED = "moved"
COPIED_SOURCE_KEPT = "copied_source_kept"
# The verified copy was published, but a new file took the source PATH
# while the analyzed file sat in our aside: the replacement was left in
# place and the verified copy kept (round-6 fix 1; round-7 fix 1 makes the
# source removal itself capture-based, so this is the only way a
# replacement can meet a cross-device move).
REPLACEMENT_ARRIVED = "replacement_arrived_during_move"


class SourceChanged(OSError):
    """The source path no longer names the pinned (analyzed) file, or the
    file moved by name turned out not to be the pinned one — it was put
    back. Nothing of the caller's data was lost; the action did not happen.
    (round-6 fix 1)"""

    def __init__(self, message: str):
        super().__init__(errno.ESTALE, message)


def partial_content_hash_fd(fd: int, size: int) -> str:
    """sha256 over the first and the last 1 MiB of the OPEN DESCRIPTOR *fd*
    (the whole file when it is smaller), read with pread so the descriptor's
    position is left alone: a cheap version identity of the bytes the
    descriptor pins, never of whatever a mutable name holds later
    (round-5 fix 2; moved here from scanner.py in round 6 so the shared
    move helper can verify its own staged copy against it)."""
    h = hashlib.sha256()
    chunk = 1 << 20

    def read(off: int, n: int) -> None:
        while n > 0:
            data = os.pread(fd, n, off)
            if not data:
                break
            h.update(data)
            off, n = off + len(data), n - len(data)

    read(0, chunk)
    if size > chunk:
        read(size - chunk, chunk)
    return h.hexdigest()

# ── Scan locks ──────────────────────────────────────────────────────
# One advisory flock per scanned path (plus one for a whole-library scan)
# under BASE_DIR/scan-locks. Every launcher (poller queue, scheduled/manual
# full scan, UI requeue) runs scanner.py, so the claim lives here where the
# database (row+sheet cleanup) and the web server (restore admission) can
# share it too.
#
# Deployment contract: BASE_DIR must be on a LOCAL filesystem with working
# flock (ext4/xfs/btrfs/overlayfs...). NFS is NOT supported for the lock
# files: flock on NFS depends on client/server/export options and may fail
# (ENOLCK/EIO) or, worse, be local-only. Only EWOULDBLOCK/EAGAIN is treated
# as "another scan holds it"; every other error propagates with its errno
# so callers log it and back off instead of deferring silently forever.
# Never unlink a lock file: the inode may be held by a running scan, and a
# new file at the same name would be a different lock.
#
# Admission barrier (round-4 fix 2). The same directory holds ONE further
# lock file, "admission.lock", used as a reader/writer barrier: every
# scanner (queue child, CLI --file, scheduled/manual/requeue full scan) and
# every scan-affecting database writer takes it SHARED for the duration of
# its work; a database restore takes it EXCLUSIVE — waiting a bounded time
# for the shared claims to drain — from before its preflight through
# publication and handle turnover. flock gives exactly this semantics
# across processes (shared claims coexist, an exclusive claim excludes
# them), so the barrier needs nothing beyond the lock storage the scan
# locks already require. The restore_in_progress marker is advisory only.
SCAN_LOCK_DIRNAME = "scan-locks"
ADMISSION_LOCK_NAME = "admission"
LOCK_CONTENTION_ERRNOS = frozenset({errno.EWOULDBLOCK, errno.EAGAIN})
_POLL_SECONDS = 0.05


def scan_lock_dir(base_dir) -> Path:
    d = Path(base_dir) / SCAN_LOCK_DIRNAME
    d.mkdir(parents=True, exist_ok=True)
    return d


def file_lock_name(abs_path: str) -> str:
    return "file-" + hashlib.sha1(abs_path.encode("utf-8")).hexdigest()


def is_lock_contention(exc: OSError) -> bool:
    """True only for EWOULDBLOCK/EAGAIN from flock: another holder."""
    return exc.errno in LOCK_CONTENTION_ERRNOS


def acquire_lock(base_dir, name: str, shared: bool = False,
                 timeout: float = 0.0):
    """Take a non-blocking flock on lock file *name* and KEEP it: returns
    the open file object (close it to release the lock), or None when
    another holder kept the lock for the whole of *timeout* seconds (0 =
    never wait; contention is retried every _POLL_SECONDS). *shared* takes
    LOCK_SH instead of LOCK_EX. Any failure that is not contention — the
    directory cannot be created or listed, the file cannot be opened, flock
    itself fails (ENOLCK on NFS, EIO, EROFS...) — raises OSError with its
    errno: broken lock storage is never reported as "busy"."""
    fh = open(scan_lock_dir(base_dir) / (name + ".lock"), "a+")
    mode = (fcntl.LOCK_SH if shared else fcntl.LOCK_EX) | fcntl.LOCK_NB
    try:
        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            try:
                fcntl.flock(fh, mode)
                return fh
            except OSError as e:
                if not is_lock_contention(e):
                    raise
                if time.monotonic() >= deadline:
                    fh.close()
                    return None
                time.sleep(_POLL_SECONDS)
    except BaseException:
        try:
            fh.close()
        except OSError:
            pass
        raise


@contextlib.contextmanager
def _held_lock(base_dir, name: str, shared: bool, timeout: float):
    fh = acquire_lock(base_dir, name, shared=shared, timeout=timeout)
    try:
        yield fh is not None
    finally:
        if fh is not None:
            fh.close()                  # closing the fd releases the flock


@contextlib.contextmanager
def scan_lock(base_dir, name: str, timeout: float = 0.0):
    """Yield True while the lock is held, False when another scan holds it
    (flock EWOULDBLOCK/EAGAIN only; retried for at most *timeout* seconds,
    0 = return at once). Any other failure to create, open or lock the file
    raises OSError with its errno: that is a broken lock storage (NFS
    without flock, read-only BASE_DIR, EIO...), not contention, and must
    never be mistaken for "busy"."""
    with _held_lock(base_dir, name, shared=False, timeout=timeout) as held:
        yield held


@contextlib.contextmanager
def admission_shared(base_dir):
    """SHARED claim of the admission barrier for the duration of the block:
    True while held, False at once when a restore holds the exclusive claim
    (the caller must do nothing scan-affecting and come back later). Raises
    OSError on a broken lock storage."""
    with _held_lock(base_dir, ADMISSION_LOCK_NAME, shared=True,
                    timeout=0.0) as held:
        yield held


@contextlib.contextmanager
def admission_exclusive(base_dir, timeout: float):
    """EXCLUSIVE claim of the admission barrier for the duration of the
    block (a database restore): waits up to *timeout* seconds for shared
    claims to drain. Yields False when they did not — scanners are still
    mid-work and the caller must refuse. Raises OSError on a broken lock
    storage."""
    with _held_lock(base_dir, ADMISSION_LOCK_NAME, shared=False,
                    timeout=timeout) as held:
        yield held


def held_scan_locks(base_dir) -> list:
    """Names of scan locks some process holds right now (per-file, the
    whole-library lock and the sweep lock; the admission lock itself is
    not probed — a restore holding it probes for the others). Only real
    flock contention counts as "held". EVERY other failure — the lock
    directory cannot be created or listed, a lock file cannot be opened,
    a flock error that is not contention — raises OSError with its errno:
    a lock storage that cannot be probed is a probe failure the caller must
    report as such (503 with the errno), never as "held" (round-4 fix 4)."""
    lock_dir = scan_lock_dir(base_dir)
    # os.listdir propagates EACCES/EIO where Path.glob silently yields nothing
    # (round-5 fix 5): an unlistable lock directory is a probe failure.
    entries = sorted(lock_dir / name for name in os.listdir(lock_dir) if name.endswith(".lock"))
    held = []
    for entry in entries:
        if entry.stem == ADMISSION_LOCK_NAME:
            continue
        fh = open(entry, "a+")
        try:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as e:
            if not is_lock_contention(e):
                raise
            held.append(entry.stem)
        finally:
            fh.close()
    return held

# Errnos that mean the source could not be removed.  After a successful copy,
# these are treated as "source retained" rather than a fatal failure.
RETAIN_ERRNOS = {errno.EACCES, errno.EPERM, errno.EROFS}

# Errnos for which os.rename() and friends can fall back to a copy+unlink.
FALLBACK_ERRNOS = {errno.EXDEV, errno.EACCES, errno.EPERM, errno.EROFS, errno.EBUSY}


def unique_target(dst: Path) -> Path:
    """Return a path that does not collide with an existing file.

    Never clobbers an existing file: if ``dst`` exists, append a timestamp,
    then try _1 .. _999 suffixes if even the timestamped name exists.
    (An ``exists()`` probe — fine for a name nobody races for, such as the
    put-back of a moved-aside file; the move helper itself publishes with
    no-replace primitives only, see :func:`relocate`.)
    """
    for candidate in _name_candidates(dst):
        if not candidate.exists():
            return candidate
    # Should be impossible in practice, but raise a clear error if it happens.
    raise OSError(errno.EEXIST, f"could not find unique target for {dst}")


def _name_candidates(dst: Path, sibling_suffix: "str | None" = None):
    """Final-name candidates for a publication under ``dst``: ``dst`` itself,
    then (with *sibling_suffix*) ``<stem><suffix><ext>`` — e.g. the
    ``name (restored).ext`` an approval restores to when a new arrival
    occupies the original path — then ``<stem>_<ts><ext>`` and
    ``<stem>_<ts>_<i><ext>`` for i in 1..999 (round-6 fix 1)."""
    yield dst
    if sibling_suffix:
        yield dst.with_name(f"{dst.stem}{sibling_suffix}{dst.suffix}")
    ts = int(time.time())
    yield dst.with_name(f"{dst.stem}_{ts}{dst.suffix}")
    for i in range(1, 1000):
        yield dst.with_name(f"{dst.stem}_{ts}_{i}{dst.suffix}")


def _staging_name(final: Path, src: Path) -> Path:
    """A staging name beside *final* that no other action can share: derived
    from a hash of the FULL source path plus a random suffix — never a bare
    basename, which made two concurrent quarantines of ``a/same.mkv`` and
    ``b/same.mkv`` copy into the same ``same.mkv.sspart`` and clobber each
    other (round-6 fix 1)."""
    digest = hashlib.sha256(os.fsencode(str(src))).hexdigest()[:16]
    return final.with_name(f".{final.name[:80]}.{digest}.{secrets.token_hex(6)}.sspart")


def _hash_of(path: Path) -> "str | None":
    """Sampled hash of the file AT *path* through a fresh descriptor, or
    None when it cannot be read (treated as a mismatch by callers)."""
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return None
    try:
        return partial_content_hash_fd(fd, os.fstat(fd).st_size)
    except OSError:
        return None
    finally:
        os.close(fd)


def _copy_from_fd(fd: int, size: int, staging: Path, st: os.stat_result) -> None:
    """Copy *size* bytes FROM THE OPEN DESCRIPTOR *fd* (pread, position
    left alone) into a freshly created exclusive *staging* file, then fsync
    it and give it the pinned inode's mode and timestamps (as copy2 did:
    the stale auto-reject verifies the quarantine copy against the row's
    size and mtime). Raises on any I/O failure; the caller removes the
    staging file (round-6 fix 1)."""
    with open(staging, "xb") as out:
        off, chunk = 0, 1 << 20
        while off < size:
            data = os.pread(fd, min(chunk, size - off), off)
            if not data:
                raise OSError(errno.EIO, f"short read from the pinned descriptor at {off}")
            out.write(data)
            off += len(data)
        out.flush()
        os.fsync(out.fileno())
        try:
            os.fchmod(out.fileno(), _stat.S_IMODE(st.st_mode))
        except OSError:  # pragma: no cover - filesystem without chmod
            pass
        os.utime(out.fileno(), ns=(st.st_atime_ns, st.st_mtime_ns))


def _put_back(aside: Path, path: Path, suffix: str = " (restored)") -> Path:
    """Put a CAPTURED file (``aside``) back under *path* — never over a
    newer file that took the name meanwhile (round-7 fix 1). Returns the
    path the file ended at: *path* itself, or ``<stem><suffix><ext>`` (then
    ``<stem>_<ts>[_i]<ext>``) when the name is occupied. Raises OSError when
    no name is free or the filesystem refuses the move — the aside then
    stays where it is, a recoverable name the caller reports.

    No-clobber move, in order: ``renameat2(RENAME_NOREPLACE)`` where the
    libc and filesystem have it; else a hard link (EEXIST when the name is
    taken) and the aside is unlinked only once the link exists. There is
    deliberately NO third way: a name reserved with O_CREAT|O_EXCL and then
    renamed over is an unconditional rename onto a placeholder that can
    cease to belong to this operation (round-8 fix 1) — where the
    filesystem offers neither primitive the put-back fails and the aside
    stays where it is."""
    for candidate in _name_candidates(path, suffix):
        moved, _gone = _move_noreplace(aside, candidate)
        if moved:
            return candidate
    raise OSError(errno.EEXIST, f"could not find a free name to put {aside.name} back as {path}")


def _move_noreplace(aside: Path, target: Path) -> "tuple[bool, bool]":
    """Move *aside* onto *target* unless that name is taken: ``(True,
    source_gone)`` when moved (*source_gone* False when the old name is a
    hard link that could not be removed — both names then hold the file),
    ``(False, False)`` when the name is taken. Any other failure — the
    filesystem offers no no-replace primitive here (EXDEV, EPERM, EACCES,
    EROFS, EIO...) — raises OSError with its errno and the aside stays
    where it is: the caller must not fall back to an overwrite-capable
    primitive (round-8 fix 1). See _put_back for the two ways."""
    rc = _rename_noreplace(aside, target)
    if rc is not None:
        return rc, rc
    try:
        os.link(aside, target)
    except FileExistsError:
        return False, False
    try:
        aside.unlink()
    except OSError as e:
        log.warning("could not remove %s after linking it as %s (%s); both names kept",
                    aside, target, e)
        return True, False
    return True, True


_RENAME_NOREPLACE = 1
_AT_FDCWD = -100
_renameat2 = None                    # the bound libc renameat2; None = absent / not bound yet
_renameat2_checked = False


def _rename_noreplace(src: Path, dst: Path) -> "bool | None":
    """``renameat2(RENAME_NOREPLACE)`` through ctypes: True = renamed,
    False = the name *dst* is taken (EEXIST/ENOTEMPTY), None = not usable
    here (no libc ``renameat2``, ENOSYS/EINVAL/EOPNOTSUPP on this kernel or
    filesystem), when the caller falls back to ``link()`` + ``unlink()``."""
    global _renameat2, _renameat2_checked
    if not _renameat2_checked:
        _renameat2_checked = True
        try:
            fn = ctypes.CDLL(None, use_errno=True).renameat2
            fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int,
                           ctypes.c_char_p, ctypes.c_uint]
            fn.restype = ctypes.c_int
            _renameat2 = fn
        except (OSError, AttributeError):
            _renameat2 = None
    if _renameat2 is None:
        return None
    rc = _renameat2(_AT_FDCWD, os.fsencode(src), _AT_FDCWD, os.fsencode(dst),
                    _RENAME_NOREPLACE)
    if rc == 0:
        return True
    return False if ctypes.get_errno() in (errno.EEXIST, errno.ENOTEMPTY) else None


ASIDE_PREFIX = ".safescanarr-aside."
RESTORED_SUFFIX = " (restored)"
ARRIVED_SUFFIX = " (arrived-during-move)"


def aside_name(src: Path) -> Path:
    """``<dir>/.safescanarr-aside.<hash-of-path>.<rand>`` beside *src* —
    the same directory, so the capture is one atomic rename on the same
    filesystem; the random suffix keeps two captures of one path apart."""
    digest = hashlib.sha256(os.fsencode(str(src))).hexdigest()[:16]
    return src.with_name(f"{ASIDE_PREFIX}{digest}.{secrets.token_hex(6)}")


def captured_is_pinned(path: Path, fd: int, size: int, mtime: float,
                       scan_hash: str) -> "str | None":
    """The ownership check of a capture (round-7 fix 1): the file now at
    *path* — moved there by rename an instant ago — IS the pinned
    descriptor's file and still the analyzed bytes: same inode, fstat
    size/mtime as analyzed (mtime within 1 s like every fingerprint check)
    and the sampled hash through the descriptor still the analyzed one.
    None when all hold, else the reason (the caller puts the captured file
    back — it is a replacement that arrived before the capture)."""
    try:
        named, st = os.stat(path), os.fstat(fd)
    except OSError as e:
        return f"stat of the captured file failed ({e.strerror})"
    if (named.st_dev, named.st_ino) != (st.st_dev, st.st_ino):
        return "the captured file is not the pinned (analyzed) one"
    if st.st_size != size or abs(st.st_mtime - mtime) > 1:
        return "the pinned file itself changed (size or mtime)"
    if not scan_hash or partial_content_hash_fd(fd, st.st_size) != scan_hash:
        return "the captured file's sampled hash is not the analyzed one"
    return None


def looks_deletable(directory: Path) -> bool:
    """Advisory check: True if the directory appears writable/deletable."""
    return os.access(directory, os.W_OK | os.X_OK)


def _pinned(st: os.stat_result, analyzed) -> bool:
    """True while fstat(*st*) still shows the analyzed fingerprint
    (size, mtime, inode, device) of *analyzed*."""
    return (st.st_size, st.st_mtime, st.st_ino, st.st_dev) == (
        analyzed.size, analyzed.mtime, analyzed.ino, analyzed.dev)


def _path_names_pinned(fd: int, src: Path, analyzed) -> "str | None":
    """The source-removal precondition (round-6 fix 1): the open descriptor
    still shows the analyzed fingerprint AND the PATH *src* still resolves
    to that same inode. Returns None when both hold, else the reason they
    do not (the caller then keeps both files and reports it)."""
    try:
        st = os.fstat(fd)
    except OSError as e:
        return f"fstat of the pinned descriptor failed ({e.strerror})"
    if not _pinned(st, analyzed):
        return "the pinned file itself changed (size, mtime or inode)"
    try:
        named = os.stat(src)
    except FileNotFoundError:
        return "gone"                # nothing left to remove: not a replacement
    except OSError as e:
        return f"stat of the source path is indeterminate ({e.strerror})"
    if (named.st_ino, named.st_dev) != (st.st_ino, st.st_dev):
        return "a replacement landed at the source path"
    if (named.st_size, named.st_mtime) != (st.st_size, st.st_mtime):
        return "the source path's size/mtime differ from the pinned file"
    return None


def relocate(src: Path, dst: Path, *, verify: bool = True, analyzed=None,
             sibling_suffix: "str | None" = None,
             notices: "list | None" = None,
             on_capture=None) -> tuple[Path, str]:
    """Move ``src`` to ``dst`` with robust cross-device / read-only handling,
    under the owned-name contract of round-7 fix 1 as tightened in round-8
    fix 1: every PUBLICATION is a no-replace step, a name this operation
    vacated is never touched again, and a file captured before a failure is
    PRESERVED under its recovery name and reported — never consumed by a
    put-back, never unlinked.

    The source is pinned by ONE open read-only descriptor for the whole
    operation (*analyzed* supplies it — anything with ``fd``, ``size``,
    ``mtime``, ``ino``, ``dev`` and ``scan_hash``; otherwise it is opened
    here and its sampled hash taken as the version to reproduce).

      1. ``dst.parent`` exists (OSError propagates). The FINAL name —
         ``dst``, or (with *sibling_suffix*) ``<stem><suffix><ext>``, or
         ``<stem>_<ts>[_i]<ext>`` — is taken with a no-replace primitive
         only (``renameat2(RENAME_NOREPLACE)``, else ``link()`` +
         ``unlink()`` of the owned source name): a publication can never
         replace a file it did not create, and there is no placeholder
         reservation whose ownership could lapse. A name that is taken
         makes the next candidate be tried.
      2. Same filesystem: ``src`` itself is published that way — atomic —
         and the published file is verified to BE the pinned one (inode,
         fingerprint, sampled hash). A replacement that took the name in
         the instants before the publication is put back (``_put_back``,
         never over a newer file) and SourceChanged is raised; the
         published name is vacated by that put-back and never touched
         again.
      3. Cross-device / undeletable-source fallback (EXDEV, EACCES, EPERM,
         EROFS, EBUSY): the source NAME is first CAPTURED — renamed to
         ``<dir>/.safescanarr-aside.<hash>.<rand>``, an atomic snapshot of
         whatever the name held (*on_capture*, when given, is told that
         recovery name) — and the capture verified to be the pinned file
         (inode, fingerprint, sampled hash through the descriptor). A
         captured REPLACEMENT is put back, never over a newer arrival (it
         is then left as ``name (arrived-during-move).ext``) and
         SourceChanged is raised: nothing was published. The verified
         bytes are then copied FROM THE DESCRIPTOR (which IS the aside's)
         into a unique staging file, fsynced, hash-verified and published
         with the same no-replace step; only then is the aside — ours,
         nothing else writes to it — unlinked. A capture refused by a
         read-only directory (EACCES/EPERM/EROFS) is the copy-only path:
         COPIED_SOURCE_KEPT; ENOENT at the capture means nothing was left
         to remove: MOVED. A file that took the source name while the
         analyzed one sat in the aside is left in place and the verified
         copy kept: REPLACEMENT_ARRIVED.

    Ownership (round-8 fix 1): this operation owns the staging name (until
    vacated) and the aside (until put back, unlinked, or — after a
    failure — released to the operator under its recovery name). It never
    owns a name it vacated, so exception cleanup touches only the staging
    file.

    Failure after the capture (EIO, a verification failure, a publication
    that the filesystem refuses, an aside that cannot be unlinked): the
    analyzed file is NOT put back — a put-back moves it to a name that may
    be occupied and loses the one name this operation verifiably owns. It
    is PRESERVED as the aside, the raised OSError names that path, the
    caller's *notices* list receives the same text for the row, and the
    log says it. Nothing exists at the destination.

    Contract: on success, the returned path is complete and valid (the
    *notices* list, when given, carries every caveat — a kept aside, a
    source name that could not be removed — as text for the row). On
    raise, nothing is published, the source is unchanged (nothing was
    captured) or PRESERVED under the recovery name the error names.
    """
    if not isinstance(src, Path):
        src = Path(src)
    if not isinstance(dst, Path):
        dst = Path(dst)

    def _note(text: str) -> None:
        if notices is not None:
            notices.append(text)

    dst.parent.mkdir(parents=True, exist_ok=True)
    own_fd = analyzed is None
    fd = os.open(src, os.O_RDONLY) if own_fd else analyzed.fd
    aside = None            # the captured file under its owned recovery name
    staging = None          # our staging name, until vacated by publication
    try:
        st = os.fstat(fd)
        if own_fd:
            analyzed = _Pinned(fd, st, partial_content_hash_fd(fd, st.st_size))
        elif not _pinned(st, analyzed):
            raise SourceChanged(f"the pinned descriptor of {src} no longer shows the analyzed fingerprint")
        expected = analyzed.scan_hash
        if _path_names_pinned(fd, src, analyzed) not in (None, "gone"):
            raise SourceChanged(f"{src} no longer names the pinned (analyzed) file; no action taken")
        src_size = st.st_size

        # Publication, same filesystem: one no-replace step per candidate.
        final = None
        source_gone = True
        cross_device = None
        for candidate in _name_candidates(dst, sibling_suffix):
            try:
                moved, source_gone = _move_noreplace(src, candidate)
            except OSError as e:
                if e.errno not in FALLBACK_ERRNOS:
                    raise
                cross_device = e          # the kernel's answer for this filesystem pair
                break
            if moved:
                final = candidate
                break
        if final is not None:
            why = captured_is_pinned(final, fd, analyzed.size, analyzed.mtime, expected)
            if why is not None:
                # The name held a replacement when the publication ran: put
                # it back where it came from, never over a newer file. From
                # here on the published name is NOT OURS — whatever happens
                # to it, the cleanup below must not touch it.
                try:
                    back = _put_back(final, src, ARRIVED_SUFFIX)
                except OSError as pe:
                    raise SourceChanged(
                        "the file moved by name was not the pinned (analyzed) version ("
                        + why + f"); it could not be put back ({pe.strerror}) and is kept at "
                        + str(final) + "; nothing of the analyzed file was moved") from pe
                raise SourceChanged(
                    "the file moved by name was not the pinned (analyzed) version ("
                    + why + "); it was moved back"
                    + (" and nothing was moved" if back == src
                       else f" as {back} — the original name was taken meanwhile — and nothing was moved"))
            if not source_gone:
                # link()+unlink() publication: the old name is a hard link
                # to the published file that could not be removed.
                text = (f"the source name {src} could not be removed after the copy was "
                        f"published at {final}; both names hold the file")
                log.warning("relocate: %s", text)
                _note(text)
                return final, COPIED_SOURCE_KEPT
            return final, MOVED
        if cross_device is None:
            raise OSError(errno.EEXIST, f"could not find a free name for {dst}")
        try:
            free = shutil.disk_usage(dst.parent).free
        except OSError as e:
            raise OSError(errno.EIO, f"cannot check free space on {dst.parent}: {e}")
        if free < src_size * 1.1:
            raise OSError(
                errno.ENOSPC,
                f"insufficient free space in {dst.parent}: need {src_size * 1.1:.0f} bytes, "
                f"have {free} bytes",
            )
        # Cross-device: CAPTURE the source name first, then copy from the
        # aside's pinned descriptor (round-7 fix 1). Whatever the name
        # held at the rename instant is now ours to inspect undisturbed.
        retained = False
        try:
            candidate = aside_name(src)
            os.rename(src, candidate)
        except FileNotFoundError:
            candidate = None        # nothing at the name to remove: the pinned bytes are still copied
        except OSError as e:
            if e.errno not in RETAIN_ERRNOS:
                raise
            candidate = None        # a read-only/protected directory: copy-only, source retained
            retained = True
        aside = candidate
        if aside is not None:
            if on_capture is not None:
                on_capture(aside)
            why = captured_is_pinned(aside, fd, analyzed.size, analyzed.mtime, expected)
            if why is not None:
                # A REPLACEMENT arrived BEFORE the capture: it is the aside.
                # It is not a recovery copy of the analyzed file but somebody
                # else's live media — put it back, never over a newer arrival;
                # nothing is published.
                back = _put_back(aside, src, ARRIVED_SUFFIX)
                aside = None         # vacated by the put-back: no longer ours
                raise SourceChanged(
                    f"the source path no longer named the analyzed file when it was captured ({why}); "
                    + ("the replacement was put back in place" if back == src
                       else f"the replacement was left as {back} because the original name was taken meanwhile")
                    + " and nothing was moved")
        staging = _staging_name(dst, src)
        _copy_from_fd(fd, src_size, staging, st)
        copied = staging.stat()
        if verify and copied.st_size != src_size:
            raise OSError(errno.EIO, f"short copy: {copied.st_size} != {src_size}")
        if verify and _hash_of(staging) != expected:
            raise OSError(errno.EIO, "copy verification failed: the staged copy's sampled hash "
                                     "is not the pinned (analyzed) version")
        published = None
        for candidate in _name_candidates(dst, sibling_suffix):
            try:
                moved, staging_gone = _move_noreplace(staging, candidate)
            except OSError as e:
                raise OSError(e.errno, f"cannot publish the staged copy as {candidate}: {e.strerror}") from e
            if staging_gone:
                staging = None      # vacated: the name is no longer ours
            if moved:
                published = candidate
                break
        if published is None:
            raise OSError(errno.EEXIST, f"could not find a free name for {dst}")
        if staging is not None:
            # link()+unlink() publication whose unlink of the old name
            # failed: a hard link to the published file lingers under our
            # own staging name. Reported; the cleanup may still remove it.
            text = (f"the staging name {staging} could not be removed after the copy was "
                    f"published at {published}; it is a hard link to the published file")
            log.warning("relocate: %s", text)
            _note(text)
        if retained:
            log.warning("relocate could not capture %s for removal (read-only or protected "
                        "directory); source retained in library, copy at %s", src, published)
            return published, COPIED_SOURCE_KEPT
        if aside is not None:
            # The aside is OURS (verified above; nothing else writes to
            # it): the only unlink of this operation, and never a live name.
            try:
                aside.unlink()
            except OSError as e:
                text = (f"the captured source could not be removed after the copy was published "
                        f"at {published}; it is kept as a recoverable copy at {aside} (errno {e.errno})")
                log.warning("relocate: %s (%s)", text, e.strerror)
                _note(text)
                aside = None         # released under its recovery name: reported, kept
                return published, COPIED_SOURCE_KEPT
            aside = None             # vacated
        present, err = _path_present(src)
        if present or err is not None:
            # A new file took the source name while the analyzed one sat
            # in the aside (or stat of the name is indeterminate): it is
            # left alone, the verified copy is kept and the caller reports it.
            text = (f"a new file took {src} while the analyzed version was copied; it is left in "
                    f"place and the verified copy kept at {published}")
            log.warning("relocate published %s but %s is %s; the file there is left in place "
                        "and the verified copy kept", published, src,
                        "occupied by a newer file" if present else "indeterminate (stat errno %s)" % err)
            _note(text)
            return published, REPLACEMENT_ARRIVED
        return published, MOVED
    except BaseException as e:
        if staging is not None:
            # Our own name (random suffix, nothing else writes to it): the
            # only name the cleanup may remove.
            try:
                staging.unlink(missing_ok=True)
            except OSError:
                pass
        if aside is not None:
            # PRESERVED (round-8 fix 1): the analyzed file stays under the
            # recovery name this operation verifiably owns — never put back
            # (a put-back could collide, and would hide where the bytes
            # are), never unlinked. The error, the caller's notices and the
            # log all name the path.
            text = (f"nothing was published; the analyzed file is PRESERVED under its recovery "
                    f"name {aside} (the original name {src} is free)")
            _note(text)
            log.error("relocate of %s failed (%s) after the capture; %s", src, e, text)
            if type(e) is OSError:
                raise OSError(e.errno, f"{e.strerror}; {text}") from e
        raise
    finally:
        if own_fd:
            os.close(fd)
def _path_present(path: Path) -> "tuple[bool, int | None]":
    """(present, errno) for *path*: (True, None) it exists, (False, None) a
    confirmed ENOENT, (False, errno) an indeterminate error."""
    try:
        os.stat(path)
        return True, None
    except FileNotFoundError:
        return False, None
    except OSError as e:
        return False, e.errno


class _Pinned:
    """The minimal 'analyzed file' relocate() needs when no caller supplies
    one: the fingerprint and sampled hash of the descriptor it opened."""
    __slots__ = ("fd", "size", "mtime", "ino", "dev", "scan_hash")

    def __init__(self, fd, st, scan_hash):
        self.fd, self.size, self.mtime = fd, st.st_size, st.st_mtime
        self.ino, self.dev, self.scan_hash = st.st_ino, st.st_dev, scan_hash
