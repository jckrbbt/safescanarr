#!/usr/bin/env python3
"""
safescanarr/scanner.py v0.6

State machine:
  max_confidence < zone_auto_approve  → approved  (auto, no review needed)
  zone_auto_approve ≤ conf < zone_quarantine → pending (review queue)
  zone_quarantine ≤ conf < zone_auto_reject  → quarantined (video moved)
  conf ≥ zone_auto_reject             → rejected

Rejected items are *moved to quarantine* by every background scan (queue
children, scheduled and CLI full scans, arr-triggered ``--file`` scans,
requeues) — never deleted, even with ``delete_on_reject`` set (round-5 fix
1): an automatic "rejected" outcome is a reversible move, and the permanent
deletion (with the arr blocklist/re-search flow) is an operator action —
the UI reject button, or the stale-quarantine auto-reject the operator
configured — carried out under the per-path lock with the row revision and
the analyzed fingerprint re-verified through the open descriptor.
"""

import argparse
import contextlib
import errno as _errno
import hashlib
import json
import logging
import os
import secrets
import stat
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

# Derive the app directory from this file so the code works from any checkout
# location (and keeps working for existing /opt/safescanarr installs).
_APP_DIR = Path(__file__).resolve().parent
if str(_APP_DIR) not in sys.path:
    sys.path.insert(0, str(_APP_DIR))

import arr
import fileops
from config import Config as _ConfigClass
from database import Database, _UNCHECKED
from fileops import (ADMISSION_LOCK_NAME, ARRIVED_SUFFIX, COPIED_SOURCE_KEPT, MOVED,
                     REPLACEMENT_ARRIVED, RESTORED_SUFFIX, RETAIN_ERRNOS, SourceChanged,
                     _put_back, aside_name, captured_is_pinned, file_lock_name,
                     partial_content_hash_fd, relocate, scan_lock, scan_lock_dir,
                     acquire_lock, admission_shared)
from pathutil import is_within, sheet_filename
import webhook

# When run as subprocess from entrypoint, stdout is redirected to the log file
# by the parent process. Just log to stdout — no FileHandler needed.
_root = logging.getLogger()
if not _root.handlers:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        handlers=[logging.StreamHandler(sys.stdout)],
    )
log = logging.getLogger(__name__)

VIDEO_EXTENSIONS = {
    ".mp4", ".mkv", ".avi", ".mov", ".wmv", ".m4v",
    ".flv", ".webm", ".ts", ".mpg", ".mpeg",
}


def is_video(path: Path) -> bool:
    return path.suffix.lower() in VIDEO_EXTENSIONS


def file_fingerprint(path: Path) -> tuple:
    stat = path.stat()
    return path.name, stat.st_size, stat.st_mtime


def partial_content_hash(video: Path) -> str:
    """sha256 over the first and the last 1 MiB of the file (the whole file
    when it is smaller): a cheap version identity of the analyzed bytes
    that a same-size replacement with a restored mtime cannot fake
    (round-2 fix 2)."""
    fd = os.open(video, os.O_RDONLY)
    try:
        return partial_content_hash_fd(fd, os.fstat(fd).st_size)
    finally:
        os.close(fd)


class AnalyzedFile:
    """The analyzed bytes, pinned by ONE open descriptor (round-5 fix 2).

    The file is opened once (``O_RDONLY``) before anything is read from it
    and the descriptor is held until the action is over.  ``fstat(fd)`` is
    the analyzed fingerprint (size, mtime, inode, device) and the sampled
    hash is computed through the descriptor.  Every later check compares
    against it, and the move/delete on the path happens while it is held:
    a replacement that arrives at the path can no longer be mistaken for
    the analyzed file — it is either left in place (operation aborted) or,
    if it slipped between the last check and the move, put back by the
    post-move verification.  The descriptor is also what keeps the analyzed
    inode alive: an arr that unlinks and renames over the path does not
    free it until the scan is done with it.
    """

    __slots__ = ("path", "fd", "size", "mtime", "ino", "dev", "scan_hash")

    def __init__(self, video: Path):
        self.path = video
        self.fd = os.open(video, os.O_RDONLY)
        try:
            st = os.fstat(self.fd)
            self.size, self.mtime = st.st_size, st.st_mtime
            self.ino, self.dev = st.st_ino, st.st_dev
            self.scan_hash = partial_content_hash_fd(self.fd, st.st_size)
        except BaseException:
            os.close(self.fd)
            raise

    def unchanged(self) -> bool:
        """True while the path still names the analyzed inode with the
        analyzed bytes: the descriptor's (size, mtime, inode, device) are
        as recorded, ``stat(path)`` resolves to that same inode, and the
        sampled hash through the descriptor is the analyzed one (an
        in-place edit that restored size and mtime still fails here)."""
        try:
            st = os.fstat(self.fd)
            if (st.st_size, st.st_mtime, st.st_ino, st.st_dev) != (
                    self.size, self.mtime, self.ino, self.dev):
                return False
            named = os.stat(self.path)
            if (named.st_ino, named.st_dev) != (self.ino, self.dev):
                return False            # the path names a replacement now
            return partial_content_hash_fd(self.fd, st.st_size) == self.scan_hash
        except OSError:
            return False

    def close(self) -> None:
        if self.fd >= 0:
            try:
                os.close(self.fd)
            finally:
                self.fd = -1


def _fingerprint_unchanged(analyzed: AnalyzedFile) -> bool:
    """True when the file is still exactly what was hashed at scan start
    (checked through the analyzed descriptor, round-5 fix 2)."""
    return analyzed.unchanged()


class ActionError(Exception):
    """The action on the analyzed file was not carried out as planned; the
    message is recorded on the row (round-5 fix 2)."""


def delete_verified(path: Path, size, mtime, scan_hash, before_unlink=None,
                    preserved: "list | None" = None) -> str:
    """DELETE *path* only when it is the analyzed version (round-5 fix 2,
    round-6 fix 1, round-7 fix 1, round-8 fix 2). *size*, *mtime* and
    *scan_hash* are the row's record of the bytes that were analyzed; a row
    without a hash cannot be verified and is never deleted.

    The owned-aside sequence — never a check-then-unlink on the live name:
    the file is pinned by one open descriptor (fstat size/mtime), the NAME
    is captured by an atomic rename to ``<dir>/.safescanarr-aside.<hash>.<rand>``
    (whatever the name held at that instant is now ours), and the capture is
    verified to BE the pinned analyzed bytes: same inode, fstat size/mtime
    as recorded, and the sampled hash through the descriptor. Only the
    verified aside is unlinked. A captured replacement (one that landed at
    the name before the capture) is put back — never over a newer arrival,
    as ``name (arrived-during-move).ext`` when the name was taken meanwhile —
    and nothing is deleted. The descriptor is held throughout.

    *before_unlink* (round-8 fix 2) is THE serialization point between an
    operator's published intent and the irreversible step: called with the
    verified capture in hand and the descriptor still held, right before
    the unlink. When it returns False — an approval was recorded after the
    capture — the verified aside is put back (no-replace) and "cancelled"
    is returned: nothing is deleted, and the caller delivers the approval.

    An aside that cannot be unlinked is PRESERVED under its recovery name
    (round-8 fix 1) — never put back, never unlinked by a later cleanup —
    the error names it, and *preserved* (a list, when given) receives its
    path so the caller can record where the analyzed bytes are.

    Returns "deleted" (the analyzed inode is gone), "absent" (ENOENT:
    nothing was there to delete), "changed" (the path is not the analyzed
    version: left untouched), "cancelled" (an approval won the race: put
    back) or "retained" (EACCES/EPERM/EROFS at the capture: the directory
    does not allow it; the caller quarantines instead)."""
    if not scan_hash or size is None:
        return "changed"                 # unverified bytes are never deleted
    try:
        fd = os.open(path, os.O_RDONLY)
    except FileNotFoundError:
        return "absent"
    except OSError as e:
        if e.errno in RETAIN_ERRNOS:
            return "retained"
        raise
    try:
        st = os.fstat(fd)
        if st.st_size != size or abs(st.st_mtime - mtime) > 1:
            return "changed"             # not the recorded version: not even captured
        try:
            aside = aside_name(path)
            os.rename(path, aside)       # atomic capture, same filesystem
        except FileNotFoundError:
            return "absent"              # the name vanished: nothing to delete
        except OSError as e:
            if e.errno in RETAIN_ERRNOS:
                return "retained"
            raise
        why = captured_is_pinned(aside, fd, size, mtime, scan_hash)
        if why is not None:
            try:
                back = _put_back(aside, path, ARRIVED_SUFFIX)
            except OSError as pe:
                # Nothing is deleted; the displaced file stays under the
                # recoverable aside name, which is reported.
                log.error("delete of %s refused: %s; the replacement could not be put back (%s) "
                          "and is kept at %s", path, why, pe.strerror, aside)
                return "changed"
            log.warning("delete of %s refused: %s; the replacement was put back%s",
                        path, why, "" if back == path else f" as {back} (the name was taken meanwhile)")
            return "changed"
        if before_unlink is not None and not before_unlink():
            # An approval was recorded after the capture (round-8 fix 2):
            # the irreversible step does not happen; the VERIFIED analyzed
            # bytes go back, never over an arrival.
            try:
                back = _put_back(aside, path, RESTORED_SUFFIX)
            except OSError as pe:
                _keep(preserved, aside)
                log.error("delete of %s cancelled by an approval, but the verified aside could not "
                          "be put back (%s); it is PRESERVED at %s", path, pe.strerror, aside)
                return "cancelled"
            log.info("delete of %s cancelled: an approval was recorded after the capture; the "
                     "verified file was put back%s", path,
                     "" if back == path else f" as {back} (the name was taken meanwhile)")
            return "cancelled"
        try:
            aside.unlink()
        except OSError as e:
            # PRESERVED (round-8 fix 1): our verified file could not be
            # removed. It stays under the recovery name — never a put-back
            # that could collide, never a later unlink — and the error
            # says where it is.
            _keep(preserved, aside)
            log.error("could not remove the captured %s (errno %d: %s); it is PRESERVED at %s "
                      "and nothing was deleted", path, e.errno, e.strerror, aside)
            raise OSError(e.errno, f"could not remove the captured file (errno {e.errno}: "
                                   f"{e.strerror}); it is PRESERVED at {aside} and nothing "
                                   f"was deleted") from e
        return "deleted"
    finally:
        os.close(fd)


def _keep(preserved: "list | None", aside: Path) -> None:
    """Hand a PRESERVED recovery name to the caller (round-8 fix 1)."""
    if preserved is not None:
        preserved.append(aside)


def scan_folder(folder: Path) -> list:
    videos = []
    if not folder.exists():
        log.warning("Watched folder does not exist: %s", folder)
        return videos
    for f in folder.rglob("*"):
        if f.is_file() and is_video(f):
            videos.append(f)
    return videos


def get_vcsi_bin() -> str:
    venv_bin = Path(sys.executable).parent
    vcsi_bin = venv_bin / "vcsi"
    if not vcsi_bin.exists():
        log.critical("vcsi not found at %s", vcsi_bin)
        sys.exit(1)
    return str(vcsi_bin)


# ---------------------------------------------------------------------------
# VCS generation
# ---------------------------------------------------------------------------

def generate_vcs(video_path: Path, output_dir: Path, cfg, db: Database) -> bool:
    output_dir.mkdir(parents=True, exist_ok=True)
    out_file = output_dir / sheet_filename(video_path)

    cmd = [
        get_vcsi_bin(),
        str(video_path),
        "-t",
        "-g", cfg.VCS_GRID,
        "-o", str(out_file),
    ] + list(cfg.VCSI_EXTRA_ARGS)

    log.info("Generating contact sheet: %s", video_path.name)
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=cfg.VCSI_TIMEOUT_SECONDS,
        )
        if result.returncode != 0:
            log.error("vcsi failed for %s:\n%s", video_path, result.stderr)
            db.record_error(str(video_path), result.stderr)
            return False
        log.info("Contact sheet saved: %s", out_file)
        return True
    except subprocess.TimeoutExpired:
        log.error("vcsi timed out for %s", video_path)
        db.record_error(str(video_path), "vcsi timeout")
        return False


# ---------------------------------------------------------------------------
# NSFW analysis
# ---------------------------------------------------------------------------

def analyse_video_file(video_path: Path, cfg) -> dict:
    """Extract frames and run NSFW detection. Returns result dict."""
    try:
        from nudenet_scanner import analyse_video
        return analyse_video(
            str(video_path),
            threshold=cfg.NUDENET_THRESHOLD,
            num_frames=cfg.NUDENET_FRAMES,
        )
    except Exception as e:
        log.error("NSFW analysis error: %s", e)
        return {"flagged": False, "labels": [], "max_conf": 0.0, "error": str(e)}


def determine_state(max_conf: float, cfg) -> str:
    """Map a max NSFW confidence score onto a review state.

      conf >= zone_auto_reject   → "rejected"
      conf >= zone_quarantine    → "quarantined" (video moved to quarantine)
      conf >= zone_auto_approve  → "pending"     (manual review queue)
      otherwise                  → "approved"    (auto-approved)

    How a "rejected" verdict is *carried out* (permanent delete vs quarantine)
    is controlled by cfg.DELETE_ON_REJECT, not by this function.
    """
    if max_conf >= cfg.ZONE_AUTO_REJECT:
        return "rejected"
    if max_conf >= cfg.ZONE_QUARANTINE:
        return "quarantined"
    if max_conf < cfg.ZONE_AUTO_APPROVE:
        return "approved"
    return "pending"


# ---------------------------------------------------------------------------
# State actions
# ---------------------------------------------------------------------------

_SOURCE_RETAINED_WARNED = False


def _warn_source_retained_once(directory: Path) -> None:
    """Log a one-per-scan warning that tells the operator source files remain."""
    global _SOURCE_RETAINED_WARNED
    if _SOURCE_RETAINED_WARNED:
        return
    _SOURCE_RETAINED_WARNED = True
    log.warning(
        "Quarantined content remains in the library because the source file "
        "could not be removed (directory %s is not writable/deletable). "
        "Give the container user write+delete access on the media mount, or "
        "accept that SafeScanarr will keep full-size copies in quarantine.",
        directory,
    )


def _bound_relocate(video: Path, analyzed: "AnalyzedFile | None", q_dir: Path,
                    notices: "list | None" = None, captured: "list | None" = None) -> tuple[Path, str]:
    """relocate() bound to the analyzed descriptor (round-5 fix 2, round-6
    fix 1): the shared helper does the whole no-media-loss contract — the
    source is pinned, the bytes copied FROM THE DESCRIPTOR and verified
    against the analyzed sampled hash before a no-replace publication
    (round-8 fix 1), and the source removed only when the PATH still names
    the pinned file. Every caveat of the move — a kept aside, a source
    name that could not be removed — is appended to *notices* (text for
    the row); *captured* receives the recovery name the moment the source
    is captured, so a failure after the capture can record where the
    analyzed bytes are. This wrapper maps relocate's outcomes onto the
    scanner's ActionError vocabulary:
      * the path no longer names the analyzed bytes → no action taken;
      * a replacement moved by name was put back (ACTION-ROLLBACK);
      * a replacement landed at the path during a cross-device copy
        (replacement_arrived_during_move): the replacement stays in place
        and the verified copy stays in quarantine, both reported on the row.
    Without *analyzed* (no descriptor to bind to) it is the plain
    relocate(), which pins its own descriptor."""
    dst = q_dir / video.name
    if analyzed is None:
        return relocate(video, dst, verify=True)
    if not analyzed.unchanged():
        raise ActionError("file changed during analysis; no action taken")
    try:
        moved, outcome = relocate(video, dst, verify=True, analyzed=analyzed,
                                  notices=notices,
                                  on_capture=(None if captured is None
                                              else lambda aside: captured.append(aside)))
    except SourceChanged as e:
        msg = e.strerror or str(e)
        if msg.startswith("the file moved by name"):
            msg = ("ACTION-ROLLBACK: the file moved to quarantine was not the analyzed "
                   "version; it was moved back and nothing was quarantined")
        raise ActionError(msg) from e
    if outcome == REPLACEMENT_ARRIVED:
        raise ActionError(
            f"replacement_arrived_during_move: a new file landed at {video} while the "
            f"analyzed version was copied; the replacement was left in place and the "
            f"verified copy kept in quarantine at {moved}")
    return moved, outcome


def action_quarantine(video_path: Path, cfg, db: Database,
                      abs_path: str, nudenet_result: dict,
                      analyzed: "AnalyzedFile | None" = None,
                      notices: "list | None" = None,
                      captured: "list | None" = None) -> tuple[str, str]:
    """Move video to quarantine folder. Returns (new quarantine path, outcome)."""
    q_dir = Path(cfg.QUARANTINE_DIR)
    q_path, outcome = _bound_relocate(video_path, analyzed, q_dir, notices, captured)
    if outcome == MOVED:
        log.warning("QUARANTINED: %s → %s", abs_path, q_path)
    else:
        log.warning("QUARANTINED (COPIED, SOURCE NOT REMOVED): %s → %s", abs_path, q_path)
        _warn_source_retained_once(video_path.parent)
    _send_webhook(cfg, "quarantined", abs_path, nudenet_result)
    return str(q_path), outcome


def _provenance_covers(prov, size, scan_hash, destination) -> bool:
    """True when *prov* (a parsed move_provenance record) is PROOF that
    SafeScanarr moved exactly this analyzed version (same scan_hash, same
    size) to *destination* (round-8 fix 2). A source-retained or copy-only
    quarantine never wrote provenance, a stale or missing destination does
    not match, and a lossy inference (``quarantine_path`` set, so it must
    have been moved) is never consulted: only the record written by a
    completed, verified move counts."""
    if not isinstance(prov, dict) or size is None or not scan_hash:
        return False
    try:
        same_version = (prov.get("scan_hash") == scan_hash
                        and int(prov.get("size")) == int(size))
    except (TypeError, ValueError):
        return False
    if not same_version or not prov.get("moved_at"):
        return False
    dest = prov.get("destination")
    if destination is None:
        return dest is None and bool(prov.get("deleted"))
    return isinstance(dest, str) and os.path.normpath(dest) == os.path.normpath(str(destination))


def action_reject(video_path: Path, cfg, db: Database,
                  abs_path: str, nudenet_result: dict,
                  sheet_path: Path = None,
                  from_quarantine: bool = False,
                  allow_delete: bool = False,
                  version=None,
                  analyzed: "AnalyzedFile | None" = None,
                  move_provenance=None,
                  before_delete=None,
                  notices: "list | None" = None,
                  preserved: "list | None" = None) -> tuple[str | None, str, list]:
    """Carry out a reject verdict.

    Safe by default: the video is moved to quarantine and the quarantine path is
    returned. Permanent deletion (plus the arr reject / re-search flow) only
    happens when the operator has explicitly enabled ``delete_on_reject`` AND
    the caller holds the ``allow_delete`` authorization (round-5 fix 1):
    *background work never deletes media*. Every automatic scan — queue
    children, scheduled and CLI full scans, arr-triggered ``--file`` scans,
    UI requeues — runs with ``allow_delete=False``: its "rejected" outcome
    is a quarantine MOVE (reversible), and with ``delete_on_reject`` set it
    logs that the permanent deletion needs an operator action. ``allow_delete``
    is True only from operator-driven endpoints — the UI reject button and
    the stale-quarantine auto-reject (an operator-configured policy) — and
    even then only under the per-path lock with the row revision and the
    fingerprint re-verified: *version* is the row's ``(size, mtime,
    scan_hash)`` of the analyzed bytes, and a file that is not that version
    (replaced since the scan, or a legacy row without a hash) is
    quarantined instead of deleted.

    *before_delete* (round-8 fix 2) is delete_verified's final intent check:
    an approval recorded after the capture and before the unlink cancels
    the deletion (the verified file is put back) and the caller delivers
    the approval.

    The *arr flow needs PROOF (round-8 fix 2): *move_provenance* — the
    record a completed, verified move wrote — must cover this exact version
    and, for a copy acted on from quarantine, name that copy as its
    destination; or the analyzed version must have been deleted right here
    (the proof is then made on the spot). Without proof the arr flow, if
    asked for, is METADATA-ONLY (no file deletion in the arr).

    Returns (quarantine_path_or_None, outcome, reports) where outcome is one of
    the fileops MOVED / COPIED_SOURCE_KEPT constants and reports is the list of
    arr reject-flow reports (empty if the arr flow did not run).
    """
    if cfg.DELETE_ON_REJECT and allow_delete:
        verdict = delete_verified(video_path, *(version or (None, None, None)),
                                  before_unlink=before_delete, preserved=preserved)
        if verdict == "cancelled":
            raise ActionError("REJECTED (delete cancelled): an approval was recorded after the "
                              "capture; the verified file was put back and nothing was deleted")
        if verdict == "deleted" or verdict == "absent":
            if verdict == "deleted":
                log.warning("REJECTED (deleted): %s", video_path)
            # The arr metadata flow is issued only when the analyzed version
            # was actually moved by us (deleted here, or quarantined to the
            # copy that was acted on) — never when the file is merely absent
            # locally — and arr.reject_in_arr re-verifies that the arr's own
            # file record still matches the analyzed size/path (round-6
            # fix 2). The proof is the deletion itself, or the move
            # provenance of the copy from quarantine (round-8 fix 2): a
            # copy-only or source-retained quarantine is never proof.
            proven = None
            if verdict == "deleted" and not from_quarantine:
                # The library file itself was removed right here: the proof
                # is made on the spot.
                proven = {"moved_at": datetime.now(timezone.utc).isoformat(),
                          "scan_hash": version[2], "size": version[0],
                          "destination": None, "deleted": True}
            elif from_quarantine and _provenance_covers(move_provenance, version[0], version[2],
                                                        video_path):
                # A copy removed from quarantine proves nothing about the
                # library file on its own (a source-retained copy's original
                # never left): only the row's version-bound move record does.
                proven = move_provenance
            reports = []
            if cfg.ARR_BLOCKLIST_ON_REJECT or cfg.ARR_SEARCH_AFTER_REJECT:
                if from_quarantine or verdict == "deleted":
                    # The analyzed version was removed locally by us just
                    # now; the arr DELETE inside additionally needs *proven*
                    # (arr.reject_in_arr withholds it otherwise).
                    reports = arr.reject_in_arr(
                        abs_path, cfg, delete_file_in_arr=True,
                        expected_size=version[0] if version else None,
                        provenance=proven)
                else:
                    log.info("REJECTED: the analyzed file is absent locally and was not "
                             "moved by SafeScanarr; the arr reject flow was not "
                             "attempted: %s", abs_path)
            _send_webhook(cfg, "rejected", abs_path, nudenet_result, reports=reports)
            return None, MOVED, reports
        if verdict == "retained":
            log.warning(
                "REJECTED (delete failed, copying to quarantine): %s (read-only or "
                "protected directory)", video_path,
            )
        else:
            log.warning(
                "REJECTED (quarantined, not deleted): %s is not the version that was "
                "analyzed (replaced since the scan, or no scan hash on record); "
                "re-scan before deleting it", video_path,
            )
    elif cfg.DELETE_ON_REJECT:
        log.warning(
            "REJECTED (quarantined, background scan): permanent deletion needs an "
            "operator action (delete_on_reject is set, but a background scan never "
            "deletes media): %s", abs_path,
        )

    # Quarantine move: the default, and the fallback whenever deletion did
    # not happen (delete_on_reject off, background scan, source retained,
    # or not the analyzed version).
    q_dir = Path(cfg.QUARANTINE_DIR)
    q_path, outcome = _bound_relocate(video_path, analyzed, q_dir, notices, preserved)
    if outcome == COPIED_SOURCE_KEPT:
        log.warning(
            "REJECTED (quarantined, source retained): %s → %s",
            abs_path, q_path,
        )
        _warn_source_retained_once(video_path.parent)
    elif cfg.DELETE_ON_REJECT:
        log.warning("REJECTED (quarantined, not deleted): %s → %s", abs_path, q_path)
    else:
        log.warning(
            "REJECTED (quarantined, delete_on_reject=false): %s → %s",
            abs_path, q_path,
        )
    _send_webhook(cfg, "quarantined", abs_path, nudenet_result)
    return str(q_path), outcome, []


def _url_host(url: str) -> str:
    """Hostname only — webhook/arr URLs frequently embed secrets."""
    return webhook.url_host(url)


def _pin_verified(path: Path, row) -> "int | None":
    """Open the file at *path* and verify, THROUGH THAT DESCRIPTOR, that it
    is the row's analyzed bytes: fstat size, mtime (within 1 s, like every
    fingerprint check), the full sampled hash — never size alone — and that
    the PATH still names the descriptor's inode. Returns the open
    descriptor (the caller keeps it held for as long as it relies on the
    verification, then closes it), or None. False for a legacy row without
    a scan hash: nothing unverified is ever removed on its say-so
    (round-7 fix 1; round-8 fix 1: one descriptor, held through the
    deletion — there is no close-then-delete gap)."""
    scan_hash = row["scan_hash"]
    if not scan_hash or row["size"] is None:
        return None
    try:
        fd = os.open(path, os.O_RDONLY)
        st = os.fstat(fd)
        named = os.stat(path)
        ok = (stat.S_ISREG(st.st_mode)
              and (named.st_ino, named.st_dev) == (st.st_ino, st.st_dev)
              and st.st_size == row["size"] and abs(st.st_mtime - row["mtime"]) <= 1
              and partial_content_hash_fd(fd, st.st_size) == scan_hash)
    except OSError:
        ok = False
    if not ok:
        try:
            os.close(fd)
        except OSError:
            pass
        return None
    return fd


def _still_names(fd: int, path: Path) -> bool:
    """True while *path* still resolves to the inode of the open *fd*."""
    try:
        named, st = os.stat(path), os.fstat(fd)
        return (named.st_ino, named.st_dev) == (st.st_ino, st.st_dev)
    except OSError:
        return False


def remove_redundant_copy(db: Database, path: str) -> dict:
    """The explicit operator action behind "redundant copy kept at <path>"
    (round-8 fix 1): remove the quarantine copy an approval marked
    redundant. The caller holds the shared admission claim and the per-path
    lock. The media IN PLACE is verified again right here — the exact
    analyzed version, through ONE descriptor that stays open until the copy
    is gone — and only then is the copy removed through the owned-aside
    delete; the path is re-checked after it. A source that is not the
    analyzed version, a copy that is not, or any refusal keeps everything
    and says why. Never raises for an ordinary refusal."""
    row = db.get_file(path)
    result = {"ok": False, "message": None, "removed": None}
    if row is None:
        result["message"] = "not found"
        return result
    if row["review_state"] != "approved" or not row["redundant_copy"]:
        result["message"] = "no redundant copy is on record for this approved item"
        return result
    copy = Path(row["redundant_copy"])
    orig = Path(path)
    fd = _pin_verified(orig, row)
    if fd is None:
        result["message"] = ("the media in place is not the analyzed version (replaced since the "
                             "approval, unreadable, or no scan hash on record); the copy is kept")
        return result
    try:
        if not copy.exists():
            db.reconcile_location(path, redundant_copy=None)
            result.update(ok=True, removed=False,
                          message="the redundant copy was already gone; the record was cleared")
            return result
        verdict = delete_verified(copy, row["size"], row["mtime"], row["scan_hash"],
                                  before_unlink=lambda: _still_names(fd, orig))
        if verdict == "cancelled":
            result["message"] = ("the media in place changed while the redundant copy was being "
                                 "removed; nothing was deleted and the copy is kept")
            return result
        if verdict not in ("deleted", "absent"):
            result["message"] = f"could not remove the redundant copy ({verdict}); it is kept"
            return result
        if not _still_names(fd, orig):
            # The deletion is done; the in-place file changed under it. Nothing
            # is hidden: the analyzed bytes are gone with the copy, the row
            # says so, and the operator sees it.
            note = (f"the redundant copy {copy} was removed, but the media in place changed "
                    f"during the removal; what sits at {orig} now is not the analyzed version")
            log.error("%s", note)
            db.record_error(path, note)
            db.reconcile_location(path, redundant_copy=None, media_path=None)
            result.update(ok=False, removed=True, message=note)
            return result
        db.reconcile_location(path, redundant_copy=None)
        log.info("Removed the redundant quarantine copy %s: the media in place was verified "
                 "as the analyzed version (descriptor held through the removal)", copy)
        result.update(ok=True, removed=True, message=f"redundant copy removed: {copy}")
        return result
    finally:
        os.close(fd)


def apply_operator_decision(db: Database, cfg, path: str, decision: str,
                            *, scan_move: "tuple | None" = None,
                            expected_revision=None) -> dict:
    """Carry out an operator's RECORDED decision (round-6 fix 2: the row's
    review_state was already written with state_source='user' before this
    runs). Called by the web routes — which hold the shared admission claim
    and the per-path lock — and by the scanner itself (through
    _deliver_recorded_decision): an operator who decides while a scan holds
    the file gets 200 {applied:false, queued:[stem]} at once, and when the
    scan finishes it sees the revision move, discards its automatic result
    and carries the decision out under its own lock and admission claim.
    Re-reading the exact locked path is the caller's job (never the latest
    row of a repeated stem).

    Three persisted facts (round-8 fix 2): the INTENT (verb + the revision
    it was recorded at + the version fingerprint), its APPLICATION
    (pending / applied / failed, with a reason) and the media's LOCATION.
    *expected_revision* binds this application to the exact intent: with a
    pending intent on the row it must be that intent's revision and verb,
    and the row's scan hash must still be the intent's — a stale verb plus
    a freshly re-read revision is never applied. None = a legacy,
    unconditional call. The COMPLETION is a compare-and-set on the intent;
    when it is declined (a newer decision was recorded meanwhile) the
    result carries completed=False, the error is recorded on the row — and
    the actual filesystem location is reconciled regardless, so a moved
    copy is never left untracked.

    *scan_move*: (quarantine_path, outcome) when a scan just moved the file
    itself and its result was discarded; the decision is then applied to
    the file at that location instead of the row's recorded copy.

    Approve restores the quarantined media to the ORIGINAL path; when a new
    arrival occupies that path the copy goes to ``name (restored).ext`` and
    the actual path is reported (``restored_to``) and persisted
    (``media_path``). Media preserved under a recovery name (a failed move
    kept its captured copy) is restored from there the same way. Approve
    NEVER deletes a quarantine copy (round-8 fix 1): a source-retained copy
    (the library never lost the file) is, with the file in place verified
    to be the SAME analyzed version through a held descriptor, marked
    ``redundant`` — kept, shown as "redundant copy kept at <path>" — for
    the separate remove-redundant-copy action; otherwise the copy is kept
    and the approval fails. Reject (with ``delete_on_reject``) goes through
    action_reject bound to the row's analyzed fingerprint, with a final
    intent check right before the irreversible step (an approval recorded
    after the capture wins); without it the rejection is a quarantine move.
    The arr flow is authorized only by version-bound move PROVENANCE
    (round-8 fix 2) — never by a quarantine path being set.
    Returns a dict {ok, message, quarantine_path, restored_to, reports,
    warnings, completed}; ordinary failures are ok=False with a message,
    never a raise."""
    row = db.get_file(path)
    if row is None:
        return {"ok": False, "message": "not found", "quarantine_path": None,
                "restored_to": None, "reports": [], "warnings": [], "completed": False}
    result = {"ok": True, "message": None, "quarantine_path": None,
              "restored_to": None, "reports": [], "warnings": [], "completed": True}
    keys = row.keys()
    pending = row["application"] == "pending" and row["intent_verb"] == decision
    intent_rev = row["intent_revision"] if pending else None
    if pending and row["intent_hash"] and row["intent_hash"] != row["scan_hash"]:
        # The row now describes another version than the one the operator
        # judged: the intent is stale, never applied to these bytes.
        if db.fail_intent(path, decision, intent_rev,
                          "the decision was recorded for another version of this file"):
            pass
        return {"ok": False, "message": "the decision was recorded for another version of this "
                "file; it was not applied to the current one", "quarantine_path": None,
                "restored_to": None, "reports": [], "warnings": [], "completed": False}
    cas = _UNCHECKED if expected_revision is None else expected_revision
    q_raw, outcome = scan_move[:2] if scan_move is not None else (row["quarantine_path"], MOVED)
    q_path = Path(q_raw) if q_raw else None
    source_retained = ((bool(row["source_retained"]) if "source_retained" in keys else False)
                      if scan_move is None else outcome == COPIED_SOURCE_KEPT)
    media_raw = row["media_path"] if "media_path" in keys else None
    orig = Path(path)
    if q_path is not None and q_path.exists():
        video = q_path
    elif media_raw and media_raw != path and Path(media_raw).exists():
        video = Path(media_raw)        # preserved under a recovery name
    else:
        video = orig
    provenance = db.move_provenance(row)
    if scan_move is not None and outcome == MOVED and q_path is not None and len(scan_move) >= 4:
        # The scan just moved a version it verified (MOVED) and its result
        # was discarded before it could persist the record: the proof is in
        # hand, bound to the fingerprint of the bytes the scan actually
        # moved (scan_move[2:]), never to the row's older description.
        provenance = json.loads(Database.provenance_json(scan_move[2], scan_move[3], q_path))

    def _fail(message: str, **location) -> dict:
        result.update(ok=False, message=message)
        if pending:
            if not db.fail_intent(path, decision, intent_rev, message, **location):
                db.reconcile_location(path, **location)
        db.record_error(path, f"the {decision} decision could not be applied: {message}")
        return result

    def _complete(state: str, **extra) -> bool:
        """The completion write: conditional on the decision's intent. The
        filesystem facts in *extra* are reconciled on the row even when the
        compare-and-set declines (round-8 fix 2)."""
        if pending:
            written = db.finish_intent(path, decision, intent_rev, state, **extra)
        else:
            # A legacy/unconditional call on a row without this pending
            # intent: the verdict is recorded AND applied in one step.
            written = db.set_review_state(path, state, expected_revision=cas,
                                          application="applied", **extra)
        if not written:
            result["completed"] = False
            result["warnings"].append(
                "the row changed while the decision was carried out: a newer decision or write "
                "is on record and was not overwritten; repeat the action if it is still wanted")
            db.reconcile_location(path, **extra)
            db.record_error(path, f"the {decision} decision was carried out but its completion "
                                  f"was not recorded: the row changed meanwhile (the media's "
                                  f"location was)")
        return written

    if decision == "approved":
        if q_path is not None and q_path.exists():
            if source_retained:
                # The source was never removed: the copy is NOT deleted
                # (round-8 fix 1). With the file IN PLACE verified — through
                # one descriptor, held until the mark is written — to be the
                # same analyzed version, the copy is marked REDUNDANT and
                # kept for the explicit removal action. Otherwise the copy
                # is kept and the approval fails (round-7 fix 1 — size alone
                # once deleted the only remaining copy of approved media).
                fd = _pin_verified(orig, row)
                if fd is None:
                    return _fail("the source in place is not the analyzed version (replaced since "
                                 "the scan, or no scan hash on record); the quarantine copy is kept",
                                 quarantine_path=str(q_path), source_retained=True)
                try:
                    if not _still_names(fd, orig):
                        return _fail("the source in place changed during the approval; the "
                                     "quarantine copy is kept",
                                     quarantine_path=str(q_path), source_retained=True)
                    written = _complete("approved", quarantine_path=None, source_retained=False,
                                        redundant_copy=str(q_path), media_path=path)
                finally:
                    os.close(fd)
                if written:
                    result["redundant_copy"] = str(q_path)
                    result["warnings"].append(f"redundant copy kept at {q_path}")
                    log.info("Approved source-retained item; the file in place verified as the "
                             "analyzed version, the quarantine copy marked redundant (kept): %s", q_path)
            else:
                notices = []
                try:
                    restored, outcome = relocate(q_path, orig, verify=True,
                                                 sibling_suffix=RESTORED_SUFFIX, notices=notices)
                except OSError as e:
                    name = _errno.errorcode.get(e.errno, "EUNKNOWN")
                    return _fail(f"Could not restore {orig.name}: {name} ({e.strerror})",
                                 quarantine_path=str(q_path))
                if restored != orig:
                    result["restored_to"] = str(restored)
                if outcome != MOVED or notices:
                    # The verified media is back at *restored*, but the
                    # quarantine copy could not be removed, a new file took
                    # the quarantine name meanwhile, or the source name of
                    # the move lingered: the caller hears about it (round-7
                    # fix 1: the actual outcome, not just the path).
                    note = (f"restore outcome {outcome}: the media is back at {restored}; "
                            + "; ".join(notices or [f"a copy or a newer file remains at {q_path}"]))
                    result["warnings"].append(note)
                    db.record_error(path, note)
                _complete("approved", quarantine_path=None, media_path=str(restored))
        elif video != orig:
            # The analyzed bytes were PRESERVED under a recovery name by a
            # failed move (round-8 fix 1): the approval restores them.
            try:
                restored, outcome = relocate(video, orig, verify=True,
                                             sibling_suffix=RESTORED_SUFFIX)
            except OSError as e:
                name = _errno.errorcode.get(e.errno, "EUNKNOWN")
                return _fail(f"Could not restore {orig.name} from {video}: {name} ({e.strerror})",
                             media_path=str(video))
            if restored != orig:
                result["restored_to"] = str(restored)
            _complete("approved", quarantine_path=None, media_path=str(restored))
        else:
            _complete("approved", media_path=path)
        return result

    if decision == "quarantined" and not (q_path is not None and q_path.exists()) \
            and not orig.exists():
        # Nothing on disk to move: the recorded decision and location stand.
        q = str(q_path) if q_path else None
        _complete(decision, quarantine_path=q, media_path=media_raw)
        result["quarantine_path"] = q
        return result

    if decision == "rejected" and cfg.DELETE_ON_REJECT:
        labels = [{"label": r} for r in (row["flag_reason"] or "").split(", ") if r]
        res = {"max_conf": row["nsfw_confidence"] or 0.0, "labels": labels}

        def approval_pending() -> bool:
            """The intent check before the irreversible step (round-8 fix
            2): an approval recorded by another request while this reject
            was being carried out — the routes record before they take the
            per-path lock — wins."""
            now = db.get_file(path)
            return (now is not None and now["application"] == "pending"
                    and now["intent_verb"] == "approved"
                    and (not pending or now["intent_revision"] != intent_rev))

        preserved, notices = [], []
        try:
            q_out, outcome, reports = action_reject(
                video, cfg, db, path, res, allow_delete=True,
                from_quarantine=q_path is not None and q_path.exists() and video == q_path,
                version=(row["size"], row["mtime"], row["scan_hash"]),
                move_provenance=provenance, before_delete=lambda: not approval_pending(),
                notices=notices, preserved=preserved)
        except ActionError as e:
            failed = _fail(str(e))
            if str(e).startswith("REJECTED (delete cancelled)"):
                # An approval won the race before the irreversible step
                # (round-8 fix 2): the delivery loop goes on to deliver it.
                failed["cancelled"] = True
            return failed
        except OSError as e:
            name = _errno.errorcode.get(e.errno, "EUNKNOWN")
            where = f"; the analyzed file is preserved at {preserved[-1]}" if preserved else ""
            db.reconcile_location(path, **({"media_path": str(preserved[-1])} if preserved else {}))
            return _fail(f"Could not process {video.name}: {name} ({e.strerror}){where}")
        result["reports"] = reports
        for r in reports:
            if r.get("blocklisted") is False:
                service = (r.get("service") or "arr").capitalize()
                result["warnings"].append(
                    f"{service} blocklist failed: {r.get('reason') or 'unknown'}")
        for n in notices:
            result["warnings"].append(n)
        if q_out is None:
            # Deleted (or already gone): the reject flow ran.
            _complete("rejected", quarantine_path=None, media_path=None,
                      move_provenance=Database.provenance_json(
                          row["scan_hash"], row["size"], None, deleted=True))
            if reports:
                db.set_arr_result(path, reports)
            return result
        # Not deleted (read-only source, or not the analyzed version any
        # more): quarantined instead.
        _complete("quarantined", quarantine_path=str(q_out),
                  source_retained=outcome == COPIED_SOURCE_KEPT,
                  media_path=str(q_out) if outcome == MOVED else path,
                  move_provenance=(Database.provenance_json(row["scan_hash"], row["size"], q_out)
                                   if outcome == MOVED else None))
        result["quarantine_path"] = str(q_out)
        return result

    # rejected without delete_on_reject, or a manual quarantine: a move.
    if not (q_path is not None and q_path.exists()):
        notices = []
        # The version-bound provenance is written only when the moved bytes
        # ARE the row's analyzed version (verified through one descriptor
        # the move is bound to); a replacement sitting at the path is moved
        # all the same (round 7 behaviour) but claims no proof.
        fd = _pin_verified(video, row)
        bound = None
        if fd is not None:
            try:
                bound = fileops._Pinned(fd, os.fstat(fd), row["scan_hash"])
            except OSError:
                os.close(fd)
                fd = None
        try:
            q_out, outcome = relocate(video, Path(cfg.QUARANTINE_DIR) / video.name,
                                      verify=True, notices=notices, analyzed=bound)
        except SourceChanged as e:
            name = _errno.errorcode.get(e.errno, "EUNKNOWN")
            return _fail(f"Could not process {video.name}: {e.strerror or name}")
        except OSError as e:
            name = _errno.errorcode.get(e.errno, "EUNKNOWN")
            return _fail(f"Could not process {video.name}: {name} ({e.strerror})")
        finally:
            if fd is not None:
                os.close(fd)
        q_path, retained = q_out, outcome == COPIED_SOURCE_KEPT
        moved_version = (bound is not None and outcome == MOVED)
        if outcome == REPLACEMENT_ARRIVED or notices:
            note = (f"quarantine outcome {outcome}: " + "; ".join(notices or [
                f"a new file took {video} while the copy was made; the verified copy is at {q_out}"]))
            result["warnings"].append(note)
            db.record_error(path, note)
    else:
        retained = source_retained
        # A copy the scan itself just moved (verified, its result discarded):
        # the proof is persisted here with the scan's fingerprint.
        moved_version = (scan_move is not None and outcome == MOVED)
    _complete(decision, quarantine_path=str(q_path), source_retained=retained,
              media_path=str(q_path) if not retained else path,
              move_provenance=(Database.provenance_json(row["scan_hash"], row["size"], q_path)
                               if moved_version and scan_move is None else
                               (json.dumps(provenance) if moved_version else None)))
    result["quarantine_path"] = str(q_path)
    return result


def _deliver_recorded_decision(db: Database, cfg, source: str, abs_path: str,
                               move: "tuple | None" = None) -> "dict | None":
    """Carry out the operator's RECORDED decision on *abs_path* (round-7 fix
    2, round-8 fix 2): the row carries a PENDING intent (state_source='user'
    and application='pending') — recorded by a route before it could take
    the per-path lock. Runs under that lock and the shared admission claim.
    Pending action and completion are distinct: the application is bound to
    the exact intent (verb, revision and version fingerprint on the row),
    and the completion is a compare-and-set on exactly that intent; a
    NEWER decision recorded while it was applied is never overwritten — it
    is delivered next (bounded), every application failure is recorded on
    the row (errors table, application='failed') and returned, and the
    media's actual location is reconciled even when the completion
    declines. *move* is the scan's own (quarantine_path, outcome) when it
    just moved the file.

    Returns the last application's result dict (with "decision"), or None
    when no recorded decision was pending."""
    delivered = None
    for _ in range(3):
        row = db.get_file(abs_path)
        if (row is None or row["application"] != "pending"
                or row["intent_verb"] not in VERDICT_STATES):
            return delivered
        decision = row["intent_verb"]
        if delivered is None:
            log.info("[%s] the operator's %s decision on %s was recorded while the scan ran; "
                     "the scan result is discarded and the decision delivered", source, decision, abs_path)
        try:
            applied = apply_operator_decision(db, cfg, abs_path, decision, scan_move=move,
                                               expected_revision=row["intent_revision"])
        except Exception:
            log.exception("[%s] could not apply the operator's %s decision on %s",
                          source, decision, abs_path)
            db.record_error(abs_path, f"the operator's {decision} decision could not be applied: "
                                      "internal error")
            db.fail_intent(abs_path, decision, row["intent_revision"], "internal error")
            applied = {"ok": False, "message": "internal error", "warnings": [],
                       "completed": False, "restored_to": None}
        if not isinstance(applied, dict):
            applied = {"ok": False, "message": "internal error", "warnings": [],
                       "completed": False, "restored_to": None}
        applied["decision"] = decision
        delivered = applied
        if not applied.get("ok"):
            db.record_error(abs_path, f"the operator's {decision} decision could not be applied: "
                                      f"{applied.get('message')}")
            if applied.get("cancelled"):
                # The reject yielded to an approval recorded after its
                # capture (round-8 fix 2): nothing was deleted, the verified
                # file is back, and the approval is what gets delivered now.
                move = None
                continue
            return delivered
        for warning in applied.get("warnings") or []:
            db.record_error(abs_path, warning)
        if applied.get("completed"):
            return delivered
        move = None                      # the file's location is whatever the row records now
    return delivered
def _send_webhook(cfg, event: str, path: str, nudenet_result: dict,
                  reports: Optional[list] = None) -> None:
    if not cfg.WEBHOOK_URL:
        return
    if event == "review"      and not cfg.WEBHOOK_ON_REVIEW:
        return
    if event == "quarantined" and not cfg.WEBHOOK_ON_QUARANTINE:
        return
    if event == "rejected"    and not cfg.WEBHOOK_ON_REJECT:
        return

    from pathlib import Path as _Path
    labels = [h["label"] for h in (nudenet_result.get("labels") or [])]
    risk   = nudenet_result.get("max_conf", 0) or 0
    title  = _Path(path).stem
    event_label = {
        "review":      "Needs review",
        "quarantined": "Quarantined",
        "rejected":    "Rejected",
    }.get(event, event.capitalize())
    message = f"{event_label}: {title} (risk: {round(risk * 100)}%)"

    # Surface arr blocklist failures in the human-readable message
    if reports:
        for r in reports:
            if r.get("blocklisted") is False:
                message += f" - {r['service'].capitalize()} blocklist FAILED"
                break

    # Deep-link to the relevant tab in the Safe Scanarr UI, if a base URL is configured.
    tab_for_event = {
        "review":      "pending",
        "quarantined": "quarantined",
        "rejected":    "rejected",
    }.get(event)
    url = ""
    if cfg.WEB_UI_URL and tab_for_event:
        url = f"{cfg.WEB_UI_URL.rstrip('/')}/?tab={tab_for_event}"

    body = {
        "event":     event,
        "path":      path,
        "title":     title,
        "risk":      risk,
        "labels":    labels,
        "message":   message,
        "timestamp": datetime.now().isoformat(),
    }
    if url:
        body["url"] = url
    if reports:
        body["arr"] = reports

    host = webhook.url_host(cfg.WEBHOOK_URL).lower()
    payload = webhook.build_payload(host, message, event_label, url, body)
    ok, detail = webhook.send(cfg.WEBHOOK_URL, payload, _ConfigClass.version())
    if ok:
        log.info("Webhook sent: %s → %s", event, _url_host(cfg.WEBHOOK_URL))
        log.debug("Webhook sent: %s → %s", event, cfg.WEBHOOK_URL)
    else:
        log.warning("Webhook failed (host=%s): %s", _url_host(cfg.WEBHOOK_URL), detail)


# ---------------------------------------------------------------------------
# Core processing
# ---------------------------------------------------------------------------

def _log_unchanged(source: str, abs_path: str) -> None:
    # An arr-sourced scan that hits the fingerprint shortcut is worth a
    # visible line: it is the "upgrade never re-scanned" blind spot.
    log.log(logging.INFO if source in ("sonarr", "radarr") else logging.DEBUG,
            "[%s] UNCHANGED, skipping: %s", source, abs_path)


# Review states that carry an operator's (or the auto zones') verdict.
VERDICT_STATES = ("approved", "quarantined", "rejected")
FULL_SCAN_LOCK = "full-scan"


# ---------------------------------------------------------------------------
# Scan locks: every launcher (poller queue, scheduled/manual full scan, UI
# requeue) runs scanner.py, so the shared claim lives here. One advisory
# flock per resolved path (plus one for a whole-library scan), non-blocking:
# the same file is never processed by two scans at once (round-1 fix 4).
# ---------------------------------------------------------------------------

def _lock_dir(cfg) -> Path:
    return scan_lock_dir(cfg.BASE_DIR)


@contextlib.contextmanager
def _scan_lock(name: str, cfg):
    """Yield True while the lock is held, False when another scan holds it
    (flock contention only). A lock storage that cannot be created, opened
    or flocked (NFS without flock, read-only BASE_DIR, EIO...) is NOT
    contention: fileops raises OSError and process_one/run_scan turn it into
    the 'lock_error' outcome — logged with the errno and backed off per
    item by the poller — instead of deferring silently forever."""
    with scan_lock(cfg.BASE_DIR, name) as held:
        yield held


def _log_lock_failure(exc: OSError, what: str) -> None:
    """A real lock failure, with its errno name and number."""
    name = _errno.errorcode.get(exc.errno or 0, str(exc.errno))
    log.error("Scan lock for %s failed (errno %s/%s): %s — BASE_DIR must be on a "
              "local flock-capable filesystem (NFS is not supported for lock files)",
              what, name, exc.errno, exc)


def _file_lock_name(abs_path: str) -> str:
    return file_lock_name(abs_path)


def _prev_quarantine(existing) -> Optional[str]:
    """A failed re-scan keeps pointing at the previous quarantine copy rather
    than orphaning it (the row is rewritten by upsert_file)."""
    return existing["quarantine_path"] if existing is not None else None


def _restore_marker_advisory(db: Database, source: str, what: str) -> None:
    """The restore_in_progress marker is ADVISORY (round-4 fix 2): the
    admission barrier — the shared/exclusive claim of the admission lock
    every scanner and restore takes — is what excludes a scanner from a
    restore, so a scanner that got here holds the shared claim and may
    work. A marker seen now is logged for the operator, nothing else."""
    try:
        if db.restore_in_progress():
            log.info("[%s] restore_in_progress marker present for %s (advisory: the admission "
                     "barrier, not this marker, is what excludes scans from a restore)",
                     source, what)
    except Exception:  # pragma: no cover - diagnostic only
        pass


# ── Admission barrier (round-4 fix 2) ──────────────────────────────
# Every scanner holds a SHARED claim of BASE_DIR/scan-locks/admission.lock
# for the whole of its scan-affecting work — queue children, `--file` from
# the CLI, a UI requeue, the scheduled/manual full scan — and every
# scan-affecting database writer in the poller holds one for the duration
# of its write. A database restore takes the EXCLUSIVE claim before its
# preflight and holds it through publication and handle turnover, so the
# two can never overlap: a scanner that starts while a restore holds the
# exclusive claim cannot get the shared claim and exits 6 (deferred)
# without touching a row or a file, and a restore that finds scanners
# mid-work waits a bounded time for their claims to drain and then refuses.
# A broken lock storage raises OSError (exit 7), like every other lock
# failure — never "deferred".
_admission_fh = None          # process-wide claim held by main()


def hold_admission(cfg) -> bool:
    """Process-wide shared claim for a scanner.py run. False while a restore
    holds the exclusive claim (exit 6). Raises OSError on a broken lock
    storage (exit 7)."""
    global _admission_fh
    if _admission_fh is not None:
        return True
    fh = acquire_lock(cfg.BASE_DIR, ADMISSION_LOCK_NAME, shared=True)
    if fh is None:
        return False
    _admission_fh = fh
    return True


def release_admission() -> None:
    global _admission_fh
    if _admission_fh is not None:
        try:
            _admission_fh.close()
        except OSError:
            pass
        _admission_fh = None


@contextlib.contextmanager
def _admission_claim(cfg):
    """The shared claim for one scan-affecting step: the process-wide claim
    when main() holds one, otherwise one taken now and released after.
    Yields False while a restore holds the exclusive claim. Raises OSError
    on a broken lock storage."""
    if _admission_fh is not None:
        yield True
        return
    with admission_shared(cfg.BASE_DIR) as held:
        yield held


def _operator_acted(db: Database, source: str, abs_path: str,
                    start_revision) -> bool:
    """True when the row's revision moved since the scan started: an
    operator action (or another writer) landed after *start_revision* was
    captured, so the automatic result must not overwrite it."""
    if db.row_revision(abs_path) == start_revision:
        return False
    log.info("[%s] operator acted on %s after the scan started (revision %s → %s); "
             "keeping the operator's state, scan result discarded",
             source, abs_path, start_revision, db.row_revision(abs_path))
    return True


_CARRY_RANK = {"missing": 0, "ok": 1}     # a MISSING row is already confirmed gone


def _path_state(path: str):
    """(present, errno) for *path*: (True, None) it exists, (False, None) a
    confirmed ENOENT, (False, errno) an indeterminate error."""
    try:
        os.stat(path)
        return True, None
    except OSError as e:
        return False, e.errno


def _carry_pick(db: Database, source: str, size: int, mtime: float,
                scan_hash: str, abs_path: str):
    """The ONE old row a rename carry may take for bytes with this
    fingerprint, or None. Candidates are the rows with that fingerprint
    (status 'missing', or still 'ok' because the sweep has not run since
    the rename). EVERY candidate must be a fresh ENOENT right now: a
    'missing' row whose path is back on disk was mislabelled (the file did
    not go anywhere) — its label is lifted first, before any carry
    decision, and it drops out; an indeterminate stat drops the candidate
    untouched. The best rank is 'missing' (confirmed gone by the sweep),
    then 'ok'; the carry needs exactly ONE candidate at the best rank —
    two conflicting matches carry nothing (fail closed, normal scan).
    Evaluated twice by _carry_renamed_verdict: once to choose the old
    lock to take, once more under both locks (round-5b fix 1)."""
    eligible = []
    for old in db.find_carry_candidates_by_fingerprint(size, mtime, scan_hash):
        present, err = _path_state(old["path"])
        if present:
            if old["status"] == "missing" and db.unlabel_returned(old["path"], old["revision"]):
                log.info("[%s] %s is back on disk: its 'missing' label was lifted before any "
                         "rename carry was considered", source, old["path"])
            else:
                log.debug("[%s] not carrying %s → %s: the old path is present", source,
                          old["path"], abs_path)
            continue
        if err != _errno.ENOENT:
            log.info("[%s] not carrying %s → %s: stat of the old path is indeterminate (%s)",
                     source, old["path"], abs_path, _errno.errorcode.get(err, err))
            continue
        eligible.append(old)
    if not eligible:
        return None
    best = min(_CARRY_RANK.get(str(old["status"]), 99) for old in eligible)
    top = [old for old in eligible if _CARRY_RANK.get(str(old["status"]), 99) == best]
    if len(top) != 1:
        log.info("[%s] not carrying a verdict to %s: %d old rows (%s) match the same bytes "
                 "with equal standing; scanning normally", source, abs_path, len(top),
                 ", ".join(sorted(old["path"] for old in top)))
        return None
    return top[0]


def _carry_renamed_verdict(db: Database, cfg, source: str, name: str, size: int,
                           mtime: float, scan_hash: str, abs_path: str,
                           analyzed: "AnalyzedFile | None" = None):
    """Rename carry (round-2 fix 2, round-4 fix 1, round-5b fix 1): the new
    path has no row, but an old row carrying an operator verdict holds
    byte-identical media — size, mtime and scan_hash all equal, exact, no
    heuristics. The verdict and review state move to the new path and the
    old row is retired.

    Both per-path locks are held for the decision (round-5b fix 1): the
    NEW path's — process_one took it before the analysis and holds it for
    the whole file — and the OLD path's, taken here non-blocking so two
    scans can never carry the same old row to two different new paths.
    This is the only place two per-path locks nest, so their order is
    fixed (new, then old) and the second take never waits: no ordering can
    wait on itself. The first _carry_pick only chooses WHICH old lock to
    take; everything the carry relies on is decided again under both
    locks: the old path is still a fresh ENOENT (a reappeared old path
    loses its 'missing' label and carries nothing), no conflicting
    candidate appeared, the new path still names the analyzed bytes, and
    the sheet is verifiably OWNED by the old row (Database.owned_sheet) —
    never a legacy <stem>.jpg another record may share. The old lock is
    held through the sheet move. Returns the new row, or None."""
    old = _carry_pick(db, source, size, mtime, scan_hash, abs_path)
    if old is None:
        return None
    with _scan_lock(_file_lock_name(old["path"]), cfg) as old_held:
        if not old_held:
            log.info("[%s] not carrying %s → %s: a scan of the old path is running",
                     source, old["path"], abs_path)
            return None
        again = _carry_pick(db, source, size, mtime, scan_hash, abs_path)
        if again is None or again["path"] != old["path"]:
            log.info("[%s] not carrying a verdict to %s: the old rows changed before the old "
                     "path was locked (see above); scanning normally", source, abs_path)
            return None
        old = again                     # the row as it is under both locks
        if analyzed is not None and not analyzed.unchanged():
            log.info("[%s] not carrying %s → %s: the new path no longer names the analyzed "
                     "bytes", source, old["path"], abs_path)
            return None
        # Sheet ownership is decided while the old row still exists.
        try:
            sheet = db.owned_sheet(cfg.OUTPUT_DIR, old["path"])
        except Exception:  # pragma: no cover - defensive
            sheet = None
        carried = db.carry_verdict_to_path(old["path"], old["revision"], abs_path, name)
        if carried is None:
            return None
        log.info("[%s] renamed media keeps its operator verdict (%s: %s → %s%s)", source,
                 carried["review_state"], old["path"], abs_path,
                 ", old row was still 'ok'" if old["status"] == "ok" else "")
        try:
            if sheet is not None and sheet.exists():
                new_sheet = Path(cfg.OUTPUT_DIR) / sheet_filename(abs_path)
                if not new_sheet.exists():
                    sheet.rename(new_sheet)
        except OSError as e:
            log.warning("Could not move the contact sheet with %s → %s: %s",
                        old["path"], abs_path, e)
    return carried


def _undo_move(video: Path, quarantine_path, outcome: str, db: Database,
               source: str, abs_path: str, deleted: bool = False) -> None:
    """Best effort: put a just-moved file back when its scan result cannot
    be committed (operator acted meanwhile / restore quiesce). Never raises.
    A file the reject action deleted cannot be brought back: say so."""
    if deleted:
        log.error("[%s] %s was deleted by the reject action but its result could "
                  "not be committed; the record keeps the operator's state",
                  source, abs_path)
        return
    if not quarantine_path or outcome == COPIED_SOURCE_KEPT:
        return
    try:
        relocate(Path(quarantine_path), video, verify=True)
        log.warning("[%s] moved %s back from %s: its scan result could not be committed",
                    source, abs_path, quarantine_path)
    except OSError as e:
        log.error("[%s] could not move %s back from %s (%s); the file sits in "
                  "quarantine while its record keeps the operator's state",
                  source, abs_path, quarantine_path, e)
        try:
            db.record_error(abs_path, f"scan result discarded but file remains in quarantine: {quarantine_path}")
        except Exception:  # pragma: no cover - best effort
            pass


def process_one(video: Path, db: Database, source: str = "manual",
                force: bool = False, force_requeue: bool = False) -> str:
    """Scan one file. Returns one of "processed", "skipped", "not_found",
    "not_video", "busy", "deferred", "error" (main() maps these onto exit
    codes).

    force=True (arr import/rename event) bypasses the size/mtime shortcut:
    the arr has just reported the file replaced, even if a same-size
    upgrade plus a "Change File Date" rename makes the fingerprint lie.
    Operator-verdict policy (round-1 fix 6, round-2 fix 2): a forced
    re-scan whose bytes are still the ones an operator verdict was recorded
    against (partial content hash) does NOT act — see _process_analyzed.
    force_requeue=True (an operator's explicit requeue, round-5b fix 4)
    implies force and re-analyses even such a row: the analysis runs, the
    verdict on the same bytes is kept — never a silent no-op.
    """
    cfg = _ConfigClass()
    if force_requeue:
        force = True

    _restore_marker_advisory(db, source, str(video))
    if not video.exists():
        existing = db.get_file(str(video.resolve()))
        if existing is not None and existing["review_state"] in ("quarantined", "rejected"):
            # The source is gone on purpose (operator verdict carried out):
            # an arr event replay for this path has nothing left to scan.
            log.info("[%s] source gone after operator verdict (state=%s), nothing to scan: %s",
                     source, existing["review_state"], video)
            return "skipped"
        log.error("[%s] File not found: %s", source, video)
        return "not_found"
    if not is_video(video):
        log.warning("[%s] Not a video, skipping: %s", source, video)
        return "not_video"

    abs_path = str(video.resolve())
    # Canonical-path revalidation against the CURRENT roots, immediately
    # before processing: a queued/requeued path that left watch_folders is
    # not scanned just because it was inside them when it was queued.
    if not is_within(abs_path, cfg.WATCH_FOLDERS):
        log.warning("[%s] outside current watch_folders, not processing: %s",
                    source, abs_path)
        return "skipped"
    try:
        with _scan_lock(_file_lock_name(abs_path), cfg) as held:
            if not held:
                log.info("[%s] another scan is already processing %s; not running "
                         "concurrently", source, abs_path)
                return "busy"
            # Shared claim of the admission barrier (round-4 fix 2) for the
            # whole of this file's work: a restore holding the exclusive
            # claim means nothing here may touch a row or a file.
            with _admission_claim(cfg) as admitted:
                if not admitted:
                    log.info("[%s] a database restore holds admission; scan of %s deferred",
                             source, abs_path)
                    return "deferred"
                return _process_locked(video, db, source, force, cfg, abs_path,
                                       force_requeue)
    except OSError as e:
        # Not contention (that is `held is False` above): the lock storage
        # itself is broken. Fail loudly with the errno; the poller backs
        # this one item off like any other failure (exit 7) instead of a
        # silent, endless rc 5 deferral.
        _log_lock_failure(e, abs_path)
        return "lock_error"


def _process_locked(video: Path, db: Database, source: str, force: bool, cfg,
                    abs_path: str, force_requeue: bool = False) -> str:
    """Open the analyzed descriptor (round-5 fix 2) and run the scan with
    it held; the descriptor outlives the action and is closed after it."""
    try:
        analyzed = AnalyzedFile(video)
    except OSError as e:
        log.error("[%s] could not read %s (%s); not processed", source, abs_path, e)
        return "not_found"
    try:
        return _process_analyzed(video, db, source, force, cfg, analyzed, abs_path,
                                 force_requeue)
    finally:
        analyzed.close()


def _process_analyzed(video: Path, db: Database, source: str, force: bool, cfg,
                      analyzed: AnalyzedFile, abs_path: str,
                      force_requeue: bool = False) -> str:
    name, size, mtime, scan_hash = (video.name, analyzed.size, analyzed.mtime,
                                    analyzed.scan_hash)

    existing = db.get_file(abs_path)
    if existing is None:
        carried = _carry_renamed_verdict(db, cfg, source, name, size, mtime,
                                         scan_hash, abs_path, analyzed)
        if carried is not None:
            existing = carried
    # The row version this scan started from. Every automatic result below
    # is a compare-and-set on it: an operator action taken after the scan
    # started moves the revision and the automatic result is discarded,
    # never written over the operator's (round-2 fix 2).
    start_revision = db.row_revision(abs_path)

    def guarded_write(status: str, review_state: str, **extra):
        """One automatic result. Returns the new revision, or the process_one
        status to return instead ('skipped'). The backing-mount evidence
        (round-8 fix 3) comes from the ALREADY-PINNED descriptor: this scan
        analyzed exactly the object it names."""
        rev = db.upsert_file(abs_path, name, size, mtime, status=status,
                             review_state=review_state, scan_hash=scan_hash,
                             expected_revision=start_revision, mount_fd=analyzed.fd,
                             **extra)
        if rev is None:
            _operator_acted(db, source, abs_path, start_revision)
            return "skipped"
        return rev

    def discarded() -> str:
        """An automatic result that could not be committed: deliver a
        recorded operator decision if one is pending (nothing was moved by
        the scan) — 'skipped' when it was delivered or nothing is pending,
        'error' when a recorded decision could not be applied (round-7 fix
        2: a dropped or failed delivery is never reported as a plain
        skip)."""
        applied = _deliver_recorded_decision(db, cfg, source, abs_path)
        if applied is not None and not applied.get("ok"):
            return "error"
        return "skipped"

    # If file changed (upgrade/replace), reset state before reprocessing
    keep_verdict = None
    if existing is not None:
        changed = (size != existing["size"] or abs(mtime - existing["mtime"]) > 1)
        if force and existing["state_source"] == "user" \
                and existing["review_state"] in VERDICT_STATES:
            # The verdict is bound to the bytes it was given for. With a
            # recorded verdict_hash the CURRENT bytes are compared against
            # it: equal → a replayed arr event is not evidence of new media,
            # nothing is analysed, moved or overwritten; different → new
            # media, through the zones. A row without a verdict hash (older
            # build, or a restore that dropped it) only has its size/mtime
            # as version identity — a heuristic, not proof of same bytes.
            verdict_hash = existing["verdict_hash"]
            if verdict_hash:
                same_bytes = verdict_hash == scan_hash
            else:
                same_bytes = not changed
            if same_bytes:
                if not force_requeue:
                    log.info("[%s] UNCHANGED since operator verdict (state=%s, %s); arr event "
                             "does not override it: %s", source, existing["review_state"],
                             "content hash" if verdict_hash else "no verdict hash on record: "
                             "size/mtime heuristic", abs_path)
                    return "skipped"
                # An operator's explicit requeue (round-5b fix 4): the
                # analysis runs, but the verdict was given for exactly these
                # bytes, so it stands — the scan refreshes the row's
                # analysis, never the operator's state, and acts on nothing.
                keep_verdict = existing
                log.info("[%s] REQUEUE re-analysing the bytes the operator's %s verdict was "
                         "recorded for (%s); the verdict is kept: %s", source,
                         existing["review_state"],
                         "content hash" if verdict_hash else "no verdict hash on record: "
                         "size/mtime heuristic", abs_path)
        if force:
            if keep_verdict is None:
                # Changed bytes, or an auto verdict: re-analyse. The previous
                # verdict and quarantine metadata stay intact until the new
                # result is committed (no pre-scan 'pending' write).
                log.info("[%s] FORCED re-process (%s): %s", source,
                         "operator requeue" if force_requeue else "arr event", abs_path)
        elif changed:
            log.info("[%s] CHANGED (re-processing): %s", source, abs_path)
        else:
            # Skip if unchanged, unless it errored AND is still pending (retry errors in review queue only)
            if existing["status"] != "error":
                _log_unchanged(source, abs_path)
                return "skipped"
            if existing["review_state"] != "pending":
                log.debug("[%s] Error but already handled (state=%s), skipping: %s",
                          source, existing["review_state"], abs_path)
                return "skipped"

    log.info("[%s] Processing: %s", source, abs_path)

    # 1. Generate contact sheet
    output_dir = Path(cfg.OUTPUT_DIR)
    ok = generate_vcs(video, output_dir, cfg, db)
    if not ok:
        prev_q = _prev_quarantine(existing)
        result = guarded_write("error", "pending", quarantine_path=prev_q)
        return "error" if isinstance(result, int) else discarded()

    sheet_path = output_dir / sheet_filename(video)

    # 2. NSFW analysis on source video frames
    nudenet_result = analyse_video_file(video, cfg)
    if nudenet_result.get("error"):
        # An analysis failure is not clean media: never record it as
        # {error, max_conf: 0.0} and classify it like a 0.0 score.
        err = str(nudenet_result["error"])
        log.error("[%s] NSFW analysis failed for %s: %s", source, abs_path, err)
        db.record_error(abs_path, f"NSFW analysis failed: {err}")
        prev_q = _prev_quarantine(existing)
        result = guarded_write("error", "pending", quarantine_path=prev_q)
        return "error" if isinstance(result, int) else discarded()
    max_conf       = nudenet_result.get("max_conf", 0.0)
    flag_reason    = ", ".join(h["label"] for h in nudenet_result.get("labels", []))

    # 3. Determine state from zones
    state = determine_state(max_conf, cfg)
    log.info("[%s] NSFW confidence=%.2f → state=%s", source, max_conf, state)

    flagged = max_conf >= cfg.ZONE_QUARANTINE
    prev_q = _prev_quarantine(existing)

    def action_aborted(detail: str, level: int = logging.ERROR,
                       media_path: "str | None" = None) -> str:
        """The action was not (or not fully) carried out on the analyzed
        bytes: say why, record it, mark the row for a re-scan (round-5
        fix 2). *media_path* is where the analyzed bytes verifiably are
        when a failed move PRESERVED them under a recovery name (round-8
        fix 1): that location fact is reconciled on the row before the
        guarded error write, so it survives even when the write is
        declined. Returns the process_one status."""
        log.log(level, "[%s] %s: %s (marked for a re-scan)", source, abs_path, detail)
        db.record_error(abs_path, detail)
        if media_path:
            db.reconcile_location(abs_path, media_path=media_path)
        result = guarded_write("error", "pending", flagged=flagged,
                              flag_reason=flag_reason or None,
                              nsfw_confidence=max_conf if max_conf > 0 else None,
                              quarantine_path=prev_q,
                              media_path=media_path or abs_path)
        return "error" if isinstance(result, int) else discarded()

    if keep_verdict is not None:
        # The operator judged exactly these bytes (round-5b fix 4): the
        # fresh analysis is recorded on the row — confidence, flag, size,
        # mtime, scan hash — while the verdict, its binding and its
        # quarantine location are kept; nothing is moved or sent. The final
        # identity recheck runs here too (round-6 fix 1): when the path
        # changed under the analysis, the refresh is aborted and the row
        # marked for a re-scan instead of pinning a verdict for bytes that
        # are no longer there.
        if not _fingerprint_unchanged(analyzed):
            return action_aborted("file changed during analysis; no action taken")
        result = guarded_write(
            "ok", keep_verdict["review_state"], flagged=flagged,
            flag_reason=flag_reason or None,
            nsfw_confidence=max_conf if max_conf > 0 else None,
            state_source="user", verdict_hash=keep_verdict["verdict_hash"],
            quarantine_path=keep_verdict["quarantine_path"],
            source_retained=bool(keep_verdict["source_retained"]))
        if not isinstance(result, int):
            return discarded()
        log.info("[%s] requeue kept the operator's %s verdict (confidence %.2f recorded; "
                 "no action): %s", source, keep_verdict["review_state"], max_conf, abs_path)
        return "processed"

    quarantine_path = None
    source_retained = False
    outcome = MOVED
    reports = []

    if state in ("quarantined", "rejected"):
        # Never move bytes this worker did not analyse (round-2 fix 2, bound
        # to the analyzed version by the open descriptor in round-5 fix 2).
        # This is the LAST check before the action, under the per-file lock
        # (held since process_one) and the shared admission claim: an
        # operator action takes the same per-file lock (web/server.py), so
        # it either landed before this check — and the revision moved — or
        # waits until the action is over; it can never land between the two.
        # The action itself captures the source name into an owned aside
        # and verifies the capture (round-7 fix 1), so a replacement
        # arriving after this check is left in place or put back.
        if _operator_acted(db, source, abs_path, start_revision):
            # The decision the operator recorded meanwhile goes through the
            # delivery path (round-7 fix 2) — never a plain skip that drops it.
            return discarded()
        if not _fingerprint_unchanged(analyzed):
            return action_aborted("file changed during analysis; no action taken")

    notices, captured = [], []
    try:
        if state == "quarantined":
            quarantine_path, outcome = action_quarantine(
                video, cfg, db, abs_path, nudenet_result, analyzed=analyzed,
                notices=notices, captured=captured
            )
        elif state == "rejected":
            # allow_delete stays False: a background scan never deletes
            # media (round-5 fix 1) — a reject is a quarantine move.
            quarantine_path, outcome, reports = action_reject(
                video, cfg, db, abs_path, nudenet_result, sheet_path=sheet_path,
                analyzed=analyzed, notices=notices, preserved=captured
            )
    except ActionError as e:
        return action_aborted(str(e))
    except OSError as e:
        # A failure after the capture PRESERVES the analyzed bytes under
        # their recovery name (round-8 fix 1): the error names it, the row
        # records where they are, and nothing is published.
        log.exception("Quarantine/reject failed for %s", abs_path)
        preserved = f"; the analyzed file is preserved at {captured[-1]}" if captured else ""
        return action_aborted(f"quarantine/reject failed: {e.strerror or e}{preserved}",
                              logging.ERROR, media_path=str(captured[-1]) if captured else None)

    # 4. Save to DB — the commit is conditional on nothing having acted on
    #    the row since the scan started; a file that was moved for a result
    #    that then cannot be committed is put back, UNLESS what acted was an
    #    operator decision: that decision was recorded before it could take
    #    the per-path lock (the web route answered queued:true), so the
    #    scanner carries it out itself here (round-6 fix 2).
    if quarantine_path:
        source_retained = outcome == COPIED_SOURCE_KEPT
    if state == "rejected":
        final_state = "quarantined" if quarantine_path else "rejected"
    else:
        final_state = state
    deleted = state == "rejected" and not quarantine_path
    # Version-bound move PROVENANCE (round-8 fix 2): written only by a
    # completed, verified move of the analyzed version out of the library
    # (not by a source-retained copy, whose original never left, and not
    # when a replacement took the source name — the row is marked error
    # for a re-scan then anyway).
    provenance = (Database.provenance_json(scan_hash, size, quarantine_path)
                  if quarantine_path and outcome == MOVED else None)
    # Where the analyzed bytes are: the quarantine copy for a move, the
    # recovery name when the move kept its captured copy (the original name
    # being gone), the path itself otherwise.
    media_path = (str(quarantine_path) if quarantine_path and not source_retained
                  else (str(captured[-1]) if captured and not os.path.exists(abs_path)
                        else abs_path))

    def undo() -> None:
        _undo_move(video, quarantine_path, outcome, db, source, abs_path, deleted)

    def operator_decision_wins() -> str:
        """The row moved while the scan worked on it. An operator's recorded
        approve/reject/quarantine (state_source='user') is DELIVERED by
        this scan itself under its per-path lock and admission claim
        (round-7 fix 2: the pending decision and its completion are
        distinct, the completion conditional on that exact revision);
        anything else that moved the revision keeps the put-back behaviour.
        A delivery that failed is reported as 'error', never as a skip."""
        move = (quarantine_path, outcome, scan_hash, size) if quarantine_path else None
        applied = _deliver_recorded_decision(db, cfg, source, abs_path, move)
        if applied is None:
            undo()                       # not an operator decision: put it back
            return "skipped"
        if not applied.get("ok"):
            if quarantine_path and applied.get("decision") == "approved":
                undo()                   # best effort: put the analyzed bytes back
            return "error"
        if applied.get("restored_to"):
            log.warning("[%s] %s was occupied by a newer file; the approved media "
                        "was restored to %s", source, abs_path, applied["restored_to"])
            db.record_error(abs_path, f"approved media restored to "
                                      f"{applied['restored_to']}: the original path is "
                                      f"occupied by a newer file")
        return "skipped"

    # ONE transaction for outcome and location (round-7 fix 2): the
    # quarantine location — and the media's actual path and move
    # provenance (round-8 fix 2) — are committed with the result itself, so
    # a user write landing between two commits can no longer leave a moved
    # copy untracked.
    result = guarded_write("ok", final_state, flagged=flagged,
                           flag_reason=flag_reason or None,
                           nsfw_confidence=max_conf if max_conf > 0 else None,
                           source_retained=source_retained,
                           quarantine_path=quarantine_path,
                           media_path=media_path, move_provenance=provenance)
    if not isinstance(result, int):
        return operator_decision_wins()
    for note in notices:
        # The move succeeded with a caveat (a kept recovery copy, a source
        # name that could not be removed): on the row, after the state
        # write so the UI shows it (round-8 fix 1).
        db.record_error(abs_path, note)
    if state == "rejected" and not quarantine_path and reports:
        db.set_arr_result(abs_path, reports)

    # Fire review webhook if item landed in pending
    if state == "pending":
        _send_webhook(cfg, "review", abs_path, nudenet_result)
    return "processed"


def _stop_requested(db: Database, token: "str | None" = None) -> bool:
    """True when the ACTIVE scan registration no longer carries *token*:
    Stop cleared it (conditional on the observed token), or a newer scan
    replaced it. Keyed to this scan's own registration (round-8 fix 5) — a
    LAUNCH marker written for a newer child never revives an older scan,
    and the marker is never what the stop polling looks at."""
    if token is None:
        # A caller without a registration (legacy): nothing to key on.
        return False
    return not db.scan_active_is(token)


def run_scan(db: Database) -> Optional[str]:
    """Run a full scan, isolating per-file failures and cleaning up pid state.

    Holds the shared admission claim and the cross-process full-scan lock
    for its whole duration, so the scheduled and the manual launcher (and a
    second CLI invocation) cannot run two library scans at once; a busy lock
    skips this run explicitly. Returns "deferred" when a database restore
    holds the exclusive admission claim (round-4 fix 2), None otherwise.
    """
    global _SOURCE_RETAINED_WARNED
    _SOURCE_RETAINED_WARNED = False

    cfg = _ConfigClass()
    _restore_marker_advisory(db, "scan", "full scan")
    try:
        with _admission_claim(cfg) as admitted:
            if not admitted:
                log.info("=== Full scan deferred — a database restore holds admission ===")
                return "deferred"
            with _scan_lock(FULL_SCAN_LOCK, cfg) as held:
                if not held:
                    log.info("=== Full scan skipped — another full scan is already running ===")
                    return None
                return _run_scan_locked(db, cfg)
    except OSError as e:
        # A broken lock storage is a failed run, not "another scan runs":
        # exit 7 so the launcher sees it, and nothing was scanned unprotected.
        _log_lock_failure(e, "the whole-library scan")
        return "lock_error"


def _auto_reject_stale(db: Database, cfg, row) -> str:
    """Stale auto-reject of ONE quarantined row, bound to the analyzed
    version (round-4 fix 1, round-5 fixes 1/2). This is an OPERATOR-CONFIGURED
    POLICY (``quarantine_auto_reject_days`` + ``delete_on_reject``), so it is
    one of the two places that hold the ``allow_delete`` authorization; it
    runs under the per-path scan lock — the same lock an operator action on
    that row takes. The routes RECORD a decision before they take that
    lock, so the revision check must cover the WHOLE action (round-7 fix 2):
    it is repeated right before the destructive step and again before the
    arr flow, the completion is a compare-and-set on the row's revision,
    and an approval recorded after the capture and before the unlink WINS
    (round-8 fix 2): delete_verified's final intent check puts the verified
    copy back, the deletion does not happen, and the approval is delivered
    with the media present. An approval that lands only after the deletion
    is honored as far as it can be — the recorded decision is delivered
    (the copy is gone by then; that is reported), never overwritten by the
    automatic verdict.
    The quarantine copy must be the analyzed bytes: the row's size, mtime
    and scan_hash, verified on the captured aside by delete_verified. A
    legacy row WITHOUT a scan hash cannot be verified and is refused
    (round-5 fix 1). A source-retained copy is never auto-rejected: the
    library still has the file (round-8 fix 2). The arr flow needs PROOF
    that this exact version was MOVED here by a completed, verified move
    (``move_provenance``, round-8 fix 2) and that the copy was removed by
    us now; a copy that is merely absent, a stale quarantine path or a
    copy-only quarantine authorizes no destructive arr call — at most the
    metadata-only flow. Otherwise nothing is deleted: the refusal is
    logged and recorded on the row.
    Returns "rejected", "skipped" or "error"."""
    path = row["path"]

    def acted() -> bool:
        return db.row_revision(path) != row["revision"]

    def approval_pending() -> bool:
        """The intent check before the irreversible step (round-8 fix 2)."""
        now = db.get_file(path)
        return now is not None and now["application"] == "pending" \
            and now["intent_verb"] == "approved"

    with _scan_lock(_file_lock_name(path), cfg) as held:
        if not held:
            log.info("Stale auto-reject skipped, a scan of %s is running", path)
            return "skipped"
        if acted():
            log.info("Stale auto-reject skipped, the row changed meanwhile (operator acted): %s", path)
            return "skipped"
        if row["source_retained"]:
            log.info("Stale auto-reject skipped for a source-retained copy (the library still "
                     "has the file): %s", path)
            return "skipped"
        q_path = Path(row["quarantine_path"]) if row["quarantine_path"] else None
        moved_by_us = False
        preserved = []
        if q_path is not None and q_path.exists():
            # The destructive step: the revision is re-checked immediately
            # before it, inside the lock, and the intent once more after the
            # capture (delete_verified's before_unlink).
            if acted():
                log.info("Stale auto-reject skipped, the row changed meanwhile (operator acted): %s", path)
                return "skipped"
            try:
                verdict = delete_verified(q_path, row["size"], row["mtime"], row["scan_hash"],
                                          before_unlink=lambda: not (acted() or approval_pending()),
                                          preserved=preserved)
            except OSError as e:
                # The verified copy could not be unlinked: it is PRESERVED
                # under its recovery name (round-8 fix 1) and the row learns
                # where the analyzed bytes are.
                db.record_error(path, f"stale auto-reject: {e.strerror}")
                if preserved:
                    db.reconcile_location(path, media_path=str(preserved[-1]))
                return "error"
            if verdict == "cancelled":
                log.info("Stale auto-reject of %s cancelled: an approval was recorded after the "
                         "capture; nothing was deleted and the approval is delivered", path)
                _deliver_recorded_decision(db, cfg, "scan", path)
                return "skipped"
            if verdict not in ("deleted", "absent"):
                if verdict == "changed":
                    reason = ("stale auto-reject refused: the quarantine copy is not the "
                              "analyzed version (or the row has no scan hash)")
                else:
                    reason = ("stale auto-reject refused: the quarantine copy could not be "
                              "removed (read-only or protected directory)")
                log.error("%s (nothing deleted) — %s", reason, q_path)
                db.record_error(path, reason)
                return "error"
            moved_by_us = verdict == "deleted"
            if moved_by_us:
                log.warning("REJECTED (deleted, stale auto-reject): %s", q_path)
        # Nothing between the verified deletion above and the sheet removal
        # below (the per-path lock is held throughout).
        sheet = db.owned_sheet(cfg.OUTPUT_DIR, path)   # only a sheet this row owns
        if sheet is not None and sheet.exists():
            sheet.unlink()
        reports = []
        provenance = db.move_provenance(row)
        proven_move = _provenance_covers(provenance, row["size"], row["scan_hash"], q_path)
        if cfg.ARR_BLOCKLIST_ON_REJECT or cfg.ARR_SEARCH_AFTER_REJECT:
            if not moved_by_us:
                log.info("Stale auto-reject of %s: the quarantine copy was not removed by "
                         "SafeScanarr (absent); the arr reject flow was not attempted", path)
            elif acted():
                log.info("Stale auto-reject of %s: the operator acted during the deletion; "
                         "the arr reject flow was not attempted", path)
            elif not proven_move:
                # The copy is gone by our hand, but whether it was ever MOVED
                # here from the library by us is not on record: identity and
                # provenance are indeterminate — no destructive arr call.
                log.info("Stale auto-reject of %s: no version-bound move provenance on record "
                         "for the quarantine copy; the arr file deletion was withheld "
                         "(metadata only)", path)
                reports = arr.reject_in_arr(path, cfg, delete_file_in_arr=True,
                                            expected_size=row["size"], provenance=None)
            else:
                reports = arr.reject_in_arr(path, cfg, delete_file_in_arr=True,
                                            expected_size=row["size"], provenance=provenance)
        recorded = db.set_review_state(path, "rejected", source="auto",
                                       expected_revision=row["revision"])
        if not recorded:
            log.error("Stale auto-reject of %s: the row changed during the action; the "
                      "automatic verdict was not recorded", path)
            if moved_by_us:
                db.record_error(path, "stale auto-reject: the quarantine copy was removed "
                                      "but the row changed during the action; the operator's "
                                      "recorded state is kept")
                db.reconcile_location(path, media_path=None)
            # The decision the operator recorded DURING the action is theirs:
            # deliver it (round-7 fix 2), never overwrite it.
            _deliver_recorded_decision(db, cfg, "scan", path)
            return "skipped"
        db.reconcile_location(path, media_path=None)
        if reports:
            db.set_arr_result(path, reports)
        _send_webhook(cfg, "rejected", path, {}, reports=reports)
        return "rejected"


def _run_scan_locked(db: Database, cfg) -> Optional[str]:
    log.info("=== Full scan started ===")

    # Register THIS scan — its own pid and a fresh token — as the ACTIVE
    # scan (round-8 fix 5): the status endpoint and Stop key on this
    # registration, never on the launch marker the route wrote; the stop
    # polling below keys on the token, so neither a Stop meant for an older
    # scan nor a newer launch marker can stop or revive this one.
    token = db.register_scan_active(os.getpid())

    # Orphan sweep (v1.0.12): label records whose file is confirmed gone.
    # Labelling only — rows are never deleted here; the UI offers "Purge
    # missing" (7-day minimum, see Database). Needs a trusted root and two
    # observations, so a file the arr is replacing right now is never
    # labelled. Passes are serialized against the poller's sweep thread by
    # a cross-process lock (round-3 fix 5): a pass that would overlap is
    # skipped, never interleaved.
    try:
        swept = db.mark_missing_files(cfg.WATCH_FOLDERS, lock_base=cfg.BASE_DIR)
        if swept.get("skipped"):
            log.info("Orphan check before scan skipped — the poller's sweep is running")
        if swept["missing"] or swept["returned"]:
            log.info("Orphan check before scan: %d file(s) gone → 'missing', %d back",
                     swept["missing"], swept["returned"])
        if swept.get("unhealthy_roots"):
            log.warning("Orphan check: watch root(s) not trusted, nothing labelled: %s",
                        ", ".join(swept["unhealthy_roots"]))
    except Exception:
        log.exception("Orphan check failed")

    counts = {"new": 0, "changed": 0, "skipped": 0, "error": 0}
    retained_count = 0

    try:
        for folder in cfg.WATCH_FOLDERS:
            folder = Path(folder)
            log.info("Scanning folder: %s", folder)
            for video in scan_folder(folder):
                # Check for stop signal between files — keyed to THIS scan's
                # registration (round-8 fix 5).
                if _stop_requested(db, token):
                    log.info("=== Scan stop requested — stopping after current file ===")
                    log.info("=== Scan stopped — new:%d changed:%d skipped:%d errors:%d ===",
                             counts["new"], counts["changed"], counts["skipped"], counts["error"])
                    return None

                abs_path = None
                name, size, mtime = None, None, None
                try:
                    name, size, mtime = file_fingerprint(video)
                    abs_path = str(video.resolve())
                    existing = db.get_file(abs_path)

                    if existing is None:
                        process_one(video, db, "scan")
                        counts["new"] += 1
                    else:
                        changed = (size != existing["size"] or
                                   abs(mtime - existing["mtime"]) > 1)
                        if changed:
                            process_one(video, db, "scan")
                            counts["changed"] += 1
                        elif existing["status"] == "error":
                            process_one(video, db, "scan")
                        else:
                            counts["skipped"] += 1
                except Exception:
                    log.exception("Unexpected error processing %s", video)
                    counts["error"] += 1
                    if abs_path is None:
                        try:
                            name, size, mtime = file_fingerprint(video)
                            abs_path = str(video.resolve())
                        except Exception:
                            name, size, mtime = video.name, 0, 0.0
                            abs_path = str(video)
                    db.record_error(abs_path, "unexpected processing error")
                    db.upsert_file(
                        abs_path, name or video.name, size or 0, mtime or 0.0,
                        status="error",
                        review_state="pending",
                        flagged=True,
                    )

        # Auto-reject stale quarantined items (skip source-retained copies)
        if cfg.QUARANTINE_AUTO_REJECT_DAYS > 0:
            stale = db.get_stale_quarantined(cfg.QUARANTINE_AUTO_REJECT_DAYS)
            copy_retained_stale = 0
            for row in stale:
                if "source_retained" in row.keys() and row["source_retained"]:
                    copy_retained_stale += 1
                    log.info(
                        "Skipping stale auto-reject for source-retained copy: %s",
                        row["path"]
                    )
                    continue
                try:
                    if not cfg.DELETE_ON_REJECT:
                        log.info("Leaving stale quarantine in place (delete_on_reject=false): %s",
                                 row["path"])
                        continue
                    log.info("Auto-rejecting stale quarantine: %s", row["path"])
                    if _auto_reject_stale(db, cfg, row) == "error":
                        counts["error"] += 1
                except Exception:
                    log.exception("Stale auto-reject failed for %s", row["path"])
                    counts["error"] += 1
                    db.record_error(row["path"], "stale auto-reject failed")

            retained_count = copy_retained_stale
    finally:
        # Only this scan's own registration (round-8 fix 5): a newer one —
        # or one Stop already cleared — is not ours to erase.
        db.clear_scan_active(token)

    if retained_count == 0:
        try:
            retained_count = db._con.execute(
                "SELECT COUNT(*) AS c FROM files WHERE source_retained = 1"
            ).fetchone()["c"]
        except Exception:
            retained_count = 0

    if retained_count > 0:
        log.warning("%d file(s) quarantined by copy; sources left in place", retained_count)
    log.info("=== Scan complete — new:%d changed:%d skipped:%d errors:%d ===",
             counts["new"], counts["changed"], counts["skipped"], counts["error"])
    return None


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

# Exit codes for `scanner.py --file` (v1.0.12). The poller's dispatcher
# decides retry/success/miss on these, so they are part of its contract:
#   0 processed / skipped / not_video      → done, drop the queue row
#   3 not found                            → retry (arr may still be moving it)
#   4 scan error recorded in the DB        → done (status=error, pending)
#   5 busy: another scan holds this file       → re-scheduled, no attempt counted
#   6 deferred: a database restore holds the
#      exclusive admission claim (round-4 fix 2) → re-scheduled, no attempt counted
#   7 lock failure: the scan lock storage could
#      not be created/opened/flocked (not contention; errno logged)
#                                          → retry with backoff (counts as an attempt)
#   1 uncaught exception                   → retry
EXIT_NOT_FOUND = 3
EXIT_SCAN_ERROR = 4
EXIT_BUSY      = 5
EXIT_DEFERRED  = 6
EXIT_LOCK_ERROR = 7
_EXIT_CODES = {"processed": 0, "skipped": 0, "not_video": 0, "busy": EXIT_BUSY,
               "deferred": EXIT_DEFERRED, "lock_error": EXIT_LOCK_ERROR,
               "not_found": EXIT_NOT_FOUND, "error": EXIT_SCAN_ERROR}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--scan",   action="store_true")
    parser.add_argument("--file",   metavar="PATH")
    parser.add_argument("--source", default="manual")
    parser.add_argument("--force",  action="store_true",
                        help="with --file: bypass the size/mtime shortcut (arr events)")
    parser.add_argument("--force-requeue", action="store_true",
                        help="with --file: an operator's explicit requeue — re-analyse even "
                             "when the row is unchanged with a user verdict (the verdict is "
                             "kept for the same bytes); implies --force")
    parser.add_argument("--list",   action="store_true")
    parser.add_argument("--reset",  metavar="PATH")
    args = parser.parse_args()

    cfg = _ConfigClass()

    # Admission BEFORE any writable database connection (round-5 fix 3):
    # Database() creates tables and runs migrations, so it is a writer like
    # any other — a restore holding the exclusive claim must never see it
    # open (its checkpoint would go busy and abort the restore), and a
    # scanner that is about to be deferred must not have written first.
    # Everything below (--list, --reset, --file, --scan) runs under the
    # process-wide SHARED claim: a restore holding the exclusive claim →
    # exit 6 (deferred, no attempt counted); a broken lock storage → exit 7
    # like every other lock failure.
    try:
        admitted = hold_admission(cfg)
    except OSError as e:
        _log_lock_failure(e, "the admission barrier")
        sys.exit(EXIT_LOCK_ERROR)
    if not admitted:
        log.info("[%s] a database restore holds admission; nothing scanned", args.source)
        sys.exit(EXIT_DEFERRED)
    try:
        db = Database(cfg.DB_FILE)
        if args.list:
            rows = db.list_files()
            print(f"{'State':<12} {'Conf':<6} {'Name'}")
            print("-" * 70)
            for r in rows:
                conf = f"{r['nsfw_confidence']:.2f}" if r["nsfw_confidence"] else "-"
                print(f"{r['review_state']:<12} {conf:<6} {r['name']}")
            return

        if args.reset:
            db.delete_file(args.reset)
            log.info("Removed from DB: %s", args.reset)
            return

        if args.file:
            status = process_one(Path(args.file), db, source=args.source,
                                 force=args.force, force_requeue=args.force_requeue)
            sys.exit(_EXIT_CODES.get(status, EXIT_SCAN_ERROR))

        outcome = run_scan(db)
        if outcome == "deferred":
            sys.exit(EXIT_DEFERRED)
        if outcome == "lock_error":
            sys.exit(EXIT_LOCK_ERROR)
    finally:
        release_admission()


if __name__ == "__main__":
    main()
