"""
safescanarr/database.py
SQLite wrapper with full state machine support for v0.6.

review_state values:
  pending     — new, awaiting review
  approved    — confirmed clean (by user or auto-approve zone)
  quarantined — NSFW detected; video moved to quarantine folder
  rejected    — confirmed bad; video deleted, sheet deleted
"""

import errno
import json
import logging
import os
import re
import sqlite3
import stat
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from fileops import file_lock_name, scan_lock
from pathutil import legacy_sheet_filename, sheet_filename

log = logging.getLogger(__name__)


CREATE_FILES = """
CREATE TABLE IF NOT EXISTS files (
    path              TEXT PRIMARY KEY,
    name              TEXT NOT NULL,
    size              INTEGER NOT NULL,
    mtime             REAL NOT NULL,
    status            TEXT NOT NULL DEFAULT 'ok',
    review_state      TEXT NOT NULL DEFAULT 'pending',
    flagged           INTEGER NOT NULL DEFAULT 0,
    flag_reason       TEXT,
    nsfw_confidence   REAL,
    quarantine_path   TEXT,
    source_retained   INTEGER NOT NULL DEFAULT 0,
    state_updated_at  TEXT,
    state_source      TEXT,
    updated_at        TEXT NOT NULL,
    scan_hash         TEXT,
    verdict_hash      TEXT,
    missing_since     TEXT,
    revision          INTEGER NOT NULL DEFAULT 0
);
"""

CREATE_ERRORS = """
CREATE TABLE IF NOT EXISTS errors (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    path        TEXT NOT NULL,
    message     TEXT,
    recorded_at TEXT NOT NULL
);
"""

CREATE_STATE = """
CREATE TABLE IF NOT EXISTS state (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

CREATE_LIFETIME = """
CREATE TABLE IF NOT EXISTS lifetime_stats (
    key   TEXT PRIMARY KEY,
    count INTEGER NOT NULL DEFAULT 0
);
"""

CREATE_WEB_SESSIONS = """
CREATE TABLE IF NOT EXISTS web_sessions (
    rid_hash     TEXT PRIMARY KEY,
    created_at   INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL,
    last_used_at INTEGER NOT NULL,
    ip           TEXT,
    user_agent   TEXT
);
"""

# Durable scan queue fed by the arr history poller (v1.0.12). The row stays
# while its scanner child runs and is deleted only on success or after the
# last retry, so a crashed/restarted poller finds the work again.
# `generation` is bumped every time a newer arr event re-enqueues the same
# path: a scanner child started for generation N may only delete/retry the
# row while it is STILL generation N, so finishing old work can never
# acknowledge newer work (round-1 fix 3).
# NOT part of the restore import: after a DB restore the queue is empty and
# the (reverted) cursors make the next poll re-enqueue since then (bounded).
CREATE_SCAN_QUEUE = """
CREATE TABLE IF NOT EXISTS scan_queue (
    path            TEXT PRIMARY KEY,
    source          TEXT NOT NULL,
    reason          TEXT NOT NULL,
    history_id      INTEGER,
    enqueued_at     TEXT NOT NULL,
    attempts        INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TEXT,
    last_rc         INTEGER,
    generation      INTEGER NOT NULL DEFAULT 1
);
"""

# Column migrations for tables that may predate a release (same trick as
# MIGRATIONS below: ADD COLUMN only when the column is absent).
_TABLE_MIGRATIONS = {
    "scan_queue": [
        "ALTER TABLE scan_queue ADD COLUMN generation INTEGER NOT NULL DEFAULT 1",
    ],
}

# Migrations: columns added in v0.6
MIGRATIONS = [
    "ALTER TABLE files ADD COLUMN review_state TEXT NOT NULL DEFAULT 'pending'",
    "ALTER TABLE files ADD COLUMN flagged INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE files ADD COLUMN flag_reason TEXT",
    "ALTER TABLE files ADD COLUMN nsfw_confidence REAL",
    "ALTER TABLE files ADD COLUMN quarantine_path TEXT",
    "ALTER TABLE files ADD COLUMN state_updated_at TEXT",
    "ALTER TABLE files ADD COLUMN state_source TEXT",
    "ALTER TABLE files ADD COLUMN source_retained INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE files ADD COLUMN arr_result TEXT",
    # v1.0.12 round 2: scan_hash/verdict_hash bind a verdict to the analyzed
    # bytes; missing_since is the durable start of a file's absence (purge
    # eligibility); revision is the monotonic row version every write bumps
    # and every compare-and-set checks (updated_at never changed on verdicts,
    # so it could not guard anything).
    "ALTER TABLE files ADD COLUMN scan_hash TEXT",
    "ALTER TABLE files ADD COLUMN verdict_hash TEXT",
    "ALTER TABLE files ADD COLUMN missing_since TEXT",
    "ALTER TABLE files ADD COLUMN revision INTEGER NOT NULL DEFAULT 0",
    # v1.0.12 round 5: the mount backing the path (mountinfo device and
    # mount point, JSON) recorded when the row was labelled missing — the
    # destructive cleanup rechecks it, so a nested backing mount that
    # disappeared (an outage that looks like absence) authorizes nothing.
    "ALTER TABLE files ADD COLUMN missing_mount TEXT",
    # v1.0.12 round 7: the row's incarnation — a random identity created on
    # INSERT (never on update), carried across a restore — so a confirmed
    # destructive request can bind to THIS insertion of a path and never
    # match a different row that later re-occupied the same path at a
    # recycled revision.
    "ALTER TABLE files ADD COLUMN incarnation TEXT",
    # v1.0.12 round 8: an operator decision is three persisted facts — the
    # INTENT (verb, the revision it was recorded at, the version fingerprint
    # it was given for), its APPLICATION (pending/applied/failed + reason)
    # and the media's LOCATION (media_path: where the analyzed version's
    # bytes actually are; redundant_copy: a quarantine copy an approval
    # marked redundant and kept). move_provenance is the JSON record a
    # completed, VERIFIED move writes (moved_at, scan_hash, size,
    # destination) — the only proof a destructive *arr call accepts.
    "ALTER TABLE files ADD COLUMN intent_verb TEXT",
    "ALTER TABLE files ADD COLUMN intent_revision INTEGER",
    "ALTER TABLE files ADD COLUMN intent_hash TEXT",
    "ALTER TABLE files ADD COLUMN application TEXT",
    "ALTER TABLE files ADD COLUMN application_reason TEXT",
    "ALTER TABLE files ADD COLUMN media_path TEXT",
    "ALTER TABLE files ADD COLUMN redundant_copy TEXT",
    "ALTER TABLE files ADD COLUMN move_provenance TEXT",
]

# Sentinel: a write with expected_revision=_UNCHECKED is unconditional.
# None means "the row must not exist yet" (a new file's first result);
# an int is a compare-and-set on the row's current revision.
_UNCHECKED = object()
# Sentinel for optional location columns: "leave the stored value alone".
_KEEP = object()
# Sentinel for upsert_file's media_path: derive it from the outcome.
_DERIVE = object()


def _unescape_mount_path(field: str) -> str:
    """/proc/self/mountinfo escapes space, tab, newline and backslash in
    mount points as \\040-style octal sequences."""
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), field)


class Database:
    def __init__(self, db_path: str) -> None:
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._db_path = db_path
        self._con = sqlite3.connect(db_path, check_same_thread=False)
        self._con.row_factory = sqlite3.Row
        self._con.execute("PRAGMA journal_mode=WAL;")
        self._con.execute("PRAGMA busy_timeout=10000;")
        self._con.execute(CREATE_FILES)
        self._con.execute(CREATE_ERRORS)
        self._con.execute(CREATE_STATE)
        self._con.execute(CREATE_LIFETIME)
        # web_sessions must stay the LAST table created: the round-3 restore
        # tests corrupt a backup by zeroing its final 64 bytes, which only
        # hits live data when the last page is web_sessions' index. Put any
        # new table above it.
        self._con.execute(CREATE_SCAN_QUEUE)
        self._con.execute(CREATE_WEB_SESSIONS)
        self._run_migrations()
        # Rows that predate the incarnation column (or come from a backup
        # that does) get one now, once: every later open finds none to
        # update (round-7 fix 6). Two concurrent opens may both run this;
        # each assigns a fresh random identity, never NULL.
        self._con.execute(
            "UPDATE files SET incarnation = lower(hex(randomblob(16))) "
            "WHERE incarnation IS NULL OR incarnation = ''")
        # v1.0.12 (D1): the former per-open "migrate ok → approved" UPDATE is
        # gone. It was a one-time v0.6 migration that ran on EVERY open, and
        # its comparison (ISO 'T' updated_at vs datetime('now') with a space)
        # silently approved every pending row at the first open past UTC
        # midnight. Review state now changes only by operator action or a
        # re-scan. The genuine pre-v0.6 upgrade is handled once, inside
        # _run_migrations, gated on the absence of the review_state column.
        self._con.commit()
        self._seed_lifetime_if_needed()
        # The inode this connection opened (round-5 fix 3): a restore that
        # publishes over the file leaves a long-lived handle on the replaced
        # (no longer live) inode — every write on it would be lost silently.
        try:
            self._inode = os.stat(db_path).st_ino
        except OSError:
            self._inode = None

    def is_live(self) -> bool:
        """True while the database file is still the one this connection
        opened (same inode): False after a restore published over it. A
        writer under the admission claim checks this before it publishes
        old work on a replaced generation (round-5 fix 3)."""
        try:
            return os.stat(self._db_path).st_ino == self._inode
        except OSError:
            return False

    # ── R10 (separable) ──────────────────────────────────────────────
    # The v0.6 "existing ok rows were implicitly approved" translation. Only
    # ever run for a schema that predates review_state (see _run_migrations).
    # Comparison uses the normalized timestamp the spec recommended.
    LEGACY_OK_TO_APPROVED = (
        "UPDATE files SET review_state = 'approved' "
        "WHERE review_state = 'pending' AND status = 'ok' "
        "AND replace(substr(updated_at, 1, 19), 'T', ' ') "
        "< datetime('now', '-1 minute')"
    )
    LEGACY_MIGRATION_MARKER = "migrated_ok_to_approved"

    def _run_migrations(self) -> None:
        """Schema detection, DDL, the legacy data upgrade and its marker in
        ONE BEGIN IMMEDIATE transaction (round-3 fix 7 / R10). SQLite DDL
        is transactional, so a failure at any step rolls the whole thing
        back: a database never ends up with the review_state column but
        without the one-time upgrade having run (the column would then
        block the upgrade forever on the next open), and the next open
        simply re-runs the migration cleanly. BEGIN IMMEDIATE takes the
        write lock up front, so two processes opening the same database
        migrate one after the other instead of racing the ALTERs."""
        if self._con.in_transaction:
            self._con.commit()
        self._con.execute("BEGIN IMMEDIATE")
        try:
            cols = [r[1] for r in self._con.execute("PRAGMA table_info(files)").fetchall()]
            # R10: a genuinely pre-v0.6 database has no review_state column.
            # That (and only that) case still approves its historical ok
            # rows, once, in the same transaction that adds the column; a
            # marker is persisted. A modern database — column present —
            # must never run it, otherwise today's pending review items are
            # silently approved (the D1 bug).
            legacy_schema = "review_state" not in cols
            for sql in MIGRATIONS:
                col = sql.split("ADD COLUMN")[1].strip().split()[0]
                if col in cols:
                    continue
                self._con.execute(sql)
            for table, sqls in _TABLE_MIGRATIONS.items():
                tcols = [r[1] for r in self._con.execute(f"PRAGMA table_info({table})").fetchall()]
                for sql in sqls:
                    col = sql.split("ADD COLUMN")[1].strip().split()[0]
                    if col in tcols:
                        continue
                    self._con.execute(sql)
            if legacy_schema and self.get_poller_state(self.LEGACY_MIGRATION_MARKER) != "1":
                cur = self._con.execute(self.LEGACY_OK_TO_APPROVED)
                self._con.execute(
                    "INSERT OR IGNORE INTO state (key, value) VALUES (?, '1')",
                    (self.LEGACY_MIGRATION_MARKER,),
                )
                log.info("Pre-v0.6 schema detected: approved %d historical ok row(s) "
                        "as the one-time v0.6 migration", cur.rowcount)
            self._con.execute("COMMIT")
        except BaseException:
            self._con.rollback()          # DDL included: nothing partial survives
            raise
    # ── end R10 ──────────────────────────────────────────────────────

    # ------------------------------------------------------------------
    # Files table
    # ------------------------------------------------------------------

    def get_file(self, path: str) -> Optional[sqlite3.Row]:
        cur = self._con.execute(
            "SELECT * FROM files WHERE path = ?", (path,)
        )
        return cur.fetchone()

    def row_revision(self, path: str) -> Optional[int]:
        """Monotonic row version (None when the row does not exist). Every
        write bumps it; compare-and-set guards compare it."""
        row = self._con.execute(
            "SELECT revision FROM files WHERE path = ?", (path,)
        ).fetchone()
        return int(row["revision"]) if row else None

    def upsert_file(self, path: str, name: str, size: int, mtime: float,
                    status: str = "ok", review_state: str = "pending",
                    flagged: bool = False, flag_reason: Optional[str] = None,
                    nsfw_confidence: Optional[float] = None,
                    state_source: str = "auto",
                    source_retained: bool = False,
                    quarantine_path: Optional[str] = None,
                    scan_hash: Optional[str] = None,
                    verdict_hash: Optional[str] = None,
                    expected_revision=_UNCHECKED,
                    mount_fd: "int | None" = None,
                    media_path=_DERIVE,
                    move_provenance: Optional[str] = None) -> Optional[int]:
        """Insert or replace the row for *path*.

        `quarantine_path` is written like every other column (so a re-scan
        that no longer lands in quarantine clears a stale location) unless
        the caller carries the previous value through (see scanner.py).
        `scan_hash` is the partial content hash of the analyzed bytes. An
        automatic result is never a user verdict, so `verdict_hash` is
        cleared with it — only a requeue that keeps an operator's verdict
        on the same bytes (round-5b fix 4) passes the binding to keep.

        `media_path` (round-8 fix 2) is where the analyzed version's bytes
        actually are after this result — the quarantine copy for a move,
        the path itself otherwise, a recovery name for a preserved aside;
        the default derives it from the outcome. `move_provenance` is the
        JSON proof of a completed, verified move (None otherwise).

        Returns the row's new revision, or None when nothing was written.
        *expected_revision* (round-2 fix 2) makes the write conditional:
        None = the row must not exist yet, an int = compare-and-set on that
        revision, so a scan result never lands on a row an operator changed
        after the scan started. Every write bumps `revision`.
        """
        now = datetime.now(timezone.utc).isoformat()
        prev = self.get_file(path)
        is_new = prev is None
        revision = 1 if is_new else int(prev["revision"]) + 1
        # Backing-mount evidence (round-6 fix 3): recorded while the media
        # is known present — a scan that writes this row just analyzed the
        # file, so its mount now is the one that verifiably backs it, and
        # the sweep carries the value forward. A quarantined/rejected
        # result (source gone on purpose) or an error keeps the previous
        # value; the label (mark_missing_files) requires it and refuses to
        # label without it.
        #
        # Round-8 fix 3: the evidence comes from a PRESENT media descriptor
        # only — the descriptor the scan already pinned (*mount_fd*), or
        # one opened on the exact media object right here. The nearest
        # existing ancestor is consulted for ABSENT-path eligibility
        # (_purge_eligible), never as evidence of presence: a nested mount
        # that went away between the analysis and this write used to hand
        # the parent mount down as the row's new evidence. An unreadable
        # table, an indeterminate error or a path that is gone never
        # produces evidence — the row keeps what it had (round-7 fix 3).
        if status == "ok" and review_state in ("pending", "approved"):
            identity = self._present_identity(path, mount_fd)
            if identity is not None:
                missing_mount = json.dumps(identity)
            else:
                missing_mount = None if is_new else prev["missing_mount"]
        else:
            missing_mount = None if is_new else prev["missing_mount"]
        if media_path is _DERIVE:
            media_path = (quarantine_path if quarantine_path and not source_retained
                          else (None if review_state == "rejected" and status == "ok" else path))
        columns = ("path, name, size, mtime, status, review_state, flagged, "
                   "flag_reason, nsfw_confidence, state_source, source_retained, "
                   "quarantine_path, updated_at, state_updated_at, scan_hash, "
                   "verdict_hash, missing_since, missing_mount, revision, incarnation, "
                   "media_path, move_provenance")
        # The incarnation is created on INSERT and never written by an
        # update (round-7 fix 6): it identifies THIS insertion of the path.
        values = [path, name, size, mtime, status, review_state,
                  int(flagged), flag_reason, nsfw_confidence, state_source,
                  int(source_retained), quarantine_path, now, now, scan_hash,
                  verdict_hash, None, missing_mount, revision, uuid.uuid4().hex,
                  media_path, move_provenance]
        n = len(values)
        update = (" ON CONFLICT(path) DO UPDATE SET "
                  "name = excluded.name, size = excluded.size, mtime = excluded.mtime, "
                  "status = excluded.status, review_state = excluded.review_state, "
                  "flagged = excluded.flagged, flag_reason = excluded.flag_reason, "
                  "nsfw_confidence = excluded.nsfw_confidence, "
                  "state_source = excluded.state_source, "
                  "source_retained = excluded.source_retained, "
                  "quarantine_path = excluded.quarantine_path, "
                  "updated_at = excluded.updated_at, "
                  "state_updated_at = excluded.state_updated_at, "
                  "scan_hash = excluded.scan_hash, verdict_hash = excluded.verdict_hash, "
                  "missing_since = excluded.missing_since, "
                  "missing_mount = excluded.missing_mount, "
                  "media_path = excluded.media_path, "
                  "move_provenance = excluded.move_provenance, "
                  "revision = files.revision + 1")
        if expected_revision is None:
            sql = f"INSERT INTO files ({columns}) VALUES ({', '.join('?' * n)})"
            params = values
        elif expected_revision is _UNCHECKED:
            sql = f"INSERT INTO files ({columns}) VALUES ({', '.join('?' * n)}){update}"
            params = values
        else:
            # Only when the row is STILL at the captured revision: the SELECT
            # yields no row otherwise and nothing is inserted either.
            sql = (f"INSERT INTO files ({columns}) "
                   f"SELECT {', '.join('?' * n)} WHERE EXISTS "
                   f"(SELECT 1 FROM files WHERE path = ? AND revision = ?){update}")
            params = values + [path, int(expected_revision)]
        try:
            cur = self._con.execute(sql, params)
        except sqlite3.IntegrityError:
            if expected_revision is None:
                return None                  # the row appeared meanwhile
            raise
        if cur.rowcount != 1:
            return None                      # guarded write did not apply
        self._con.commit()
        if is_new:
            self._bump_lifetime("total_scanned")
            if flagged:
                self._bump_lifetime("total_flagged")
            if review_state in ("approved", "quarantined", "rejected"):
                self._bump_lifetime(f"{review_state}_{state_source or 'auto'}")
        return revision

    def set_review_state(self, path: str, state: str,
                         quarantine_path: Optional[str] = None,
                         source: str = "user",
                         source_retained: Optional[bool] = None,
                         expected_revision=_UNCHECKED,
                         application=_KEEP,
                         redundant_copy=_KEEP, media_path=_KEEP,
                         move_provenance=_KEEP) -> bool:
        """Record a review verdict; returns whether the row was written.

        A *user* verdict is bound to the bytes the row was last scanned
        from: verdict_hash = the row's scan_hash at verdict time — never
        the file's current bytes, which nobody examined (round-2 fix 2).
        It IS an operator INTENT (round-8 fix 2): intent_verb, the revision
        this write produces and that scan_hash are recorded with it, and
        application is 'pending' until the intent is applied and completed
        (see finish_intent / fail_intent) — a caller that applies the
        verdict in the same step passes application='applied'. An
        automatic result clears the binding and any intent. *expected_revision*
        is a compare-and-set on the row's revision (False when it no longer
        matches); the revision is bumped by the write. redundant_copy,
        media_path and move_provenance are written only when given.
        """
        prev_row   = self.get_file(path)
        prev_state = prev_row["review_state"] if prev_row else None
        now = datetime.now(timezone.utc).isoformat()
        verdict_hash = prev_row["scan_hash"] if (source == "user" and prev_row is not None) else None
        sets = ["review_state = ?", "quarantine_path = ?"]
        params = [state, quarantine_path]
        if source_retained is not None:
            sets.append("source_retained = ?")
            params.append(int(source_retained))
        for col, val in (("redundant_copy", redundant_copy), ("media_path", media_path),
                         ("move_provenance", move_provenance)):
            if val is not _KEEP:
                sets.append(f"{col} = ?")
                params.append(val)
        sets += ["state_updated_at = ?", "state_source = ?", "verdict_hash = ?"]
        params += [now, source, verdict_hash]
        if source == "user":
            intent_rev = 1 if prev_row is None else int(prev_row["revision"]) + 1
            sets += ["intent_verb = ?", "intent_revision = ?", "intent_hash = ?",
                     "application = ?", "application_reason = NULL"]
            params += [state, intent_rev, verdict_hash,
                       "pending" if application is _KEEP else application]
        else:
            sets += ["intent_verb = NULL", "intent_revision = NULL", "intent_hash = NULL",
                     "application = NULL", "application_reason = NULL"]
        params.append(path)
        guard = ""
        if expected_revision is not _UNCHECKED:
            guard = " AND revision = ?"
            params.append(int(expected_revision))
        cur = self._con.execute(
            f"UPDATE files SET {', '.join(sets)}, revision = revision + 1 WHERE path = ?{guard}",
            params,
        )
        written = cur.rowcount == 1
        self._con.commit()
        if written and state != prev_state and state in ("approved", "quarantined", "rejected"):
            self._bump_lifetime(f"{state}_{source or 'user'}")
        return written

    # ── Intent, application and location (round-8 fix 2) ─────────────
    LOCATION_COLUMNS = ("quarantine_path", "source_retained", "media_path",
                        "redundant_copy", "move_provenance")

    def _location_sql(self, location: dict) -> "tuple[list, list]":
        sets, params = [], []
        for col in self.LOCATION_COLUMNS:
            if col in location:
                sets.append(f"{col} = ?")
                params.append(location[col])
        return sets, params

    def finish_intent(self, path: str, verb: str, intent_revision, state: str,
                      **location) -> bool:
        """Apply-and-complete an operator intent in ONE conditional write:
        the row must still carry exactly this intent (verb AND the revision
        it was recorded at) — a newer decision recorded meanwhile is never
        overwritten by an older one's completion. Sets the review state,
        application='applied', the version binding and whatever location
        facts are given, and bumps the revision. Returns whether written.
        """
        now = datetime.now(timezone.utc).isoformat()
        sets, params = self._location_sql(location)
        sets = ["review_state = ?", "state_updated_at = ?", "state_source = 'user'",
                "verdict_hash = scan_hash", "application = 'applied'",
                "application_reason = NULL"] + sets
        params = [state, now] + params + [path, verb, int(intent_revision)]
        cur = self._con.execute(
            f"UPDATE files SET {', '.join(sets)}, revision = revision + 1 "
            f"WHERE path = ? AND intent_verb = ? AND intent_revision = ? "
            f"AND application = 'pending'", params)
        written = cur.rowcount == 1
        self._con.commit()
        return written     # the lifetime counter moved when the intent was recorded

    def fail_intent(self, path: str, verb: str, intent_revision, reason: str,
                    **location) -> bool:
        """Record that an operator intent could NOT be applied (or was
        stale): application='failed' with the reason, the location facts
        reconciled, conditional on the row still carrying exactly that
        intent. Failed or unapplied work is persisted and surfaced, never
        acknowledged as completed."""
        sets, params = self._location_sql(location)
        sets = ["application = 'failed'", "application_reason = ?"] + sets
        params = [reason] + params + [path, verb, int(intent_revision)]
        cur = self._con.execute(
            f"UPDATE files SET {', '.join(sets)}, revision = revision + 1 "
            f"WHERE path = ? AND intent_verb = ? AND intent_revision = ? "
            f"AND application = 'pending'", params)
        written = cur.rowcount == 1
        self._con.commit()
        return written

    def reconcile_location(self, path: str, **location) -> None:
        """Write filesystem LOCATION facts (media_path, quarantine_path,
        source_retained, redundant_copy, move_provenance) as they are,
        unconditionally and without a revision bump: they describe the
        media, not a decision anyone compares-and-sets on (the same
        discipline the sweep's evidence refresh uses), and a completion
        that declined must still reconcile the actual path (round-8 fix
        2) — a moved copy is never left untracked."""
        sets, params = self._location_sql(location)
        if not sets:
            return
        self._con.execute(f"UPDATE files SET {', '.join(sets)} WHERE path = ?",
                          params + [path])
        self._con.commit()

    @staticmethod
    def provenance_json(scan_hash, size, destination, deleted: bool = False) -> str:
        """The move-provenance record a completed, VERIFIED move of the
        analyzed version writes (round-8 fix 2)."""
        return json.dumps({"moved_at": datetime.now(timezone.utc).isoformat(),
                           "scan_hash": scan_hash, "size": size,
                           "destination": None if destination is None else str(destination),
                           "deleted": bool(deleted)})

    @staticmethod
    def move_provenance(row) -> "dict | None":
        """The parsed, VALIDATED move-provenance record of a row, or None
        when absent, unparseable or malformed (validate, log, withhold —
        never a crash, never a guess)."""
        raw = row["move_provenance"] if "move_provenance" in row.keys() else None
        if not raw:
            return None
        try:
            value = json.loads(raw)
        except (TypeError, ValueError):
            value = None
        if (not isinstance(value, dict) or not isinstance(value.get("moved_at"), str)
                or not isinstance(value.get("scan_hash"), str) or not value["scan_hash"]
                or isinstance(value.get("size"), bool) or not isinstance(value.get("size"), int)
                or not (value.get("destination") is None or isinstance(value["destination"], str))):
            log.warning("ignoring a malformed move-provenance record for %s",
                        row["path"] if "path" in row.keys() else "?")
            return None
        return value

    def carry_verdict_to_path(self, old_path: str, old_revision: int,
                              new_path: str, name: str) -> Optional[sqlite3.Row]:
        """Rename carry (round-2 fix 2): a MISSING row — or an 'ok' row whose
        file the caller just confirmed is a fresh ENOENT (round-3) — whose
        media was found again byte-identical, verified by the caller against
        size+mtime+scan_hash, moves to *new_path* with its operator
        verdict; the old row is retired in the same transaction. Only
        path/name/timestamps change. Returns the new row, or None when the
        old row moved on meanwhile."""
        old = self.get_file(old_path)
        if (old is None or old["status"] not in ("missing", "ok")
                or int(old["revision"]) != int(old_revision)):
            return None
        now = datetime.now(timezone.utc).isoformat()
        try:
            cur = self._con.execute(
                "DELETE FROM files WHERE path = ? AND status IN ('missing', 'ok') "
                "AND revision = ?",
                (old_path, int(old_revision)),
            )
            if cur.rowcount != 1:
                self._con.rollback()
                return None
            self._con.execute(
                """INSERT INTO files (path, name, size, mtime, status, review_state,
                       flagged, flag_reason, nsfw_confidence, state_source,
                       source_retained, quarantine_path, state_updated_at,
                       updated_at, scan_hash, verdict_hash, missing_mount, revision,
                       incarnation, media_path)
                   VALUES (?, ?, ?, ?, 'ok', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)""",
                (new_path, name, old["size"], old["mtime"], old["review_state"],
                 old["flagged"], old["flag_reason"], old["nsfw_confidence"], old["state_source"],
                 old["source_retained"], old["quarantine_path"], old["state_updated_at"],
                 now, old["scan_hash"], old["verdict_hash"], old["missing_mount"],
                 uuid.uuid4().hex,      # a new row at a new path: its own incarnation
                 # The media for this version is at the new path (a carried
                 # verdict is approved/pending media found present again).
                 new_path),
            )
            self._con.commit()
        except Exception:
            self._con.rollback()
            raise
        return self.get_file(new_path)

    def find_carry_candidates_by_fingerprint(self, size: int, mtime: float,
                                             scan_hash: Optional[str]) -> list:
        """Every row carrying an operator verdict for exactly these bytes
        (size, mtime and scan_hash all equal — no tolerance, no heuristics):
        MISSING rows and still-'ok' rows the sweep has not labelled yet.
        The caller (scanner._carry_renamed_verdict) confirms a fresh ENOENT
        for each, ranks them and carries only a UNIQUE best candidate.
        Empty when there is none."""
        if not scan_hash:
            return []
        return self._con.execute(
            "SELECT * FROM files WHERE status IN ('missing', 'ok') AND size = ? "
            "AND mtime = ? AND scan_hash = ? AND state_source = 'user' "
            "AND review_state IN ('approved', 'quarantined', 'rejected') "
            "ORDER BY status, path",
            (int(size), float(mtime), scan_hash),
        ).fetchall()

    def unlabel_returned(self, path: str, revision: int) -> bool:
        """Lift a 'missing' label whose file is back on disk — the sweep's
        own 'returned' transition, for a caller that is about to decide
        something on the basis of that label (the rename carry). A
        compare-and-set on the row revision: False when the row moved on
        meanwhile."""
        now = datetime.now(timezone.utc).isoformat()
        cur = self._con.execute(
            "UPDATE files SET status = 'ok', missing_since = NULL, missing_mount = NULL, "
            "updated_at = ?, revision = revision + 1 WHERE path = ? AND status = 'missing' AND revision = ?",
            (now, path, int(revision)),
        )
        self._commit()
        return cur.rowcount == 1

    def delete_file(self, path: str) -> None:
        self._con.execute("DELETE FROM files WHERE path = ?", (path,))
        self._con.commit()

    def set_arr_result(self, path: str, reports: list) -> None:
        """Persist the arr reject-flow report dicts as JSON."""
        self._con.execute(
            "UPDATE files SET arr_result = ?, revision = revision + 1 WHERE path = ?",
            (json.dumps(reports), path)
        )
        self._con.commit()

    def list_files(self, review_state: str = None) -> list:
        if review_state:
            # Orphaned records (file gone) live in the "Missing files" view,
            # not in the state tabs.
            cur = self._con.execute(
                "SELECT * FROM files WHERE review_state = ? AND status != 'missing' "
                "ORDER BY nsfw_confidence DESC, updated_at DESC",
                (review_state,)
            )
        else:
            cur = self._con.execute(
                "SELECT * FROM files ORDER BY updated_at DESC"
            )
        return cur.fetchall()

    def find_file_by_stem(self, stem: str) -> Optional[sqlite3.Row]:
        """Find a file by its stem (filename without extension).

        Orphaned records (status='missing', file gone) are never returned:
        they are not in any state tab, and a stale missing row must not
        shadow — or receive an action meant for — the active row (round-1 fix 1).

        LIKE wildcards in *stem* are escaped so a stem containing ``%`` or ``_``
        cannot match unintended rows. When several rows match, the most recently
        updated one is used and the ambiguity is logged.
        """
        escaped = (
            stem.replace("\\", "\\\\")
                .replace("%", "\\%")
                .replace("_", "\\_")
        )
        cur = self._con.execute(
            "SELECT * FROM files WHERE status != 'missing' AND name LIKE ? ESCAPE '\\' "
            "ORDER BY updated_at DESC LIMIT 10",
            (escaped + ".%",),
        )
        rows = cur.fetchall()
        if not rows:
            return None
        if len(rows) > 1:
            log.warning("Ambiguous stem %r matched %d files — using most recent (%s)",
                        stem, len(rows), rows[0]["path"])
        return rows[0]

    def _stem_conflict(self, path: str) -> bool:
        """True if another record shares *path*'s filename stem, i.e. a
        legacy ``<stem>.jpg`` sheet cannot be attributed to this path alone."""
        p = Path(path)
        escaped = (p.stem.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_"))
        cur = self._con.execute(
            "SELECT COUNT(*) FROM files WHERE path != ? AND name LIKE ? ESCAPE '\\'",
            (path, escaped + ".%"),
        )
        return cur.fetchone()[0] > 0

    def owned_sheet(self, output_dir, path: str) -> Optional[Path]:
        """The contact sheet that verifiably belongs to *path*, or None.

        The hash-suffixed name embeds the full source path, so it is always
        owned. The legacy ``<stem>.jpg`` fallback is only owned when no other
        record shares the stem — otherwise deleting it would remove another
        live path's sheet (round-1 fix 1).
        """
        out = Path(output_dir)
        current = out / sheet_filename(path)
        if current.exists():
            return current
        legacy = out / legacy_sheet_filename(path)
        if legacy.exists() and not self._stem_conflict(path):
            return legacy
        return None

    def get_stats(self) -> dict:
        # Current-snapshot counts; orphaned 'missing' rows are reported
        # separately so they do not inflate approved/quarantined.
        cur = self._con.execute(
            """SELECT review_state, COUNT(*) as count
               FROM files WHERE status != 'missing' GROUP BY review_state"""
        )
        stats = {"pending": 0, "approved": 0, "quarantined": 0, "rejected": 0}
        for row in cur.fetchall():
            stats[row["review_state"]] = row["count"]
        stats["missing"] = self._con.execute(
            "SELECT COUNT(*) FROM files WHERE status = 'missing'").fetchone()[0]
        return stats

    def get_stats_full(self) -> dict:
        """Return comprehensive lifetime stats.

        Approved/quarantined/rejected counts and total scanned/flagged are
        HISTORICAL lifetime counters that survive record cleanup. Pending is
        a current-snapshot count (transitory state), consistent with
        get_stats(): orphaned 'missing' rows are excluded.
        """
        stats = {}
        lifetime = self.get_lifetime_stats()

        # Pending = current snapshot (transitory state, not lifetime-meaningful)
        cur = self._con.execute(
            "SELECT COUNT(*) as count FROM files WHERE review_state = 'pending' "
            "AND status != 'missing'"
        )
        pending_now = cur.fetchone()["count"]

        approved_total    = lifetime.get("approved_auto", 0)    + lifetime.get("approved_user", 0)
        quarantined_total = lifetime.get("quarantined_auto", 0) + lifetime.get("quarantined_user", 0)
        rejected_total    = lifetime.get("rejected_auto", 0)    + lifetime.get("rejected_user", 0)

        stats["by_state"] = {
            "pending":     pending_now,
            "approved":    approved_total,
            "quarantined": quarantined_total,
            "rejected":    rejected_total,
        }
        stats["total"] = lifetime.get("total_scanned", pending_now + approved_total + quarantined_total + rejected_total)

        stats["breakdown"] = {
            "approved_auto":    lifetime.get("approved_auto", 0),
            "approved_user":    lifetime.get("approved_user", 0),
            "quarantined_auto": lifetime.get("quarantined_auto", 0),
            "quarantined_user": lifetime.get("quarantined_user", 0),
            "rejected_auto":    lifetime.get("rejected_auto", 0),
            "rejected_user":    lifetime.get("rejected_user", 0),
        }

        stats["total_flagged"] = lifetime.get("total_flagged", 0)
        # Current snapshot of orphaned records, consistent with get_stats().
        stats["missing"] = self._con.execute(
            "SELECT COUNT(*) FROM files WHERE status = 'missing'").fetchone()[0]

        # Average risk score on flagged items
        cur = self._con.execute(
            "SELECT AVG(nsfw_confidence) as avg FROM files WHERE flagged = 1 AND nsfw_confidence IS NOT NULL"
        )
        row = cur.fetchone()
        stats["avg_risk_flagged"] = round(float(row["avg"]), 3) if row["avg"] else 0.0

        return stats

    def get_stale_quarantined(self, days: int) -> list:
        """Return quarantined files older than *days* days."""
        cur = self._con.execute(
            """SELECT * FROM files WHERE review_state = 'quarantined'
               AND state_updated_at < datetime('now', ?)""",
            (f"-{days} days",)
        )
        return cur.fetchall()

    # ------------------------------------------------------------------
    # Lifetime stats counters
    # ------------------------------------------------------------------

    def _bump_lifetime(self, key: str, n: int = 1) -> None:
        self._con.execute(
            "INSERT INTO lifetime_stats (key, count) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET count = count + excluded.count",
            (key, n),
        )
        self._con.commit()

    def _seed_lifetime(self, key: str, count: int) -> None:
        """Seed a lifetime counter only if it has never been set.

        INSERT OR IGNORE makes this atomic, so a concurrent process (or a
        second Database open) can never clobber an existing counter.
        """
        self._con.execute(
            "INSERT OR IGNORE INTO lifetime_stats (key, count) VALUES (?, ?)",
            (key, count),
        )
        self._con.commit()

    def get_lifetime_stats(self) -> dict:
        cur = self._con.execute("SELECT key, count FROM lifetime_stats")
        return {r["key"]: r["count"] for r in cur.fetchall()}

    def _seed_lifetime_if_needed(self) -> None:
        # One-time backfill so existing installations don't start at zero.
        if self.get_poller_state("lifetime_seeded") == "1":
            return
        cur = self._con.execute("SELECT COUNT(*) as c FROM files")
        self._seed_lifetime("total_scanned", cur.fetchone()["c"])
        cur = self._con.execute("SELECT COUNT(*) as c FROM files WHERE flagged = 1")
        self._seed_lifetime("total_flagged", cur.fetchone()["c"])
        cur = self._con.execute(
            "SELECT review_state, state_source, COUNT(*) as c FROM files "
            "WHERE review_state IN ('approved', 'quarantined', 'rejected') "
            "GROUP BY review_state, state_source"
        )
        for r in cur.fetchall():
            source = r["state_source"] or "auto"
            self._seed_lifetime(f"{r['review_state']}_{source}", r["c"])
        self.set_poller_state("lifetime_seeded", "1")

    # ------------------------------------------------------------------
    # Errors
    # ------------------------------------------------------------------

    def record_error(self, path: str, message: str) -> None:
        now = datetime.now(timezone.utc).isoformat()
        self._con.execute(
            "INSERT INTO errors (path, message, recorded_at) VALUES (?, ?, ?)",
            (path, message, now),
        )
        self._con.commit()

    # ------------------------------------------------------------------
    # Poller state
    # ------------------------------------------------------------------

    # ------------------------------------------------------------------
    # Scan state (used by stop-scan feature)
    # ------------------------------------------------------------------

    def set_scan_pid(self, pid: int, expected=_UNCHECKED) -> bool:
        """Record the full-scan PID (a LAUNCH marker, not proof of a running
        scan). With *expected* the write is conditional on the recorded
        value being exactly that — None = only while no PID is recorded, an
        int = only while that PID is recorded (round-7 fix 5) — so a launch
        never overwrites a marker another writer published meanwhile.
        Returns whether the marker was written."""
        value = str(pid)
        if expected is _UNCHECKED:
            self.set_poller_state("scan_pid", value)
            return True
        if expected is None:
            cur = self._con.execute(
                "INSERT OR IGNORE INTO state (key, value) VALUES ('scan_pid', ?)", (value,))
        else:
            # A compare-and-set in ONE statement: nothing is inserted when the
            # recorded value is not the expected one (an upsert alone would
            # insert unconditionally when no row exists).
            cur = self._con.execute(
                "INSERT INTO state (key, value) SELECT 'scan_pid', ? "
                "WHERE EXISTS (SELECT 1 FROM state WHERE key = 'scan_pid' AND value = ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value WHERE state.value = ?",
                (value, str(expected), str(expected)))
        self._con.commit()
        return cur.rowcount == 1

    def clear_scan_pid(self, expected=_UNCHECKED) -> bool:
        """Clear the full-scan PID marker. With *expected* (the PID value the
        caller actually OBSERVED) only that value is cleared (round-7 fix
        5): a newer marker published between the observation and this write
        is not ours to erase. Returns whether a marker was cleared."""
        if expected is _UNCHECKED:
            cur = self._con.execute("DELETE FROM state WHERE key = 'scan_pid'")
        else:
            cur = self._con.execute(
                "DELETE FROM state WHERE key = 'scan_pid' AND value = ?", (str(expected),))
        self._con.commit()
        return cur.rowcount == 1

    def get_scan_pid(self) -> Optional[int]:
        val = self.get_poller_state("scan_pid")
        if not val:
            return None
        try:
            return int(val)
        except (TypeError, ValueError):
            # Unparseable stored value (e.g. restored from a foreign backup):
            # treat as not-running rather than crashing the API consumer.
            return None

    # ── The ACTIVE scan registration (round-8 fix 5) ─────────────────
    # The launch marker above says a child was SPAWNED; it is not proof that
    # a scan runs (the child may defer, exit 6/7, or lose the full-scan
    # lock). The scan that really holds the full-scan lock registers ITSELF
    # — its own pid and a fresh token — under this key; the status endpoint
    # and Stop key on it, and the scan's stop polling keys on its token, so
    # a newer launch marker never revives an older scan and a marker alone
    # never reads as running.
    SCAN_ACTIVE_KEY = "scan_active"

    def register_scan_active(self, pid: int) -> str:
        """The running scan registers itself; returns its token. Written
        under the full-scan lock, so it replaces any (stale) registration
        unconditionally: the writer IS the active scan."""
        token = uuid.uuid4().hex
        self.set_poller_state(self.SCAN_ACTIVE_KEY,
                              json.dumps({"pid": int(pid), "token": token}))
        return token

    def scan_active(self) -> "tuple[int, str] | None":
        """(pid, token) of the registered active scan, or None when none is
        registered or the value is malformed (never a crash)."""
        raw = self.get_poller_state(self.SCAN_ACTIVE_KEY)
        if not raw:
            return None
        try:
            value = json.loads(raw)
            return int(value["pid"]), str(value["token"])
        except (TypeError, ValueError, KeyError):
            return None

    def scan_active_is(self, token: str) -> bool:
        """True while the registration still carries *token* (this scan's)."""
        active = self.scan_active()
        return active is not None and active[1] == token

    def clear_scan_active(self, token: str) -> bool:
        """Clear the registration only while it still carries *token* — the
        value the caller verifiably owns — so a scan's exit never erases a
        newer scan's registration. The compare-and-delete is on the exact
        stored value observed. Returns whether one was cleared."""
        raw = self.get_poller_state(self.SCAN_ACTIVE_KEY)
        if raw is None or not self.scan_active_is(token):
            return False
        cur = self._con.execute(
            "DELETE FROM state WHERE key = ? AND value = ?", (self.SCAN_ACTIVE_KEY, raw))
        self._con.commit()
        return cur.rowcount == 1

    def get_poller_state(self, key: str) -> Optional[str]:
        cur = self._con.execute("SELECT value FROM state WHERE key = ?", (key,))
        row = cur.fetchone()
        return row["value"] if row else None

    def set_poller_state(self, key: str, value: str) -> None:
        self._con.execute(
            "INSERT INTO state (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )
        self._con.commit()

    # ------------------------------------------------------------------
    # Scan queue (durable work list fed by the arr history poller)
    # ------------------------------------------------------------------

    def _insert_scan(self, item: dict, now_iso: str) -> None:
        """Queue one scan. A row already waiting for the same path is
        deliberately coalesced into the newer event (latest source/reason/
        history id) and reset to ready — attempts, backoff, last_rc and
        enqueued_at all start over — and its generation is bumped, so a
        child still running for the previous event can no longer touch it."""
        self._con.execute(
            """
            INSERT INTO scan_queue (path, source, reason, history_id, enqueued_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(path) DO UPDATE SET
                source           = excluded.source,
                history_id       = excluded.history_id,
                reason           = excluded.reason,
                enqueued_at      = excluded.enqueued_at,
                attempts         = 0,
                next_attempt_at  = NULL,
                last_rc          = NULL,
                generation       = scan_queue.generation + 1
            """,
            (item["path"], item["source"], item["reason"],
             item.get("history_id"), now_iso),
        )

    def _set_state(self, key: str, value) -> None:
        self._con.execute(
            "INSERT INTO state (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, str(value)),
        )

    def enqueue_scans_and_advance(self, items, cursor_key, cursor_value=None,
                                  state_extra: Optional[dict] = None) -> Optional[dict]:
        """Enqueue *items* and move the history cursor(s) in ONE transaction.

        Either everything happens or nothing does: a failure after some
        inserts is rolled back, so a cursor can never skip events that were
        not queued. *items* are dicts with path/source/reason/history_id.
        *cursor_key* is a single state key (with *cursor_value*) or a dict of
        {state key: value} for the per-event-type cursors. *state_extra* holds
        further state keys (overflow/truncation evidence) that must be
        durable together with the cursor they describe.

        Returns what the COMMITTED transaction wrote — {"cursors": {key:
        value}, "queued": rows, "state": [keys]} — or None when there was
        nothing to write. Callers report these values, never what they
        intended (round-3 fix 6); a failed commit raises after rolling
        back, so it returns nothing.
        """
        cursors = dict(cursor_key) if isinstance(cursor_key, dict) \
            else {cursor_key: cursor_value}
        if not items and not cursors and not state_extra:
            return None
        now = datetime.now(timezone.utc).isoformat()
        try:
            for item in items:
                self._insert_scan(item, now)
            for key, value in cursors.items():
                self._set_state(key, value)
            for key, value in (state_extra or {}).items():
                self._set_state(key, value)
            self._con.commit()
        except Exception:
            self._con.rollback()
            raise
        return {"cursors": {k: str(v) for k, v in cursors.items()},
                "queued": len(items), "state": sorted((state_extra or {}).keys())}

    def list_ready_scans(self, limit: int, now_iso: str) -> list:
        """Queued scans whose backoff (if any) has elapsed, oldest first."""
        cur = self._con.execute(
            "SELECT * FROM scan_queue "
            "WHERE next_attempt_at IS NULL OR next_attempt_at <= ? "
            "ORDER BY enqueued_at, path LIMIT ?",
            (now_iso, int(limit)),
        )
        return cur.fetchall()

    def _commit(self) -> None:
        """Commit, or roll back and re-raise. A failed commit leaves the
        transaction open on the connection; a later commit would then
        publish the half-done write with unrelated work (round-3 fix 6 —
        the same discipline finish_scan and enqueue_scans_and_advance
        already have)."""
        try:
            self._con.commit()
        except Exception:
            self._con.rollback()
            raise

    def mark_scan_retry(self, path: str, generation: int, rc: int,
                        next_attempt_at: str) -> bool:
        """Record a failed attempt on the row ONLY if it is still the
        generation the child was started for (False = superseded)."""
        cur = self._con.execute(
            "UPDATE scan_queue SET attempts = attempts + 1, last_rc = ?, "
            "next_attempt_at = ? WHERE path = ? AND generation = ?",
            (rc, next_attempt_at, path, int(generation)),
        )
        self._commit()
        return cur.rowcount == 1

    def defer_scan(self, path: str, generation: int, next_attempt_at: str) -> bool:
        """Re-schedule without counting an attempt (e.g. the file is busy)."""
        cur = self._con.execute(
            "UPDATE scan_queue SET next_attempt_at = ? "
            "WHERE path = ? AND generation = ?",
            (next_attempt_at, path, int(generation)),
        )
        self._commit()
        return cur.rowcount == 1

    def delete_scan(self, path: str, generation: Optional[int] = None) -> bool:
        """Remove the row; with *generation*, only if it is still that
        generation (compare-and-delete, so an old child's completion never
        removes a newer same-path row)."""
        if generation is None:
            cur = self._con.execute("DELETE FROM scan_queue WHERE path = ?", (path,))
        else:
            cur = self._con.execute(
                "DELETE FROM scan_queue WHERE path = ? AND generation = ?",
                (path, int(generation)),
            )
        self._commit()
        return cur.rowcount == 1

    def finish_scan(self, path: str, generation: int, message: str) -> bool:
        """Terminal failure: record the error and drop the row in ONE
        transaction (a lock between two commits could duplicate the error),
        and only while the row is still the child's generation."""
        try:
            cur = self._con.execute(
                "DELETE FROM scan_queue WHERE path = ? AND generation = ?",
                (path, int(generation)),
            )
            if cur.rowcount != 1:
                self._con.rollback()
                return False
            self._con.execute(
                "INSERT INTO errors (path, message, recorded_at) VALUES (?, ?, ?)",
                (path, message, datetime.now(timezone.utc).isoformat()),
            )
            self._con.commit()
            return True
        except Exception:
            self._con.rollback()
            raise

    def scan_queue_depth(self) -> int:
        return self._con.execute("SELECT COUNT(*) FROM scan_queue").fetchone()[0]

    def scan_queue_generation(self, path: str) -> Optional[int]:
        """Generation of the queued row for *path*, or None when the path
        is not queued (the dispatcher's adopt-or-discard check after a
        database handle was reopened, round-2 fix 4)."""
        row = self._con.execute(
            "SELECT generation FROM scan_queue WHERE path = ?", (path,)
        ).fetchone()
        return int(row["generation"]) if row else None

    # ------------------------------------------------------------------
    # Missing files (v1.0.12): records whose file left the library are
    # labelled, never auto-deleted; only an explicit operator action (the
    # purge, or Clean Database — same protection) removes them.
    # Safety rules (round-1 fix 1, fail closed in round-2 fix 1):
    #   * only a confirmed ENOENT counts as absence. EACCES/EIO/ESTALE/... are
    #     indeterminate and leave the row untouched.
    #   * nothing is labelled without a configured, TRUSTED watch root: the
    #     mount backing it must have been observed consistent
    #     ROOT_IDENTITY_CONFIRM_SWEEPS times in a row; a first observation, a
    #     changed identity and an unreachable root all mean untrusted.
    #   * a row is labelled only after MISSING_CONFIRM_SWEEPS consecutive
    #     trusted observations, so an arr replacing a file (unlink + rename)
    #     never becomes "missing"; the label records missing_since.
    #   * every transition is a compare-and-set on the monotonic row revision
    #     (updated_at never changed on verdicts, so it guarded nothing).
    #   * purge/clean require missing_since ≥ PURGE_MIN_AGE_DAYS, a fresh
    #     ENOENT and a trusted root identity, refuse everything else with a
    #     reason, and hold the per-path scan lock across row + sheet removal.
    #   * destructive cleanup additionally requires the OPERATOR SENTINEL
    #     (round-4 fix 3): a file named ROOT_SENTINEL created once by hand
    #     in the watched root. A mount outage that leaves an empty directory
    #     (or a fallback mount) can satisfy three consistent observations of
    #     a NEW identity — it cannot fabricate that file. Without it nothing
    #     destructive ever happens; labelling (non-destructive) still may.
    #   * the sentinel is valid only on the root's OWN mount (st_dev equal to
    #     the root directory's), the root's mountinfo identity is required (no
    #     st_dev fallback for cleanup), and the mount backing each path is
    #     EVIDENCE recorded while the media was present (round-6 fix 3): by
    #     the scan that wrote the row and by every sweep observation of a
    #     present file, carried forward to the label. A label without prior
    #     evidence (never seen present, or recorded by an earlier build
    #     without the mount id) never happens / authorizes nothing, and a
    #     nested backing mount that went away — every file under it gone at
    #     once while the parent keeps its sentinel — authorizes nothing then
    #     either, before or after the first label (round-5 fix 4).
    #   * the identity includes the mountinfo MOUNT ID (round-6 fix 3): a
    #     remount or same-device bind mount at the same point is a new
    #     identity, and the sentinel must sit on the root's own mount
    #     instance (root and sentinel resolve to the same visible mount).
    #   * the mount of a path is the VISIBLE mount of the OPENED object
    #     (/proc/self/fdinfo mnt_id), or of its nearest existing ancestor
    #     when absent — never a longest-prefix/highest-id guess over the
    #     table, which a later mount on an ancestor shadows (round-7 fix
    #     3); the path's mount must be the root's mount by FULL identity
    #     (device alone let a same-device nested mount through), the
    #     sentinel's actual mount is verified the same way, and last-good
    #     evidence is never replaced by absence (a root remount voids a
    #     label inert with its evidence kept; an unreadable scan-time table
    #     or an indeterminate identity keeps the previous value). Round 8:
    #     EVIDENCE comes only from a PRESENT media descriptor — the scan's
    #     pinned descriptor, or one open on the exact media object for a
    #     sweep observation — while the ancestor lookup serves ABSENT-path
    #     eligibility only and is never evidence of presence; mount options
    #     are not part of the identity (justified at _mount_table).
    #   * a changed root identity resets the root's candidates as well as its
    #     streak: an absence observed under the previous mount is no
    #     evidence under the new one.
    # ------------------------------------------------------------------

    MISSING_CONFIRM_SWEEPS       = 2
    ROOT_IDENTITY_CONFIRM_SWEEPS = 3
    PURGE_MIN_AGE_DAYS           = 7
    ROOT_SENTINEL                = ".safescanarr-root"
    ROOT_SENTINEL_HINT           = ("no %s sentinel file in the watch root: create it once by hand "
                                    "in that directory to allow record cleanup (records are kept "
                                    "until then)") % ROOT_SENTINEL

    @staticmethod
    def _mount_table():
        """[(mount_point, major:minor, mount_id)] from /proc/self/mountinfo,
        or None when it cannot be read (only then does the st_dev fallback
        apply). The mount ID (mountinfo field 1) is what distinguishes a
        REMOUNT or a same-device bind mount from the mount it replaced —
        major:minor and mount point alone do not (round-6 fix 3) — and it is
        the key the opened object's mount is looked up by (round-7 fix 3).

        Mount OPTIONS (mountinfo field 6: ro/rw, nosuid, nodev, noexec,
        relatime, nosymfollow, ...) are deliberately NOT part of the
        identity (round-8 fix 3): the policy built on this table is about
        WHICH mount instance backs a path — whether the set of objects a
        path resolves to changed — and no option in that field alters path
        resolution (a remount that changes options on a bind mount is a new
        mount id anyway; a plain `remount,ro` keeps the same instance and
        the same objects, readable). The sentinel, trust streak and
        evidence compare the identity triple, which is what a topology
        change alters and an option change does not."""
        try:
            with open("/proc/self/mountinfo", "r", encoding="utf-8", errors="replace") as fh:
                out = []
                for line in fh:
                    f = line.split()
                    if len(f) < 5:
                        continue
                    try:
                        mid = int(f[0])
                    except ValueError:
                        continue
                    out.append((_unescape_mount_path(f[4]), f[2], mid))
                return out
        except OSError:
            return None

    @staticmethod
    def _fd_mount_id(fd: int) -> "int | None":
        """The kernel's mount id of the VISIBLE mount backing the OPEN
        descriptor *fd* (``/proc/self/fdinfo``, Linux 3.15+): the mount of
        the exact object the descriptor pins, read from one descriptor —
        no separate path lookup that a vanished or replaced name could
        answer differently. None when the kernel does not expose it or the
        file cannot be read (indeterminate: callers carry last-good
        evidence, never produce new)."""
        try:
            with open(f"/proc/self/fdinfo/{fd}", "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if line.startswith("mnt_id:"):
                        return int(line.split()[1])
                return None
        except (OSError, ValueError):
            return None

    @staticmethod
    def _object_mount_id(path: str) -> "int | None":
        """ABSENT-PATH ELIGIBILITY ONLY (round-8 fix 3): the ``mnt_id`` of an
        ``O_PATH`` descriptor on *path* or — when the path is absent — on
        its nearest existing ancestor. This is how a cleanup decides which
        mount a GONE file's path lies on today; it is never evidence of
        presence, because the ancestor fallback answers for a path that no
        longer names the media (the sweep and the scan take their evidence
        from a present media descriptor instead, see _present_identity).
        None when no descriptor can be opened or the kernel exposes no id."""
        probe = path
        while True:
            try:
                fd = os.open(probe, os.O_PATH)
            except OSError:
                parent = os.path.dirname(probe)
                if parent == probe:
                    return None
                probe = parent
                continue
            try:
                return Database._fd_mount_id(fd)
            finally:
                os.close(fd)

    @staticmethod
    def _mount_identity(path: str, mounts: "list | None"):
        """``[major:minor, mount_point, mount_id]`` of the mount backing
        *path* TODAY, by _object_mount_id — i.e. the path's own mount or its
        nearest existing ancestor's when absent. For absent-path
        eligibility (cleanup rechecks, root and sentinel probes of objects
        known to exist); NOT evidence that media is present (round-8 fix
        3). None when the table is unreadable, the id is unavailable, or no
        table entry has it (indeterminate: callers fail closed)."""
        if mounts is None:
            return None
        mid = Database._object_mount_id(path)
        if mid is None:
            return None
        return Database._identity_for_mount_id(mid, mounts)

    @staticmethod
    def _identity_for_mount_id(mid: "int | None", mounts: "list | None"):
        if mounts is None or mid is None:
            return None
        for mp, dev, m in mounts:
            if m == mid:
                return [dev, mp, mid]
        return None

    @staticmethod
    def _present_identity(path: str, mount_fd: "int | None" = None):
        """Backing-mount EVIDENCE of a PRESENT media object (round-8 fix
        3): from the descriptor the caller already pinned (*mount_fd*, the
        scan's analyzed descriptor) or from ONE descriptor opened here on
        the exact media object — open, fstat (a regular file), mount
        lookup on that fd. The nearest-existing-ancestor fallback is never
        used: a path that is gone, unreadable (EACCES/ESTALE/EIO...) or not
        a regular file yields None — indeterminate, never evidence — and
        the caller carries last-good evidence. None also when the mount
        table is unreadable."""
        mounts = Database._mount_table()
        if mounts is None:
            return None
        own = False
        fd = mount_fd
        if fd is None:
            try:
                fd = os.open(path, os.O_RDONLY)
                own = True
            except OSError:
                return None
        try:
            try:
                st = os.fstat(fd)
            except OSError:
                return None
            if not stat.S_ISREG(st.st_mode):
                return None           # not the media object: no evidence
            return Database._identity_for_mount_id(Database._fd_mount_id(fd), mounts)
        finally:
            if own:
                os.close(fd)

    @staticmethod
    def _observe_present(path: str, mounts: "list | None") -> "tuple[str, list | None]":
        """ONE present-sweep observation of *path* (round-8 fix 3): opens
        the exact media object once, fstats it and takes the mount id from
        that same descriptor. Returns ("present", identity-or-None) for a
        regular file (identity None when the mount is indeterminate or the
        table unreadable — the caller carries last-good evidence),
        ("absent", None) for a confirmed ENOENT, ("indeterminate", None) for
        every other error or a non-regular file. The nearest-existing-
        ancestor lookup is never consulted: it may only serve absent-path
        eligibility, never evidence of presence."""
        try:
            fd = os.open(path, os.O_RDONLY)
        except FileNotFoundError:
            return "absent", None
        except OSError:
            return "indeterminate", None
        try:
            try:
                st = os.fstat(fd)
            except OSError:
                return "indeterminate", None
            if not stat.S_ISREG(st.st_mode):
                return "indeterminate", None
            return "present", Database._identity_for_mount_id(Database._fd_mount_id(fd), mounts)
        finally:
            os.close(fd)

    @staticmethod
    def _probe_root(root: str):
        """Identity of the mount backing *root* (a resolved path):
        ``[major:minor, mount_point, mount_id]`` of the VISIBLE mount of the
        opened root directory, read from /proc/self/fdinfo and
        /proc/self/mountinfo (round-6 fix 3, round-7 fix 3) — a remount or a
        same-device bind mount at the same point is a NEW identity and the
        root's trust streak starts over (unlike st_dev, which is the same
        device for bind mounts, subdirectories and nested mounts). Only when
        mountinfo is unreadable does the st_dev heuristic stand in
        (``["stat", st_dev, is_mount_point]`` — never enough for destructive
        cleanup, see _purge_eligible). None when neither works, and None for
        a directory that does not exist right now (round-4 fix 3): an
        unmounted mount point still has a mountinfo entry, but it is not
        the configured directory, so it must never be reported as its
        identity."""
        try:
            resolved = str(Path(root).resolve())
            if not os.path.isdir(resolved):
                return None
        except (OSError, ValueError):
            return None
        mounts = Database._mount_table()
        if mounts is not None:
            return Database._mount_identity(resolved, mounts)
        try:
            st = os.stat(resolved)
        except OSError:
            return None
        try:
            parent_dev = os.stat(os.path.dirname(resolved) or "/").st_dev
        except OSError:
            parent_dev = st.st_dev
        return ["stat", st.st_dev, parent_dev != st.st_dev]

    @staticmethod
    def _root_for(path: str, roots: dict) -> Optional[str]:
        """The DEEPEST configured root *path* (a resolved DB path) lives
        under: when roots nest (/media and /media/tv), the most specific one
        owns the path (round-4 fix 3)."""
        best = None
        for root, resolved in roots.items():
            if path == resolved or path.startswith(resolved.rstrip("/") + "/"):
                if best is None or len(resolved) > len(roots[best]):
                    best = root
        return best

    @staticmethod
    def _resolved_roots(watch_folders) -> dict:
        roots = {}
        for root in watch_folders or []:
            if root:
                try:
                    roots[root] = str(Path(root).resolve())
                except (OSError, ValueError):
                    continue
        return roots

    def _load_json_state(self, key: str) -> dict:
        try:
            value = json.loads(self.get_poller_state(key) or "{}")
        except (TypeError, ValueError):
            return {}
        return value if isinstance(value, dict) else {}

    # Cross-process serialization of sweep passes (round-3 fix 5): the
    # poller's sweep thread and every full scan's pre-sweep observation
    # share this lock, so two passes never interleave their read → NFS
    # stat walk → write cycle over the shared JSON observation state.
    SWEEP_LOCK_NAME = "missing-sweep"

    def mark_missing_files(self, watch_folders=None,
                           now_iso: Optional[str] = None,
                           lock_base: Optional[str] = None) -> dict:
        """Label rows whose file is confirmed gone as status='missing' and
        un-label rows whose file is back. Only status 'ok' rows are labelled
        (error rows already surface in Review); quarantined and rejected rows
        are left alone because their source is gone on purpose.

        Nothing is labelled unless *watch_folders* is configured AND the
        row's root is trusted: its identity must have been observed
        consistent ROOT_IDENTITY_CONFIRM_SWEEPS sweeps in a row (the first
        observation, a changed identity and an unreachable root are all
        untrusted; unreachable also resets the root's candidates). A row is
        labelled after MISSING_CONFIRM_SWEEPS consecutive trusted ENOENT
        observations and records missing_since.

        One pass at a time, across processes (the SWEEP_LOCK_NAME scan
        lock under *lock_base*, default: the database directory): a pass
        that finds the lock held returns {"skipped": True, ...} and does
        nothing — the shared observation state is read and written only
        inside the lock and the write is one transaction.

        Returns {skipped, missing, returned, voided, candidates, errors,
        unhealthy_roots}. `voided` counts labelled rows whose library was
        remounted (round-5 fix 4, round-7 fix 3): their label date is
        cleared, their backing-mount evidence is KEPT (never replaced by the
        current topology) and the row stays inert — refused at cleanup with
        "missing since unknown" — until its file is seen present again.
        """
        base = lock_base or os.path.dirname(self._db_path)
        with scan_lock(base, self.SWEEP_LOCK_NAME) as held:
            if not held:
                log.info("[sweep] pass skipped: another sweep holds the lock")
                return {"skipped": True, "missing": 0, "returned": 0, "voided": 0,
                        "candidates": 0, "errors": 0, "unhealthy_roots": []}
            result = self._mark_missing_files_locked(watch_folders, now_iso)
            result["skipped"] = False
            return result

    def _mark_missing_files_locked(self, watch_folders, now_iso) -> dict:
        now_iso = now_iso or datetime.now(timezone.utc).isoformat()
        roots = self._resolved_roots(watch_folders)
        identity  = self._load_json_state("watch_root_identity")
        cands     = self._load_json_state("missing_candidates")
        cands_before     = dict(cands)
        identity_before  = json.dumps(identity, sort_keys=True)
        unhealthy = {}
        health = {}                       # one identity observation per root per sweep

        # Observe EVERY configured root once per sweep, not only on ENOENT:
        # trust is built by consecutive consistent observations, and an
        # unreachable root resets both its own streak and its candidates.
        for root, resolved in roots.items():
            cur = self._probe_root(resolved)
            rec = identity.get(root)
            if not isinstance(rec, dict):
                rec = None
            if cur is None:
                health[root] = False
                unhealthy[root] = "unreachable"
                if rec is not None:
                    rec["count"] = 0
                cands = {p: t for p, t in cands.items() if self._root_for(p, roots) != root}
                continue
            if rec is None or rec.get("identity") != cur:
                was = rec.get("identity") if rec is not None else None
                identity[root] = {"identity": cur, "count": 1}
                health[root] = False
                unhealthy[root] = ("identity changed; re-confirming (1/%d)"
                                   if was is not None else
                                   "identity not yet confirmed (1/%d)") % self.ROOT_IDENTITY_CONFIRM_SWEEPS
                # An absence observed under the previous mount is no
                # evidence under the new one (round-4 fix 3): the root's
                # candidates start over with its streak.
                cands = {p: t for p, t in cands.items() if self._root_for(p, roots) != root}
                if was is not None:
                    log.warning("Watch root %s changed identity (%s → %s); nothing under it "
                                "is labelled until %d consistent observations",
                                root, was, cur, self.ROOT_IDENTITY_CONFIRM_SWEEPS)
                continue
            rec["count"] = int(rec.get("count", 0)) + 1
            health[root] = rec["count"] >= self.ROOT_IDENTITY_CONFIRM_SWEEPS
            if not health[root]:
                unhealthy[root] = "identity not yet confirmed (%d/%d)" % (
                    rec["count"], self.ROOT_IDENTITY_CONFIRM_SWEEPS)

        rows = self._con.execute(
            "SELECT path, status, revision, missing_since, missing_mount FROM files "
            "WHERE status IN ('ok', 'missing') "
            "AND review_state NOT IN ('quarantined', 'rejected')"
        ).fetchall()
        # The backing mount of each path (round-5 fix 4, round-6 fix 3):
        # EVIDENCE is recorded while the media is present — the sweep
        # observation here, or the scan that wrote the row (upsert_file) —
        # and carried forward to the label. A label therefore records the
        # mount that verifiably backed the media when it was last seen,
        # never the mount table's current guess at an ABSENT path: an
        # outage of a NESTED backing mount before the first label used to
        # make the parent mount look like it had always backed the path,
        # and both cleanup routes then authorized deletion. Without prior
        # evidence (a row never seen present, or labelled by an earlier
        # build without the mount id) nothing is labelled at all. NULL
        # when mountinfo is unreadable (such a row is never purgeable:
        # fail closed).
        mounts = self._mount_table()
        gone, back, voided, refreshed, errors = [], [], [], [], 0
        for row in rows:
            path = row["path"]
            # ONE observation (round-8 fix 3): presence and backing-mount
            # evidence come from the same descriptor on the exact media
            # object — never from a stat here and a (possibly ancestral)
            # path lookup there.
            seen_state, seen = self._observe_present(path, mounts)
            if seen_state == "indeterminate":
                errors += 1                # indeterminate: never label
                cands.pop(path, None)
                continue
            if seen_state == "present":
                cands.pop(path, None)
                if row["status"] == "missing":
                    # Back: un-labelled. The evidence becomes the mount the
                    # file is verifiably back on — or stays what it was when
                    # that is indeterminate (never replaced by absence).
                    back.append((row, seen))
                elif seen is not None:
                    ev = json.dumps(seen)
                    if row["missing_mount"] != ev:
                        refreshed.append((ev, path))   # carry forward last-good
                continue
            if not roots:
                continue                   # unconfigured: fail closed
            root = self._root_for(path, roots)
            if root is None or not health.get(root):
                continue                   # unknown / untrusted root
            recorded = self._recorded_mount(row["missing_mount"])
            if row["status"] == "missing" and not row["missing_since"] and recorded is not None:
                # A VOIDED label (the library was remounted, below): it stays
                # 'missing' with no date — inert, never purgeable (no
                # missing_since), never re-labelled from absence — until the
                # file is seen present again (round-7 fix 3). A legacy row
                # WITHOUT evidence is already skipped just below.
                cands.pop(path, None)
                continue
            # A label needs evidence recorded while the media was present
            # (round-6 fix 3): three-element [device, mount point, mount
            # id]. A 2-element value is a pre-round-6 label without the
            # id; no value at all means the media was never seen present.
            if recorded is None or len(recorded) < 3:
                continue                   # fail closed: never labelled
            current = self._mount_identity(path, mounts)
            if row["status"] == "missing" and row["missing_since"]:
                # A confirmed label, still gone. Its backing mount is
                # rechecked (round-5 fix 4): when the library itself was
                # remounted (same mount point as the root, new device or
                # mount id) the absence was observed under another mount —
                # no evidence under this one — so the label's date is voided
                # and the observation starts over (a fresh 7 days before
                # purge). The VOID carries forward the CURRENT mount as the
                # new evidence: only rows recorded on the root's own mount
                # are voided, so the path is by construction still on that
                # mount, which now backs it.
                # A label recorded on a NESTED mount point is never
                # re-derived from the parent: that is the outage case, and
                # the row stays refused with its reason until the mount is
                # back (its files return) or the operator removes it by hand.
                # Round 7: a root remount voids the label INERT — its date is
                # cleared, its evidence kept, nothing re-derived from the
                # current table — so such records are refused at cleanup
                # ("missing since unknown") until the file is seen again.
                root_rec = identity.get(root) or {}
                root_mp = root_rec.get("identity", [None, None])[1]
                if current is not None and current != recorded \
                        and recorded[1] == root_mp:
                    # VOIDED (round-7 fix 3): the label's date is cleared and
                    # the row becomes inert; its EVIDENCE IS KEPT — the
                    # current topology is not evidence for absent media.
                    voided.append(row)
                    cands.pop(path, None)
                continue
            if path not in cands:
                cands[path] = now_iso      # first observation: not yet
                continue
            gone.append((row, recorded))
            cands.pop(path, None)         # labelled (a failed CAS restarts it)

        labelled = 0
        try:
            if gone:
                cur = self._con.executemany(
                    "UPDATE files SET status = 'missing', missing_since = ?, "
                    "missing_mount = ?, updated_at = ?, revision = revision + 1 "
                    "WHERE path = ? AND status IN ('ok', 'missing') AND revision = ?",
                    [(now_iso, None if m is None else json.dumps(m), now_iso,
                      r["path"], r["revision"]) for r, m in gone],
                )
                labelled = cur.rowcount if cur.rowcount is not None else len(gone)
            if back:
                self._con.executemany(
                    "UPDATE files SET status = 'ok', missing_since = NULL, "
                    "missing_mount = ?, updated_at = ?, revision = revision + 1 "
                    "WHERE path = ? AND status = 'missing' AND revision = ?",
                    # An indeterminate identity keeps the previous evidence.
                    [(json.dumps(m) if m is not None else r["missing_mount"], now_iso,
                      r["path"], r["revision"]) for r, m in back],
                )
            if voided:
                # missing_mount is deliberately NOT written (round-7 fix 3).
                self._con.executemany(
                    "UPDATE files SET missing_since = NULL, "
                    "updated_at = ?, revision = revision + 1 "
                    "WHERE path = ? AND status = 'missing' AND revision = ?",
                    [(now_iso, r["path"], r["revision"]) for r in voided],
                )
            if refreshed:
                # Evidence refresh only — no revision bump (it is not state
                # anyone compares-and-sets on, and a scanner mid-write must
                # not see its row's revision move under it for this).
                self._con.executemany(
                    "UPDATE files SET missing_mount = ? WHERE path = ?",
                    refreshed,
                )
            if cands != cands_before:
                self._set_state("missing_candidates", json.dumps(cands))
            if json.dumps(identity, sort_keys=True) != identity_before:
                self._set_state("watch_root_identity", json.dumps(identity))
                self._con.execute("DELETE FROM state WHERE key = 'watch_root_mismatch'")
            self._con.commit()
        except Exception:
            self._con.rollback()
            raise
        return {"missing": labelled, "returned": len(back), "voided": len(voided),
                "candidates": len(cands), "errors": errors,
                "unhealthy_roots": sorted(unhealthy)}

    @staticmethod
    def _recorded_mount(raw) -> "list | None":
        """The [device, mount point, mount id] recorded on a missing row (a
        2-element [device, mount point] value is a pre-round-6 label), or
        None when absent or unparseable."""
        try:
            value = json.loads(raw) if raw else None
            if isinstance(value, list) and len(value) in (2, 3):
                return value
        except (TypeError, ValueError):
            pass
        return None

    def list_missing_files(self) -> list:
        cur = self._con.execute(
            "SELECT * FROM files WHERE status = 'missing' "
            "ORDER BY review_state, updated_at DESC"
        )
        return cur.fetchall()

    def _sentinel_on_own_mount(self, root: str) -> tuple:
        """(present, reason): the operator sentinel is valid only when it is
        a regular file whose st_dev equals the watched root DIRECTORY's
        st_dev (round-5 fix 4) — a sentinel that merely shows through from
        another mount (a nested mount's parent, a stacked mount) does not
        authorize cleanup for this root — AND, when the mount table is
        readable, when the SAME visible mount backs the root and its
        sentinel (round-6 fix 3): st_dev alone cannot tell same-device
        bind mounts apart, but the mountinfo mount id can, so the sentinel
        must sit on the root's own mount instance."""
        sentinel = os.path.join(root, self.ROOT_SENTINEL)
        try:
            st = os.stat(sentinel)
            if not stat.S_ISREG(st.st_mode):
                return False, self.ROOT_SENTINEL_HINT
            if os.stat(root).st_dev != st.st_dev:
                return False, ("the %s sentinel is not on the watch root's own mount "
                               "(st_dev differs from the root directory)" % self.ROOT_SENTINEL)
            mounts = self._mount_table()
            if mounts is not None:
                # The ACTUAL visible mounts of the opened root directory and
                # the opened sentinel (round-7 fix 3), compared in full.
                root_mount = self._mount_identity(root, mounts)
                sentinel_mount = self._mount_identity(sentinel, mounts)
                if root_mount is None or sentinel_mount is None or root_mount != sentinel_mount:
                    return False, ("the %s sentinel is on a different mount instance than the "
                                   "watch root (mountinfo id differs); it does not authorize "
                                   "this root" % self.ROOT_SENTINEL)
        except OSError:
            return False, self.ROOT_SENTINEL_HINT
        return True, ""

    def _purge_eligible(self, row, roots: dict, identity: dict,
                        now: datetime) -> tuple:
        """(eligible, reason) for a status='missing' row: purgeable only
        with a recorded missing_since at least PURGE_MIN_AGE_DAYS old, a
        configured root (the deepest one containing the path) whose
        mountinfo identity is trusted right now AND that carries the
        operator sentinel file on its own mount (round-4 fix 3, round-5
        fix 4), and (checked by the caller under the lock) a fresh ENOENT.
        The sentinel is what a mount outage cannot fake: three consistent
        observations of an empty fallback directory are still not
        permission to delete anything.

        Backing mount (round-5 fix 4): the mount backing the PATH was
        recorded when the row was labelled, and the cleanup requires it to
        be unchanged and to be the root's own mount. A nested backing
        mount that disappeared (every file under it ENOENT at once, the
        parent root unchanged and sentinel-bearing) therefore authorizes
        nothing, and a path on a nested mount that is still present is
        refused with the instruction to configure that mount as its own
        watch folder. Destructive cleanup needs the mountinfo identity: the
        st_dev fallback never suffices, and a row labelled without a
        recorded mount (mountinfo unreadable, or an older build) is kept."""
        path = row["path"]
        since = row["missing_since"] if "missing_since" in row.keys() else None
        if not since:
            return False, ("missing since unknown (labelled before this build, restored, or "
                           "voided by a library remount — the record is kept until its file "
                           "is seen present again)")
        try:
            since_dt = datetime.fromisoformat(since)
            if since_dt.tzinfo is None:
                since_dt = since_dt.replace(tzinfo=timezone.utc)
            too_recent = since_dt > now - timedelta(days=self.PURGE_MIN_AGE_DAYS)
        except (TypeError, ValueError):
            return False, "missing since unparseable"
        if too_recent:
            return False, "missing for less than %d days" % self.PURGE_MIN_AGE_DAYS
        if not roots:
            return False, "no watch folder configured"
        root = self._root_for(path, roots)
        if root is None:
            return False, "outside every watch folder"
        rec = identity.get(root)
        cur = self._probe_root(roots[root])
        if cur is None:
            return False, "watch root unreachable"
        if cur[0] == "stat":
            return False, ("mount table unreadable: destructive cleanup needs the "
                           "mountinfo identity of the watch root")
        if (not isinstance(rec, dict) or rec.get("identity") != cur
                or int(rec.get("count", 0)) < self.ROOT_IDENTITY_CONFIRM_SWEEPS):
            return False, "watch root identity not trusted"
        sentinel, reason = self._sentinel_on_own_mount(roots[root])
        if not sentinel:
            return False, reason
        recorded = self._recorded_mount(row["missing_mount"] if "missing_mount" in row.keys() else None)
        if recorded is None:
            return False, ("the mount backing this path when it was labelled is not on "
                           "record (mountinfo was unreadable, or an older build labelled "
                           "it); nothing is removed on an unverified mount")
        if len(recorded) < 3:
            return False, ("the label was recorded without backing-mount evidence "
                           "(an earlier build, before the mount id was part of the "
                           "identity); nothing is removed")
        current = self._mount_identity(path, self._mount_table())
        if current is None:
            return False, ("mount table unreadable or the mount of this path is indeterminate: "
                           "destructive cleanup needs the mountinfo identity")
        if current != recorded:
            return False, ("the mount backing this path changed since it was labelled "
                           f"(recorded {recorded}, now {current}) — a nested mount may "
                           "have gone away; nothing is removed")
        if current != cur:
            # FULL identity (round-7 fix 3): a same-device nested or bind
            # mount inside the root shares the device but not the mount
            # instance, so the root's sentinel does not vouch for it.
            return False, ("the path is on a nested mount (%s, id %s) inside watch folder %s "
                           "(root mount %s, id %s): configure that mount as its own watch "
                           "folder with its own %s sentinel to allow its cleanup"
                           % (current[1], current[2], root, cur[1], cur[2], self.ROOT_SENTINEL))
        return True, ""

    def _delete_missing_row(self, row, output_dir, lock_base, recheck=None) -> tuple:
        """Fresh-stat, then delete the row and its owned sheet while holding
        the per-path scan lock, so a scanner can neither recreate the row
        between DELETE and the unlink nor regenerate the sheet. Ownership of
        a legacy sheet is decided while the row still exists. With
        *recheck* (round-5 fix 4) the eligibility — root trust, sentinel,
        backing mount — is evaluated AGAIN under the lock, right before the
        fresh ENOENT and the CAS, instead of a pre-lock decision being
        carried through a mount transition. The DELETE itself compares the
        INCARNATION as well as path, status and revision (round-8 fix 6):
        a row selected before the lock whose path was re-occupied, between
        the list read and the lock, by a DIFFERENT record at the same
        revision is not removed — only the exact insertion the caller
        selected. Returns (deleted, reason, sheets_removed)."""
        path = row["path"]
        with scan_lock(lock_base or os.path.dirname(self._db_path), file_lock_name(path)) as held:
            if not held:
                return False, "a scan of this file is running", 0
            if recheck is not None:
                ok, reason = recheck(row)
                if not ok:
                    return False, reason, 0
            try:
                os.stat(path)
                return False, "file is present", 0
            except OSError as e:
                if e.errno != errno.ENOENT:
                    return False, "stat indeterminate (%s)" % errno.errorcode.get(e.errno, e.errno), 0
            sheet = None
            if output_dir and row["review_state"] != "rejected":
                sheet = self.owned_sheet(output_dir, path)   # rejected sheets stay as audit trail
            incarnation = row["incarnation"] if "incarnation" in row.keys() else None
            cur = self._con.execute(
                "DELETE FROM files WHERE path = ? AND status = 'missing' AND revision = ? "
                "AND incarnation = ?",
                (path, row["revision"], incarnation),
            )
            if cur.rowcount != 1:
                self._con.rollback()
                return False, "row changed during cleanup", 0
            self._con.commit()
            removed = 0
            if sheet is not None and sheet.exists():
                try:
                    sheet.unlink()
                    removed = 1
                except OSError as e:
                    log.warning("Could not delete sheet %s: %s", sheet, e)
            return True, "", removed

    def purge_missing_files(self, watch_folders=None, output_dir=None,
                            now_iso: Optional[str] = None, lock_base=None,
                            confirmed=None) -> dict:
        """Delete the records labelled status='missing' and their owned
        contact sheets — ONLY the purgeable ones (round-2 fix 1): recorded
        missing for at least PURGE_MIN_AGE_DAYS, still a confirmed ENOENT
        on a trusted watch root that carries the operator sentinel file on
        its own mount (round-4 fix 3, round-5 fix 4, round-6 fix 3), with
        the mount backing the path unchanged since the label (and recorded
        while the media was present) and being the root's own, each removed
        under the per-path scan lock with the eligibility rechecked there.

        *confirmed* (round-6 fix 6, round-7 fix 6) binds the purge to the
        exact rows the operator confirmed: a dict {path: (revision,
        incarnation)}. Rows not in it, at another revision, or at another
        incarnation (a DIFFERENT insertion of the same path — the identity
        is created on insert and never reused) are skipped with a reason —
        the server may not remove anything the operator has not seen,
        whatever changed meanwhile. A confirmed path that is no longer in
        the missing list is reported as such. Every other row is refused
        with a reason; nothing is removed automatically anywhere. Media
        files are never touched: the record's file was confirmed gone, and
        this removes only the record and its own sheet.

        Returns {"removed": rows, "sheets": n, "refused": [(path, reason)]}.
        """
        roots = self._resolved_roots(watch_folders)
        identity = self._load_json_state("watch_root_identity")
        now = datetime.fromisoformat(now_iso) if now_iso else datetime.now(timezone.utc)
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)
        removed, refused, sheets = [], [], 0
        seen = set()
        for row in self.list_missing_files():
            seen.add(row["path"])
            if confirmed is not None:
                if row["path"] not in confirmed:
                    refused.append((row["path"], "not among the rows confirmed for this purge "
                                               "(the missing list changed since the confirmation)"))
                    continue
                want_rev, want_inc = confirmed[row["path"]]
                if int(row["revision"]) != int(want_rev):
                    refused.append((row["path"], "changed since the confirmation"))
                    continue
                if not want_inc or row["incarnation"] != want_inc:
                    refused.append((row["path"], "a different record of this path than the one "
                                               "confirmed (row identity differs: the record was "
                                               "removed and re-created since the confirmation)"))
                    continue
            ok, reason = self._purge_eligible(row, roots, identity, now)
            if ok:
                ok, reason, n = self._delete_missing_row(
                    row, output_dir, lock_base,
                    recheck=lambda r: self._purge_eligible(r, roots, identity, now))
                if ok:
                    removed.append(row)
                    sheets += n
            if not ok:
                refused.append((row["path"], reason))
        if confirmed is not None:
            # A confirmed path that is no longer a missing record (purged,
            # cleaned, returned or re-created since) is reported, never
            # silently dropped (round-7 fix 6).
            for path in confirmed:
                if path not in seen:
                    refused.append((path, "no longer present in the missing list "
                                          "(removed, returned or changed since the confirmation)"))
        return {"removed": removed, "sheets": sheets, "refused": refused}

    def clean_missing_files(self, watch_folders=None, output_dir=None,
                            now_iso: Optional[str] = None, lock_base=None) -> dict:
        """Clean Database: remove purgeable missing records and their owned
        sheets — the SAME protection as purge_missing_files (this used to be
        a second, unprotected deletion path). A record whose file is merely
        absent right now, outside the watch folders, on an unverified or
        changed backing mount, or without a sentinel is kept: an
        unconfigured or unmounted library must never turn into a mass
        deletion. A contact sheet is not required (only an OWNED one is
        removed along with its record). Quarantined rows are skipped.
        Returns {records, sheets, refused}.
        """
        roots = self._resolved_roots(watch_folders)
        identity = self._load_json_state("watch_root_identity")
        now = datetime.fromisoformat(now_iso) if now_iso else datetime.now(timezone.utc)
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)
        records = sheets = refused = 0
        for row in self.list_missing_files():
            if row["review_state"] == "quarantined":
                continue
            ok, reason = self._purge_eligible(row, roots, identity, now)
            if ok:
                ok, reason, n = self._delete_missing_row(
                    row, output_dir, lock_base,
                    recheck=lambda r: self._purge_eligible(r, roots, identity, now))
                if ok:
                    records += 1
                    sheets += n
            if not ok:
                refused += 1
        return {"records": records, "sheets": sheets, "refused": refused}

    # ── Restore marker (round-2 fix 4; ADVISORY since round-4 fix 2) ───
    # The admission barrier (fileops.admission_*) is what excludes scanners
    # from a restore; this timestamped marker is only logged by scanners
    # and the dispatcher, never gated on. It is set before staging and
    # cleared after publication (from the published database) and on
    # failure (from the live one); a marker older than the stale budget is
    # a crash relic. Kept because it is cheap diagnostic state.
    RESTORE_IN_PROGRESS_KEY   = "restore_in_progress"
    RESTORE_MARKER_STALE_SECONDS = 1800

    def restore_in_progress(self, now: Optional[datetime] = None) -> bool:
        raw = self.get_poller_state(self.RESTORE_IN_PROGRESS_KEY)
        if not raw:
            return False
        try:
            since = datetime.fromisoformat(raw)
        except (TypeError, ValueError):
            return True                   # unparseable: fail closed
        if since.tzinfo is None:
            since = since.replace(tzinfo=timezone.utc)
        now = now or datetime.now(timezone.utc)
        return (now - since).total_seconds() < self.RESTORE_MARKER_STALE_SECONDS

    def set_restore_in_progress(self) -> None:
        self.set_poller_state(self.RESTORE_IN_PROGRESS_KEY,
                              datetime.now(timezone.utc).isoformat())

    def clear_restore_in_progress(self) -> None:
        self._con.execute("DELETE FROM state WHERE key = ?", (self.RESTORE_IN_PROGRESS_KEY,))
        self._con.commit()

    # ------------------------------------------------------------------
    # Web sessions ("remember me" server-side revocation)
    # ------------------------------------------------------------------

    def create_web_session(self, rid_hash: str, expires_at: int,
                           ip: Optional[str] = None,
                           user_agent: Optional[str] = None) -> None:
        now = int(datetime.now(timezone.utc).timestamp())
        self._con.execute(
            "INSERT OR REPLACE INTO web_sessions "
            "(rid_hash, created_at, expires_at, last_used_at, ip, user_agent) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (rid_hash, now, int(expires_at), now, ip, (user_agent or "")[:200]),
        )
        self._con.commit()

    def get_web_session(self, rid_hash: str) -> Optional[sqlite3.Row]:
        cur = self._con.execute(
            "SELECT * FROM web_sessions WHERE rid_hash = ?", (rid_hash,)
        )
        return cur.fetchone()

    def touch_web_session(self, rid_hash: str, now: int) -> None:
        self._con.execute(
            "UPDATE web_sessions SET last_used_at = ? WHERE rid_hash = ?",
            (int(now), rid_hash)
        )
        self._con.commit()

    def delete_web_session(self, rid_hash: str) -> None:
        self._con.execute(
            "DELETE FROM web_sessions WHERE rid_hash = ?", (rid_hash,)
        )
        self._con.commit()

    def delete_web_sessions_except(self, rid_hash: Optional[str]) -> int:
        """Delete all remembered-session rows except rid_hash (may be None)."""
        if rid_hash:
            cur = self._con.execute(
                "DELETE FROM web_sessions WHERE rid_hash != ?", (rid_hash,)
            )
        else:
            cur = self._con.execute("DELETE FROM web_sessions")
        self._con.commit()
        return cur.rowcount

    def purge_expired_web_sessions(self, now: int) -> int:
        cur = self._con.execute(
            "DELETE FROM web_sessions WHERE expires_at < ?", (int(now),)
        )
        self._con.commit()
        return cur.rowcount

    def close(self) -> None:
        self._con.close()
