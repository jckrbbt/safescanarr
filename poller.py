#!/usr/bin/env python3
"""
safescanarr/poller.py
Polls Sonarr and Radarr history for new imports and renames into a durable
scan queue, then runs queued scans through a bounded dispatcher (v1.0.12).

Flow per poll interval: history → scan_queue rows (+ cursors, atomically) →
at most MAX_CONCURRENT_SCANS scanner children at a time → row deleted on
success, retried with backoff on failure, SCAN-MISS after the last retry.

Round-1 review changes (docs/v1.0.12-round1-fixes.md):
  * INDEPENDENT cursor per event type (imports vs renames): history ids are
    global per arr, but the two streams are fetched in separate requests, so
    a shared cursor let one request's result acknowledge the other's events.
  * scan_queue rows carry a generation; a child may only finish the row it
    was started for.
  * Each child runs in its own process group; the group is killed and reaped
    on timeout and the slot stays reserved until the child has really exited.
  * Database errors are isolated per service and per subsystem; one summary
    line per service per cycle is always emitted.
  * The missing-file sweep runs in its own thread (bounded NFS stat work).

Round-2 review changes (docs/v1.0.12-round2-fixes.md):
  * The history walk is BEST-EFFORT: OFFSET-by-date paging is not a
    snapshot. It stops only at a page with no new id at all, re-walks from
    page 1 up to MAX_REWALKS times until two consecutive walks agree (dedupe
    by id across walks), skips malformed records per record, and relies on
    the scheduled full scan for whatever moves after its final walk.
  * A running job survives a same-inode database reopen; it is discarded
    only when the database file was replaced or its generation is gone.
  * A restore-in-progress marker (state key restore_in_progress) makes the
    dispatcher launch nothing and re-schedule children that exit 6.

Round-3 review changes (docs/v1.0.12-round2-fixes.md, fixes 5-8):
  * Supervision: a dedicated dispatch thread with a bounded tick (own DB
    handle); poll()-only reaping plus one short bounded wait for killed
    children; the process GROUP is signalled before the leader is reaped
    and, after a reap, only through a pidfd pinned at spawn; a stale job
    keeps its slot until its child has really exited; shutdown closes
    admission, then terminates every tracked child (queue, scheduled,
    manual, requeue — all registered at spawn under one lock) and stops
    the sweep thread.
  * Truthful summaries: the per-service line reports what the committed
    transaction returned; explicit outcomes for config/db-open failures;
    per-service due clocks; a handle that failed for one service is
    reopened before the next; naive poller_pause_until ignored.
  * Lock storage failures (not flock contention) are exit 7 and retried
    with backoff; sweep passes are serialized by a cross-process lock.

Round-4 review changes (docs/v1.0.12-round3-fixes.md, release fixes):
  * Admission barrier: the history commit, the dispatcher's outcome writes
    and launches, and the sweep take a SHARED flock claim of
    BASE_DIR/scan-locks/admission.lock for their duration; a database
    restore takes the EXCLUSIVE claim (bounded wait) from before its
    preflight through publication. The restore_in_progress marker is
    advisory only.
  * Supervision: the process group is signalled through the pidfd with
    PIDFD_SIGNAL_PROCESS_GROUP where the kernel has it (never a numeric
    pgid after a reap); shutdown is a request answered by one owner thread
    (the signal handler never runs the cleanup); closing admission is
    final; ordinary launcher children are reaped on normal exit.
  * Record ids are validated before use (a JSON 1e999 is skipped and
    counted); truncation logs state fetched/attempted/committed; a config
    that cannot be read still yields one summary per service.

Round-5 review changes (docs/v1.0.12-round5-request.md):
  * No writable database connection before the admission claim: the
    sweep and the poller/dispatcher handle are opened UNDER the shared
    claim, and a writer under the claim checks that its handle is still
    the live database (same inode) before publishing work a restore may
    have replaced.
  * One lifecycle owner: the dispatch tick's reap/timeout pass and the
    shutdown hold one lock, so no child is reaped, signalled or closed by
    two threads; the spawn+register flag outlives the deferred-signal
    mask restoration.
  * Truncation lines count per event type (fetched / attempted /
    committed / skipped with the reasons), not service-wide totals.
"""

import atexit
import contextlib
import errno
import json
import logging
import os
import signal
import sqlite3
import subprocess
import sys
import threading
import time
import traceback
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

# Derive the app directory from this file so the code works from any checkout
# location (and keeps working for existing /opt/safescanarr installs).
_APP_DIR = Path(__file__).resolve().parent
if str(_APP_DIR) not in sys.path:
    sys.path.insert(0, str(_APP_DIR))

from config import Config
from database import Database
from fileops import admission_shared
from pathutil import is_within

log = logging.getLogger(__name__)

SCANNER = str(_APP_DIR / "scanner.py")

# eventType → (data key holding the file path, queue reason).
# ONE request per event type with a single eventType=N value: Sonarr v3
# parses the filter with Convert.ToInt32 (a comma list is HTTP 500) and
# Sonarr v4/Radarr bind int[] (repeated keys only, never comma-split), so
# this is the only form that works on every version (spec v1.0.12 §1.4).
# Types 2 (Sonarr SeriesFolderImported) / 7 (Radarr MovieFolderImported)
# are never written by either arr's HistoryService, so polling them gains
# nothing. History ids are global across event types within one arr, BUT the
# types are fetched in separate HTTP requests, so each type keeps its OWN
# cursor (round-1 fix 2): a shared cursor acknowledged whichever request
# happened to see the higher id and dropped the other's interleaved event.
SONARR_EVENTS = {3: ("importedPath", "imported"), 6: ("path", "renamed")}
RADARR_EVENTS = {3: ("importedPath", "imported"), 8: ("path", "renamed")}

PAGE_SIZE         = 100   # history records per page after the first run
FIRST_RUN_WINDOW  = 50    # no stored cursor: newest page only (bounded re-trigger)
MAX_PAGES         = 20    # default for poll_max_pages: 2000 events per type per cycle

MAX_SCAN_ATTEMPTS      = 3
RETRY_BACKOFF_SECONDS  = 60   # × 2^(attempt-1)
BUSY_RETRY_SECONDS     = 30   # scanner exit 5: another scan holds this file
TICK_SECONDS           = 5
LAUNCH_FAILED_RC       = -1   # synthetic rc when the scanner could not be spawned

# scanner.py --file exit codes (contract documented there)
EXIT_BUSY       = 5
EXIT_DEFERRED   = 6   # a database restore is quiescing scanners (round-2 fix 4)


# Clock seams (patched in tests).
def _now() -> datetime:
    return datetime.now(timezone.utc)


def _monotonic() -> float:
    return time.monotonic()


def is_in_watched_folder(path: str, cfg: Config) -> bool:
    """True if *path* resolves inside a configured watch folder."""
    return is_within(path, cfg.WATCH_FOLDERS)


def api_get(url: str, api_key: str):
    req = urllib.request.Request(
        url,
        headers={"X-Api-Key": api_key, "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read())
    except urllib.error.URLError as e:
        log.warning("Could not reach %s: %s", url, e.reason)
        return None
    except Exception as e:
        log.warning("Unexpected error calling %s: %s", url, e)
        return None


def _last_seen_id(db: Database, key: str):
    """Stored numeric cursor, or None if absent/unparseable. Defensive:
    a foreign stored value (e.g. restored TEXT 'unavailable') must
    degrade to 'treat everything as new', never crash the poll loop."""
    raw = db.get_poller_state(key)
    if raw is None:
        return None
    try:
        return int(raw)
    except (TypeError, ValueError):
        log.warning("[%s] unparseable stored cursor %r; resynchronizing "
                    "from the current history window", key, raw)
        return None


def _cursor_key(service: str, reason: str) -> str:
    """State key of the per-type cursor. Imports keep the historical key so
    existing installs (and the restore validator) continue to work; every
    other stream gets its own."""
    return f"{service}_last_id" if reason == "imported" else f"{service}_{reason}_last_id"


class HistoryFetchError(Exception):
    """A history page request failed or did not have the expected shape."""

    def __init__(self, page: int):
        super().__init__(f"history page {page} unavailable")
        self.page = page


_MAX_RECORD_ID = 2 ** 63 - 1      # SQLite INTEGER bound; anything larger cannot be a cursor


def _record_id(record) -> int:
    """Numeric history id, or 0 when the record carries no usable one —
    malformed records are skipped and counted, never fatal (round-4 fix 5:
    a JSON `1e999` decodes to inf and int(inf) raised OverflowError, which
    aborted the whole service). Validated BEFORE use: a JSON integer
    (bool excluded) in (0, SQLite INTEGER max]; floats, strings, inf, NaN
    and overflows are 0."""
    if not isinstance(record, dict):
        return 0
    rid = record.get("id")
    if isinstance(rid, bool) or not isinstance(rid, int):
        return 0
    if rid <= 0 or rid > _MAX_RECORD_ID:
        return 0
    return rid


def _record_path(record, path_key: str):
    """The file path a history record names: '' when the key is absent or
    empty (counted as nopath), None when the record or its data is not the
    expected shape at all (counted as malformed)."""
    if not isinstance(record, dict):
        return None
    data = record.get("data")
    if not isinstance(data, dict):
        return None
    val = data.get(path_key)
    if val is None:
        return ""
    if not isinstance(val, str):
        return None
    return val.strip()


# After a multi-page walk the whole walk is repeated from page 1 — up to
# MAX_REWALKS more times — until two consecutive walks saw the same set of
# ids. OFFSET-by-date paging is not a snapshot: rows inserted or deleted
# during a walk shift later pages and can skip or duplicate records. The
# overlap recovers what moved between walks (records are deduped by id
# across walks); what moves after the final walk is missed until a full
# scan covers it. Bounded, best-effort by design.
MAX_REWALKS = 2


def fetch_history_since(base: str, api_key: str, event_type: int, cursor,
                        max_pages: "int | None" = None):
    """Return (records, meta) for one event type: every record with
    id > *cursor* that the newest-first page walk over /api/v3/history
    could reach — BEST EFFORT, not a snapshot.

    Ordering. The request asks ``sortKey=id``. That is honoured by Sonarr v3
    (3.0.10.1567: PagingSpecExtensions builds ``x => x.Id`` case-insensitively),
    but Sonarr v4 and Radarr v3–v5 (checked v5.28.0.10274 HistoryController)
    whitelist only ``date``/a few columns and SILENTLY fall back to
    ``ORDER BY date`` with no id tie-break. OFFSET pages over that are not
    snapshot-stable and this walk does not pretend they are:
      - it stops only at a page that holds ONLY already-acknowledged ids
        (an old id and not one new id, duplicate or not — a mixed page can
        hide newer ids behind equal dates, inversions or a page shift);
      - it never trusts ``totalRecords`` for completeness (a wrong total
        dropped 100 of 131 records in review). The total only classifies a
        page-cap truncation as ``proven`` (it says more remain) or
        ``uncertain`` (absent/unknown);
      - a short page (fewer records than the server's page size) ends a walk;
      - after a multi-page walk, the walk is repeated from page 1 up to
        MAX_REWALKS times until two consecutive walks return the same id
        set; records are deduped by id across walks. Malformed records are
        skipped and counted per record.
    cursor=None (first run / reset / a stream never polled before, such as
    renames after upgrading): page 1 only, pageSize=FIRST_RUN_WINDOW, those
    records ARE queued (bounded cold-start window — up to 50 per type, 100
    per service), older history is not replayed; truncation='cold'.

    meta = {pages, walks, truncation, count, oldest_id, max_id, malformed,
            invalid_id, rewound}; truncation is None or one of 'cold' /
    'uncertain' / 'proven'. Raises HistoryFetchError if any page fails; nothing is
    persisted here.
    """
    max_pages = int(max_pages) if max_pages else MAX_PAGES
    first_run = cursor is None
    page_size = FIRST_RUN_WINDOW if first_run else PAGE_SIZE
    records, seen = [], set()
    max_id = cursor or 0
    oldest_id = None
    invalid_id = 0               # records with no usable id: never fetched as events
    pages = 0
    walks = 0
    rewound = False
    total = None
    server_size = page_size
    state = {"stop": None, "stop_page": 0, "last_len": 0}

    def get_page(n: int):
        url = (f"{base}/api/v3/history?page={n}&pageSize={page_size}"
               f"&sortKey=id&sortDirection=descending&eventType={event_type}")
        data = api_get(url, api_key)
        if not isinstance(data, dict) or not isinstance(data.get("records"), list):
            raise HistoryFetchError(n)
        return data, data["records"]

    def walk() -> frozenset:
        """One walk from page 1 to its stop page. Returns the set of ids
        served (new and old) for the stability check between walks."""
        nonlocal pages, total, server_size, invalid_id, oldest_id, max_id
        page = 0
        ids = set()
        while True:
            page += 1
            data, page_records = get_page(page)
            pages += 1
            total = data.get("totalRecords")
            sp = data.get("pageSize")
            # A server that caps pageSize below what we asked echoes the cap:
            # pages are "full" at the cap, so keep walking with that size.
            server_size = sp if isinstance(sp, int) and 0 < sp <= page_size else page_size
            new_any = False                 # any id > cursor, duplicate or not
            page_has_old = False
            for rec in page_records:
                rid = _record_id(rec)
                if rid <= 0:
                    invalid_id += 1         # no usable id: cannot be an event (round-6 fix 7)
                    continue
                ids.add(rid)
                if cursor is not None and rid <= cursor:
                    page_has_old = True
                    continue
                new_any = True
                if rid in seen:
                    continue                  # page shift / re-walk duplicate
                seen.add(rid)
                records.append(rec)
                oldest_id = rid if oldest_id is None else min(oldest_id, rid)
                max_id = max(max_id, rid)

            if first_run:
                stop = "first_run"
            elif page_has_old and not new_any:
                stop = "old"                 # entirely acknowledged page
            elif len(page_records) < server_size:
                stop = "short"
            elif page >= max_pages:
                stop = "cap"
            else:
                continue
            state["stop"], state["stop_page"] = stop, page
            state["last_len"] = len(page_records)
            return frozenset(ids)

    previous = None
    while True:
        walks += 1
        current = walk()
        if first_run or state["stop_page"] == 1:
            break                           # single request: nothing to overlap
        if previous is not None and current == previous:
            break                           # two consecutive walks agree
        if walks > MAX_REWALKS:
            break                           # bounded: the full scan covers the rest
        previous = current
        rewound = True
        log.info("history eventType=%d: walk %d did not match the previous one; "
                 "walking again from page 1", event_type, walks - 1)

    truncation = None
    stop, stop_page = state["stop"], state["stop_page"]
    if stop == "first_run":
        if state["last_len"] >= server_size:
            truncation = "cold"
    elif stop == "cap":
        if isinstance(total, int) and stop_page * server_size < total:
            truncation = "proven"             # the total says more remain
        else:
            truncation = "uncertain"          # no trustworthy total
    meta = {"pages": pages, "walks": walks, "max_pages": max_pages,
            "truncation": truncation, "count": len(records),
            "oldest_id": oldest_id, "max_id": max_id,
            "invalid_id": invalid_id, "rewound": rewound, "total": total}
    return records, meta


def _log_truncation(service: str, event_type: int, meta: dict, cursor,
                    attempted: int = 0, committed: int = 0,
                    counts: "dict | None" = None) -> None:
    """Truncation is about what was FETCHED; what was queued is what the
    commit wrote. Both are stated (round-4 fix 5): a rolled-back commit
    must not read as "queued". Every number is for THIS event type
    (round-5 fix 5): fetched, attempted and committed rows of this stream,
    and the records of this stream that were skipped and why — never the
    service-wide totals of both streams. Records with NO usable id are
    counted separately (round-6 fix 7): they were skipped before anything
    else and are not part of the fetched events, so they are not part of
    the skips among the unique new ids either."""
    kind = meta["truncation"]
    counts = counts or {}
    counts_text = ("%d new events fetched, %d watched and attempted, %d committed as queue rows"
                   % (meta["count"], attempted, committed))
    skipped_text = ("; this stream skipped %d among the unique new ids "
                    "(unwatched=%d nopath=%d duplicate=%d malformed=%d)"
                    % (counts["skipped"], counts["unwatched"], counts["nopath"],
                       counts["dup"], counts["malformed"])) if counts else ""
    invalid_text = ("; %d record(s) on the served pages had no usable id and were "
                    "not fetched as events" % counts["invalid_id"]
                    if counts and counts.get("invalid_id") else "")
    if kind == "proven":
        log.error(
            "POLL-OVERFLOW [%s] eventType=%d: %s since cursor %s; a walk hit the observed "
            "page cap (%d pages per walk, %d fetched over the walks; oldest id fetched on the "
            "final walk: %d) — history older than that id may be missing from this cycle "
            "(a walk is not a snapshot); run a full scan "
            "(truncation=proven, totalRecords=%s%s%s)",
            service, event_type, counts_text, cursor,
            meta["max_pages"], meta["pages"], meta["oldest_id"], meta["total"],
            skipped_text, invalid_text)
    elif kind == "uncertain":
        log.error(
            "POLL-TRUNCATED [%s] eventType=%d: page cap (%d pages) reached before "
            "the cursor %s with no trustworthy totalRecords; %s — the walk stopped "
            "at the observed page cap (oldest id fetched: %d); older events since "
            "the cursor may be missing — run a full scan if you suspect a backlog "
            "(truncation=uncertain%s%s)",
            service, event_type, meta["max_pages"], cursor, counts_text,
            meta["oldest_id"], skipped_text, invalid_text)
    elif kind == "cold":
        log.info(
            "[%s] eventType=%d first run: the newest page is the starting point and "
            "older history is not replayed — run a full scan for older items "
            "(truncation=cold; %s%s%s)",
            service, event_type, counts_text, skipped_text, invalid_text)


def _poll_service(db: Database, cfg: Config, service: str, base_url: str,
                  api_key: str, event_types: dict) -> None:
    """Poll every event type of one arr with its own cursor, enqueue the
    watched paths, and commit queue rows + cursors + truncation evidence in
    ONE transaction. A failed page aborts only that event type this cycle
    (its cursor is left untouched); the other types still commit. Exactly
    one summary line is always emitted, whatever the outcome — and it
    reports what the COMMITTED transaction returned (round-3 fix 6): the
    stored cursor after the commit and the number of queue rows it wrote,
    never the values that were merely attempted. A rolled-back commit
    therefore shows the previous cursors and queued=0 (with attempted=N).
    The truncation lines count PER EVENT TYPE (round-5 fix 5): the rows of
    that type that were fetched, attempted and committed, and what was
    skipped and why — never the service-wide totals of both streams."""
    base = base_url.rstrip("/")
    items = {}                      # path -> queue item (dedupes multi-episode files)
    n_events = nopath = unwatched = dup = malformed = invalid_ids = pages = 0
    unwatched_examples = []
    before = {}                     # event_type -> cursor before this cycle
    keys = {}                       # event_type -> its STATE KEY
    new_cursors = {}                # STATE KEY -> cursor to commit (fetch OK only)
    truncations = []
    per_type = {}                   # event_type -> its own counters (round-5 fix 5)
    committed = None                # return value of enqueue_scans_and_advance
    outcome = "ok"
    try:
        for event_type, (path_key, reason) in sorted(event_types.items()):
            ckey = _cursor_key(service, reason)
            keys[event_type] = ckey
            counts = per_type[event_type] = {"fetched": 0, "attempted": 0, "skipped": 0,
                                             "nopath": 0, "unwatched": 0, "dup": 0,
                                             "malformed": 0, "invalid_id": 0}
            cursor = _last_seen_id(db, ckey)
            before[event_type] = cursor
            try:
                records, meta = fetch_history_since(
                    base, api_key, event_type, cursor, cfg.POLL_MAX_PAGES)
            except HistoryFetchError as e:
                outcome = "fetch_failed"
                log.warning("[%s] eventType=%d history fetch failed on page %d; "
                            "cursor unchanged, will retry", service, event_type, e.page)
                continue
            pages += meta["pages"]
            invalid_ids += meta["invalid_id"]
            counts["invalid_id"] += meta["invalid_id"]
            counts["fetched"] = meta["count"]
            if meta["max_id"] > (cursor or 0):
                new_cursors[ckey] = meta["max_id"]
            if meta["truncation"]:
                truncations.append((event_type, meta, cursor))
            for rec in records:
                n_events += 1
                path = _record_path(rec, path_key)
                if path is None:
                    malformed += 1           # usable id, unusable payload: skip this record only
                    counts["malformed"] += 1
                    counts["skipped"] += 1
                    continue
                if not path:
                    nopath += 1           # still advances the cursor via max_id
                    counts["nopath"] += 1
                    counts["skipped"] += 1
                    continue
                if not is_in_watched_folder(path, cfg):
                    unwatched += 1
                    counts["unwatched"] += 1
                    counts["skipped"] += 1
                    if len(unwatched_examples) < 3:
                        unwatched_examples.append(path)
                    continue
                if path in items:
                    dup += 1
                    counts["dup"] += 1
                    counts["skipped"] += 1
                    continue
                items[path] = {"path": path, "source": service, "reason": reason,
                               "history_id": _record_id(rec)}
                counts["attempted"] += 1

        state_extra = {}
        if truncations:
            now = _now().isoformat()
            state_extra[f"{service}_overflow_detail"] = json.dumps({
                "at": now,
                "items": [{"event_type": et, "kind": m["truncation"], "count": m["count"],
                           "oldest_id": m["oldest_id"], "cursor": c, "pages": m["pages"],
                           "walks": m["walks"], "total": m.get("total")} for et, m, c in truncations],
            })
            if any(m["truncation"] in ("proven", "uncertain") for _, m, _ in truncations):
                state_extra[f"{service}_overflow_at"] = now
        committed = _commit_scans(cfg, db, list(items.values()), new_cursors, state_extra)
        if committed is False:
            outcome = "restore_in_progress"
            committed = None
        elif committed is _STALE_DB:
            outcome = "db_replaced"       # the file was replaced under this handle
            committed = None
    except sqlite3.DatabaseError:
        outcome = "db_error"
        raise
    except OSError:
        outcome = "lock_error"           # the admission lock storage is broken
        raise
    except Exception:
        outcome = "error"
        raise
    finally:
        try:
            depth = str(db.scan_queue_depth())
        except Exception:
            depth = "unknown"
        # Only what the transaction actually committed. None (nothing to
        # write, the commit failed and rolled back, or a restore holds the
        # admission barrier) leaves every cursor at its previous value and
        # queued at 0.
        stored = (committed or {}).get("cursors", {}) if committed else {}
        queued = (committed or {}).get("queued", 0) if committed else 0
        cursor_text = " ".join(
            f"cursor[{et}]={before.get(et)}→{stored.get(keys.get(et), before.get(et))}"
            for et in sorted(event_types))
        attempted = (f" attempted={len(items)}"
                     if outcome in ("db_error", "error", "lock_error",
                                    "restore_in_progress", "db_replaced") and items else "")
        log.info(
            "[%s] history poll: outcome=%s %s pages=%d events=%d queued=%d%s dup=%d "
            "unwatched=%d nopath=%d malformed=%d invalid_id=%d queue_depth=%s",
            service, outcome, cursor_text, pages, n_events, queued, attempted, dup,
            unwatched, nopath, malformed, invalid_ids, depth)
        if unwatched:
            log.info("[%s] %d history event(s) outside watch_folders, not queued, e.g. %s",
                     service, unwatched, ", ".join(unwatched_examples))
        for event_type, meta, cursor in truncations:
            counts = per_type.get(event_type) or {}
            # Per event type (round-5 fix 5): this type's attempted rows were
            # committed iff the one transaction committed (all-or-nothing).
            attempted_here = counts.get("attempted", 0)
            _log_truncation(service, event_type, meta, cursor,
                            attempted=attempted_here,
                            committed=attempted_here if queued else 0,
                            counts=counts)


def _lock_base(cfg, db: Database = None) -> str:
    """The lock directory the admission barrier lives in: BASE_DIR when the
    config has it, else the database's directory (Database's own default for
    the sweep lock) — one lock storage for everything that shares the DB."""
    return (getattr(cfg, "BASE_DIR", None)
            or os.path.dirname(getattr(db, "_db_path", None) or cfg.DB_FILE))


_STALE_DB = object()      # _commit_scans: the handle is not the live database


def _commit_scans(cfg, db: Database, items: list, cursors: dict, state_extra: dict):
    """The poll's scan-affecting write (queue rows + cursors + overflow
    evidence) under the SHARED claim of the admission barrier (round-4 fix
    2). While a restore holds the exclusive claim nothing is written: the
    cursors stay where they were and the next cycle fetches the same events
    again (the walk is idempotent by history id) — returns False then.
    Under the claim the handle must still be the LIVE database (round-5
    fix 3): a restore that published while this cycle fetched left this
    handle on the replaced inode, where a write would be lost silently —
    returns _STALE_DB then (nothing written, cursors unchanged; the handle
    is reopened and the events re-fetched next cycle). Raises OSError when
    the lock storage is broken."""
    with admission_shared(_lock_base(cfg, db)) as admitted:
        if not admitted:
            log.info("[history] commit skipped: a database restore holds admission "
                    "(cursors unchanged, %d event(s) re-fetched next cycle)", len(items))
            return False
        if not db.is_live():
            log.info("[history] commit skipped: the database file was replaced meanwhile "
                     "(cursors unchanged, %d event(s) re-fetched next cycle on the reopened "
                     "handle)", len(items))
            return _STALE_DB
        return db.enqueue_scans_and_advance(items, cursors, state_extra=state_extra)


def _poll_one(db: Database, service: str, event_types: dict) -> None:
    """Config read + service summary for one arr. A config that cannot be
    read is an explicit outcome with its summary line, not a missing line."""
    try:
        cfg = Config()
    except Exception as e:  # config unreadable/corrupt: say so, per service
        log.error("[%s] config could not be read: %s", service, e)
        log.info("[%s] history poll: outcome=config_error (config could not be read)", service)
        return
    url = getattr(cfg, service.upper() + "_URL", "")
    key = getattr(cfg, service.upper() + "_API_KEY", "")
    if not key:
        log.info("[%s] history poll: outcome=unconfigured (no %s_api_key)", service, service)
        return
    _poll_service(db, cfg, service, url, key, event_types)


def poll_sonarr(db: Database) -> None:
    _poll_one(db, "sonarr", SONARR_EVENTS)


def poll_radarr(db: Database) -> None:
    _poll_one(db, "radarr", RADARR_EVENTS)


# ---------------------------------------------------------------------------
# Dispatcher: bounded scanner children for the durable queue
# ---------------------------------------------------------------------------

class _Job:
    """One running scanner child. `generation` is the scan_queue row
    generation it was started for; `db` is the handle it was started on and
    `inode` the database file's inode at that moment, so a child outliving
    a database restore can be recognised — and an ordinary reopen of the
    SAME file (error recovery) is not mistaken for one (round-2 fix 4).

    Process-group safety (round-3 fix 5, round-4 fix 4). `pidfd` is a pidfd
    for the child opened at spawn (Linux 5.3+, Python 3.11+). The group is
    signalled THROUGH that pidfd with PIDFD_SIGNAL_PROCESS_GROUP (Linux
    6.9+, feature-detected on first use) — the kernel then resolves the
    group from the pinned struct pid, so it can never hit a recycled pid
    NUMBER, before or after the leader is reaped. Where that flag is not
    available the numeric pgid is signalled ONLY while the leader is
    UNREAPED (`reaped` False: the number cannot have been reused yet) and
    never after a reap — a pidfd alone does not pin the number. Test
    doubles (not a Popen) have no group to signal. `stale` marks a job
    whose row/database is gone: nothing is applied for it, it is dropped as
    soon as its child has really exited, never before."""
    __slots__ = ("proc", "path", "started", "attempt", "generation", "db", "inode",
                 "pidfd", "reaped", "kill_sent", "stale", "label")

    def __init__(self, proc, path: str, started: float, attempt: int,
                 generation: int, db, inode=None, pidfd=None, label=None):
        self.proc: Any = proc
        self.path, self.started = path, started
        self.attempt, self.generation, self.db = attempt, generation, db
        self.inode = inode
        self.pidfd = pidfd
        self.reaped = False        # poll()/wait() has returned an exit status
        self.kill_sent = False     # timeout: SIGKILL already sent to the group
        self.stale = False         # its work is gone: drop on exit, apply nothing
        self.label = label or path

    def kill_group(self) -> None:
        """SIGKILL the child's whole process group (scanner + vcsi + ffmpeg).
        Real children are spawned with start_new_session=True, so the group
        id is the child's pid. Preferred path: through the pidfd with
        PIDFD_SIGNAL_PROCESS_GROUP — safe before AND after a reap (round-4
        fix 4). Fallback: the numeric pgid, only while the leader is
        unreaped. Never raises."""
        proc = self.proc
        if not _is_popen(proc):
            return
        if self.pidfd is not None and _pidfd_group_signal(self.pidfd) is not None:
            return                    # sent, or nothing left of the group
        if self.reaped:
            return                    # ordering rule: no numeric pgid after a reap
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass                  # ESRCH: nothing left of the group

    def close(self) -> None:
        if self.pidfd is not None:
            try:
                os.close(self.pidfd)
            except OSError:
                pass
            self.pidfd = None


def _is_popen(proc) -> bool:
    """True for a real Popen (tests patch subprocess.Popen with a factory,
    so the class is looked up defensively)."""
    cls = getattr(subprocess, "Popen", None)
    return isinstance(cls, type) and isinstance(proc, cls)


def _pidfd_open(pid: int):
    """pidfd for a just-spawned child, or None where unavailable (Python
    < 3.11, kernel < 5.3, or a sandbox refusing pidfd_open)."""
    if sys.version_info < (3, 11) or not hasattr(os, "pidfd_open"):
        return None
    try:
        return os.pidfd_open(pid)
    except (OSError, ValueError):
        return None


# Group signalling through a pidfd (round-4 fix 4). PIDFD_SIGNAL_PROCESS_GROUP
# (Linux 6.9+) makes pidfd_send_signal(2) resolve the process group from the
# struct pid the fd pins — never from a numeric pgid that may have been
# recycled after the leader was reaped. The constant is in Python's signal
# module from 3.13; the kernel value is 1UL << 2.
_PIDFD_SIGNAL_PROCESS_GROUP = getattr(signal, "PIDFD_SIGNAL_PROCESS_GROUP", 4)
_pidfd_group_supported = None      # None = not probed yet; True/False afterwards


def _pidfd_group_signal(pidfd: int):
    """SIGKILL the process group of the task *pidfd* pins, through the fd.
    Returns True when the signal was sent or nothing was left of the group
    (ESRCH), and None when this kernel/Python cannot do it (the caller then
    falls back to the pre-reap numeric pgid rule). The capability is probed
    on first use and remembered. Never raises."""
    global _pidfd_group_supported
    if _pidfd_group_supported is False:
        return None
    try:
        signal.pidfd_send_signal(pidfd, signal.SIGKILL, None,
                                 _PIDFD_SIGNAL_PROCESS_GROUP)
    except ProcessLookupError:
        _pidfd_group_supported = True
        return True                     # nothing left of the group
    except OSError as e:
        if _pidfd_group_supported is None:
            log.info("pidfd group signalling unavailable (errno %s/%s): process groups "
                     "are signalled by numeric id only before their leader is reaped",
                     errno.errorcode.get(e.errno or 0, str(e.errno)), e.errno)
        _pidfd_group_supported = False
        return None
    except (AttributeError, ValueError, TypeError):  # pragma: no cover - old Python
        _pidfd_group_supported = False
        return None
    _pidfd_group_supported = True
    return True


def _db_inode(cfg) -> "int | None":
    try:
        return os.stat(cfg.DB_FILE).st_ino
    except (OSError, AttributeError):
        return None


# ── Launch registry ──────────────────────────────────────────────────
# Every scanner child of this process is registered here the moment it
# exists, under _registry_lock: the queue's jobs in _running (path → _Job)
# and every other launcher's child (scheduled full scan, manual /api/scan,
# UI requeue) in _others. Registration happens while the lock is held
# across spawn, and admission is checked under the same lock, so a shutdown
# either closes admission first (nothing more spawns) or finds the child in
# its snapshot — a child in flight can no longer miss it.
#
# Shutdown is a REQUEST answered by ONE owner thread (round-4 fix 4). The
# signal handler never performs the cleanup itself: it would run on the
# main thread, which may itself be inside a registration holding this
# (reentrant) lock and would snapshot an incomplete registry — and masking
# signals in one thread is not a process-wide barrier (the Python-level
# handler runs on the main thread whatever its mask). Instead the handler
# only sets _shutdown_requested; a dedicated owner thread started by
# request_shutdown() runs shutdown_dispatcher() — exactly once — and takes
# _registry_lock, so it waits for any registration in flight to complete
# before it snapshots. When the signal interrupts the main thread INSIDE
# that registration (web-launched scan), the handler must not wait for the
# owner (the owner is waiting for the very lock the interrupted code
# holds): it records the signal and returns; the critical section finishes,
# the owner performs the shutdown and re-raises the signal itself. Closing
# admission is IRREVERSIBLE in production: nothing re-opens it (only tests
# call open_admission()).
_registry_lock = threading.RLock()
# ONE OWNER AT A TIME for every reap / group-signal / fd-close on a child
# (round-5 fix 5): the dispatch tick's reap+timeout pass and the shutdown
# both take it for the whole of their work on the registry, so the two
# threads can never operate on the same job concurrently — the dispatch
# snapshot could otherwise go stale under a shutdown that already moved the
# jobs out of the registry, and both would pass a `reaped` check, reap a
# leader and signal a numeric pgid / close one fd twice. Lock ORDER is
# always lifecycle → registry (never the other way round), so a spawn
# registration, which takes only the registry lock, is never delayed by a
# bounded reap wait and nothing can deadlock. The lock is plain (not
# reentrant): _reap_others() is called under it and takes only the
# registry lock.
_lifecycle_lock = threading.Lock()
_admission = threading.Event()
_admission.set()                     # open until shutdown_dispatcher()
_shutdown_requested = threading.Event()
_shutdown_done = threading.Event()
_shutdown_owner_lock = threading.Lock()
_shutdown_owner_started = False
_spawn_critical = threading.local()  # .active: this thread is inside spawn+register
_pending_signal = None               # a signal deferred out of the critical section

# path -> _Job. In-memory only: on process start it is empty, so every
# queued row is eligible again and crash/restart safety comes from the
# scan_queue table. Guard with _registry_lock.
_running: dict = {}
_others: list = []                   # [_Job] non-queue launcher children


def open_admission() -> None:
    """Re-open launches after a shutdown_dispatcher(). TESTS ONLY: production
    never re-opens — the process is exiting — and neither run_loop nor the
    dispatch startup calls this (round-4 fix 4)."""
    global _shutdown_owner_started, _pending_signal
    with _registry_lock, _shutdown_owner_lock:
        _shutdown_requested.clear()
        _shutdown_done.clear()
        _shutdown_owner_started = False
        _pending_signal = None
        _admission.set()


def admitting() -> bool:
    return _admission.is_set()


def scan_timeout_seconds(cfg: Config) -> int:
    """Wall-clock limit per scanner child: vcsi may legitimately take its
    own timeout, frame extraction and model load add minutes on slow disks."""
    return 2 * int(cfg.VCSI_TIMEOUT_SECONDS) + 900


# Nonblocking reaping only in the dispatch loop (round-3 fix 5): poll()
# never blocks. A killed child gets ONE short bounded wait in a separate
# step (shared per tick, so N children in uninterruptible I/O cannot add up
# to N × timeout); whatever has not exited by then keeps its slot and is
# polled again on the next tick.
REAP_WAIT_SECONDS = 2.0
SHUTDOWN_WAIT_SECONDS = 5.0


def _reap(proc, timeout: float) -> None:
    """Bounded wait for an already-signalled child; never raises."""
    try:
        proc.wait(timeout=max(0.0, timeout))
    except Exception:  # TimeoutExpired, test doubles, best effort
        pass


def _paused(db: Database) -> bool:
    """ADVISORY launcher pause (state key poller_pause_until, ISO, short
    TTL): a restore that was refused because scan work held the admission
    barrier asks the dispatcher to hold new launches so running children
    can drain before the operator retries (round-5b fix 2). Only launches
    read it; it never defers a scanner — that is the restore's exclusive
    claim. Reaping continues. A value without a timezone is not compared
    against an aware clock: it is logged and ignored (round-3 fix 6)."""
    raw = db.get_poller_state("poller_pause_until")
    if not raw:
        return False
    try:
        until = datetime.fromisoformat(raw)
    except (TypeError, ValueError):
        return False
    if until.tzinfo is None:
        log.warning("poller_pause_until=%r has no timezone; ignoring the pause hint", raw)
        return False
    return until > _now()


def _finish_scan(db: Database, job: _Job, rc: int) -> bool:
    """Apply a child's outcome to ITS row generation only. Returns False
    when the row was superseded by a newer event (nothing to do)."""
    path, gen = job.path, job.generation
    if rc in (EXIT_BUSY, EXIT_DEFERRED):
        # 5: another scan holds this file; 6: a database restore holds the
        # exclusive admission claim. Neither counts as an attempt.
        if db.defer_scan(path, gen, (_now() + timedelta(seconds=BUSY_RETRY_SECONDS)).isoformat()):
            if rc == EXIT_BUSY:
                log.info("[queue] busy rc=5 (another scan holds this file), retry in %ds: %s",
                         BUSY_RETRY_SECONDS, path)
            else:
                log.info("[queue] deferred rc=6 (database restore in progress), retry in %ds: %s",
                         BUSY_RETRY_SECONDS, path)
        return True
    if rc in (0, 4):
        # 4 = scan error already recorded in the DB (status=error, pending)
        if db.delete_scan(path, gen):
            log.info("[queue] done rc=%d path=%s", rc, path)
        else:
            log.info("[queue] done rc=%d path=%s (a newer event for this path is queued)",
                     rc, path)
        return True
    if job.attempt >= MAX_SCAN_ATTEMPTS:
        message = f"poller scan failed after {MAX_SCAN_ATTEMPTS} attempts (rc={rc})"
        if rc == LAUNCH_FAILED_RC:
            message = (f"poller could not launch the scanner {MAX_SCAN_ATTEMPTS} times "
                       f"(rc={rc})")
        try:
            has_row = db.get_file(path) is not None
        except Exception:
            has_row = True
        hint = ("requeue it from the UI or run a full scan" if has_row else
                "no files row exists for it, so run a full scan")
        if db.finish_scan(path, gen, message):
            log.error("SCAN-MISS rc=%d path=%s — %s", rc, path, hint)
        return True
    delay = RETRY_BACKOFF_SECONDS * 2 ** (job.attempt - 1)
    next_at = (_now() + timedelta(seconds=delay)).isoformat()
    if db.mark_scan_retry(path, gen, rc, next_at):
        log.warning("SCAN-RETRY rc=%d attempt=%d/%d path=%s", rc, job.attempt,
                    MAX_SCAN_ATTEMPTS, path)
    return True


def _spawn(cmd: list, log_file: str):
    """Start a scanner child in its own session (= its own process group)
    so the whole tree can be signalled; output goes to the scanner log."""
    with open(log_file, "a") as log_fh:
        return subprocess.Popen(
            cmd, stdout=log_fh, stderr=subprocess.STDOUT, start_new_session=True)


@contextlib.contextmanager
def _signals_deferred():
    """Defer SIGTERM/SIGINT in the calling thread around the spawn+register
    critical section. NOT the shutdown safety mechanism (round-4 fix 4): a
    per-thread mask is no process-wide barrier — a signal directed at
    another thread still makes the Python-level handler run on the main
    thread regardless of this mask. Safety comes from the handler only
    REQUESTING a shutdown and the owner thread taking _registry_lock, which
    waits for a registration in flight. This mask is kept as cheap extra
    headroom for a process-directed signal while the main thread itself
    spawns (web-launched scans); harmless elsewhere."""
    old = None
    try:
        old = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM, signal.SIGINT})
    except (AttributeError, OSError, ValueError):  # pragma: no cover - non-Unix
        old = None
    try:
        yield
    finally:
        if old is not None:
            try:
                signal.pthread_sigmask(signal.SIG_SETMASK, old)
            except (OSError, ValueError):  # pragma: no cover - defensive
                pass


def _spawn_registered(job: _Job, cmd: list, log_file: str, bucket) -> None:
    """Spawn *cmd* for *job* and register it in *bucket* (_running by path,
    or _others) under the registry lock, admission checked under the same
    lock. The child is in the registry before the lock is released, so a
    concurrent shutdown snapshot cannot miss it; when admission is closed
    nothing is spawned and _AdmissionClosed is raised. Raises OSError
    (from Popen) when the launch itself fails — the caller backs that one
    item off.

    The critical-section flag stays set until BOTH the registry lock and the
    deferred-signal mask have unwound (round-5 fix 5): a signal delivered at
    mask restoration runs its handler on the main thread while that thread
    still holds the registry lock the shutdown owner needs — the handler
    must take the waiting path there, not the waiting-for-owner path."""
    _spawn_critical.active = True
    try:
        with _registry_lock, _signals_deferred():
            if not _admission.is_set():
                raise _AdmissionClosed()
            proc = _spawn(cmd, log_file)
            job.proc = proc
            # Only a real child gets a pidfd (test doubles carry arbitrary pids).
            job.pidfd = _pidfd_open(proc.pid) if _is_popen(proc) else None
            if bucket is _running:
                _running[job.path] = job
            else:
                _others.append(job)
    finally:
        _spawn_critical.active = False


class _AdmissionClosed(Exception):
    """Launches are stopped: shutdown_dispatcher() is in progress."""


def spawn_scanner(cmd: list, log_file: str, label: str):
    """Start a scanner for a non-queue launcher (scheduled full scan,
    manual /api/scan, UI requeue) in its own session and register it, so
    shutdown_dispatcher() terminates it with the rest (round-3 fix 5).
    Returns the Popen, or None when launches are stopped (shutdown in
    progress) — callers must not fall back to an untracked spawn. Raises
    OSError when the process cannot be started."""
    job = _Job(None, label, _monotonic(), 0, 0, None, label=label)
    try:
        _spawn_registered(job, cmd, log_file, _others)
    except _AdmissionClosed:
        log.info("[%s] not launched: shutdown in progress", label)
        return None
    return job.proc


def _adopt_or_discard(db: Database, cfg: Config, job: _Job) -> None:
    """The dispatch handle changed. That is NOT by itself a restore: the
    poller also reopens the same file after a database error. The job is
    stale only when its work is gone — the database file was replaced
    (different inode) or the row at this path is no longer this
    generation. Otherwise the job is adopted. (Round-2 fix 4: a same-inode
    reopen used to kill and re-launch every running child.) A stale job is
    killed but kept registered until its child has REALLY exited (round-3
    fix 5: it used to be popped while the direct child was still alive,
    freeing a slot it still occupied)."""
    stale = False
    if job.inode is not None and _db_inode(cfg) != job.inode:
        stale = True
    elif db.scan_queue_generation(job.path) != job.generation:
        stale = True
    if not stale:
        job.db = db
        log.info("[queue] database handle reopened; continuing the scan of %s", job.path)
        return
    log.info("[queue] discarding worker for %s: the database was replaced; "
             "its slot stays reserved until it has exited", job.path)
    job.stale = True


def _reap_others() -> None:
    """Reap ordinary (non-queue) children that have exited on their own and
    close their pidfds (round-4 fix 4): a UI/scheduled/manual scan that
    finished must not stay a zombie with its pid pinned until shutdown. A
    child still running is left alone. Any vcsi/ffmpeg stragglers of an
    exited child are signalled through its pidfd (group), which is safe
    after the reap."""
    with _registry_lock:
        still = []
        for job in _others:
            rc = job.proc.poll()
            if rc is None:
                still.append(job)
                continue
            job.reaped = True
            job.kill_group()              # stragglers, pidfd-directed only after a reap
            job.close()
            log.debug("[queue] launcher child exited on its own (rc=%d): %s", rc, job.label)
        _others[:] = still


def dispatch_queue(db: Database, cfg: Config, deadline: "float | None" = None) -> None:
    """One bounded dispatch tick: reap finished scanner children (poll()
    only — never a blocking wait in this loop), SIGKILL the whole process
    group of a child that exceeded its wall-clock limit BEFORE anything
    reaps it, give killed children one short bounded wait in a separate
    step, apply outcomes, then start ready queued scans up to
    cfg.MAX_CONCURRENT_SCANS. Never starts a second child for a path that
    is already running. A slot stays reserved until its child has really
    exited (after a timeout kill if necessary).

    Admission barrier (round-4 fix 2): applying outcomes (database writes)
    and launching take the SHARED claim of the admission lock for their
    duration; while a restore holds the exclusive claim neither happens —
    the tick reaps and enforces timeouts as usual, logs that it paused, and
    applies the pending outcomes on a later tick (an exited child stays
    registered until then, so nothing is lost). The restore_in_progress
    marker is not consulted: it is advisory.

    *deadline* (monotonic) is the tick's budget: launches stop once it has
    passed, so a slow step cannot roll into the next tick's reaping. Runs
    on the dedicated dispatch thread (run_dispatch_loop) in production,
    so a long history walk or an NFS stat elsewhere never delays it.
    """
    limit = max(1, int(cfg.MAX_CONCURRENT_SCANS))
    timeout = scan_timeout_seconds(cfg)
    if deadline is None:
        deadline = _monotonic() + TICK_SECONDS
    exited, killed = [], []
    # Steps 1–2 (reap, timeout kill, bounded wait, pidfd close) run under
    # the lifecycle lock: one owner at a time for every reap/signal/close
    # (round-5 fix 5) — a shutdown never operates on these jobs concurrently,
    # so the snapshot below cannot go stale under it.
    with _lifecycle_lock:
        _reap_others()
        with _registry_lock:
            jobs = [(path, job) for path, job in _running.items()]

        # 1. Reap (non-blocking) and detect timeouts.
        for path, job in jobs:
            if job.db is not db:
                _adopt_or_discard(db, cfg, job)
            proc = job.proc
            rc = proc.poll()
            if rc is not None:
                job.reaped = True          # leader reaped: no bare killpg from here on
                job.kill_group()           # vcsi/ffmpeg stragglers (pidfd-directed after a reap)
                exited.append((path, job, rc))
                continue
            expired = (not job.stale) and (_monotonic() - job.started >= timeout)
            if expired and not job.kill_sent:
                log.warning("[queue] scan exceeded %ds, killing its process group: %s",
                            timeout, path)
            if not job.kill_sent and (job.stale or expired):
                # Group FIRST, through the pidfd or while the leader is
                # unreaped (its pgid cannot have been reused); the leader itself
                # right after.
                job.kill_group()
                try:
                    proc.kill()
                except Exception:  # pragma: no cover - best effort
                    pass
                job.kill_sent = True
            if job.kill_sent:
                killed.append((path, job))

        # 2. Separate step: one short bounded wait for the killed children.
        if killed:
            wait_until = _monotonic() + REAP_WAIT_SECONDS
            for path, job in killed:
                _reap(job.proc, wait_until - _monotonic())
                rc = job.proc.poll()
                if rc is not None:
                    job.reaped = True
                    job.kill_group()       # stragglers of the now-reaped leader
                    exited.append((path, job, rc))
                # else: uninterruptible (D state) — slot stays reserved, the
                # outcome is applied on a later tick when it has really exited.

    # 3.+4. Outcomes and launches: scan-affecting writes, under the shared
    #      claim of the admission barrier.
    with contextlib.ExitStack() as stack:
        try:
            admitted = stack.enter_context(admission_shared(_lock_base(cfg, db)))
        except OSError as e:
            log.error("[queue] admission lock storage failed (errno %s/%s); outcomes and "
                      "launches wait for the next tick — BASE_DIR must be on a local "
                      "flock-capable filesystem",
                      errno.errorcode.get(e.errno or 0, e.errno), e.errno)
            raise
        if not admitted:
            if exited:
                log.info("[queue] outcomes paused: a database restore holds admission; %d exited "
                         "child(ren) stay registered until it is lifted", len(exited))
            else:
                log.info("[queue] launches paused: a database restore holds admission")
            return
        if not db.is_live():
            # Under the claim the handle must still be the LIVE database
            # (round-5 fix 3): a restore published over the file since this
            # tick selected it, so an outcome written here would be lost on
            # the replaced inode. Nothing is written; the exited children
            # stay registered and the next tick reopens the handle.
            log.info("[queue] database file replaced meanwhile; outcomes and launches wait "
                     "for the reopened handle (next tick)")
            return
        _apply_and_launch(db, cfg, limit, deadline, exited)


def _apply_and_launch(db: Database, cfg: Config, limit: int, deadline: float,
                      exited: list) -> None:
    """Outcomes for *exited* children and new launches, under the shared
    admission claim the caller holds (dispatch_queue)."""
    # 3. Apply outcomes for everything that has exited.
    for path, job, rc in exited:
        if job.stale:
            _drop(path, job)
            log.info("[queue] discarded worker for %s has exited (rc=%d)", path, rc)
            continue
        try:
            _finish_scan(db, job, rc)
        except sqlite3.DatabaseError as e:
            log.error("[queue] could not record rc=%d for %s (%s); retrying next tick",
                      rc, path, e)
            continue                  # keep the job: its outcome is not lost
        _drop(path, job)

    # 4. Launches.
    if _paused(db):
        log.info("[queue] launches paused by the poller_pause_until hint (a restore was refused "
                "while scan work held admission); reaping continues — a restore's exclusive "
                "claim, not this hint, is what defers scans")
        return
    with _registry_lock:
        slots = limit - len(_running)
    if slots <= 0:
        return
    # Running paths keep their queue row until done, so fetch enough rows to
    # still have `slots` non-running ones. Path revalidation (which may stat
    # a slow mount) happens BEFORE the registry lock is taken.
    candidates = []
    for row in db.list_ready_scans(slots + len(_running), _now().isoformat()):
        path = row["path"]
        if path in _running:
            continue
        # Canonical-path revalidation against the CURRENT watch roots, right
        # before processing: a path that was inside the roots at poll time
        # but not any more must not be scanned.
        if not is_in_watched_folder(path, cfg):
            log.info("[queue] dropping queued scan, no longer inside watch_folders: %s", path)
            db.delete_scan(path, row["generation"])
            continue
        candidates.append(row)
        if len(candidates) >= slots:
            break
    failed = []
    stopped = False
    with _registry_lock:
        if not _admission.is_set():
            log.info("[queue] launches stopped: shutdown in progress")
            return
        for row in candidates:
            if _monotonic() > deadline:
                log.debug("[queue] tick budget spent; remaining launches wait for the next tick")
                break
            path = row["path"]
            if path in _running:
                continue
            job = _Job(None, path, _monotonic(), row["attempts"] + 1,
                       row["generation"], db, _db_inode(cfg))
            try:
                _spawn_registered(job, [sys.executable, SCANNER, "--file", path,
                                        "--source", row["source"], "--force"], cfg.LOG_FILE,
                                  _running)
            except _AdmissionClosed:
                stopped = True
                break
            except Exception as e:      # launch itself failed: per-item backoff
                failed.append((job, e))
                continue
            log.info("[queue] start pid=%d attempt=%d path=%s", job.proc.pid, job.attempt, path)
            slots -= 1
            if slots <= 0:
                break
    if stopped:
        log.info("[queue] launches stopped: shutdown in progress")
    for job, e in failed:
        log.error("[queue] could not launch scanner for %s: %s", job.path, e)
        _finish_scan(db, job, LAUNCH_FAILED_RC)   # per-item backoff


def _drop(path: str, job: _Job) -> None:
    """Remove *job* from the registry and close it — under the LIFECYCLE
    lock (round-6 fix 4): removal transfers EXCLUSIVE ownership of the job
    to this call, so the shutdown (which snapshots and closes children
    under the same lock) can never be using or closing the same fd at the
    same time, and a double close can never hit a recycled fd number.

    Ownership contract (round-7 fix 4): only the still-registered job is
    dropped AND closed. One the shutdown already detached is not ours —
    the late `_drop` returns without touching it (it never calls close
    after the shutdown closed the job)."""
    with _lifecycle_lock:
        with _registry_lock:
            if _running.get(path) is not job:
                return                      # not ours (shutdown detached it): nothing to close
            del _running[path]
        job.close()


def launcher_running(proc) -> bool:
    """Whether a launcher's child (a Popen returned by spawn_scanner) is
    still running — asked THROUGH the lifecycle owner (round-6 fix 4): the
    poll/signal/close on a child all happen under one synchronization, so
    the scheduler's check can never reap a leader in the window where the
    shutdown saw it alive and is about to signal its numeric process group.
    A test double (not a Popen) is asked without the lock semantics mattering."""
    if not _is_popen(proc):
        try:
            return proc.poll() is None
        except Exception:  # pragma: no cover - defensive
            return False
    with _lifecycle_lock:
        return proc.poll() is None


def scanner_processes(full_scan_only: bool = False) -> list:
    """PIDs of running ``scanner.py`` processes, whichever launcher started
    them (queue, scheduled/manual full scan, UI requeue). With
    *full_scan_only*, only whole-library scans (``--scan``) count: single
    -file queue children and requeues coexist safely with a full scan
    through the per-file lock, two full scans do not."""
    pids = []
    try:
        entries = os.listdir("/proc")
    except OSError:  # pragma: no cover - non-Linux
        return pids
    for entry in entries:
        if not entry.isdigit():
            continue
        try:
            with open(f"/proc/{entry}/cmdline", "rb") as fh:
                cmdline = fh.read()
        except OSError:
            continue
        parts = cmdline.split(b"\0")
        if any(p and os.path.basename(p.decode("utf-8", "replace")) == "scanner.py"
               for p in parts):
            if full_scan_only and b"--scan" not in parts:
                continue
            pids.append(int(entry))
    return pids


def any_scanner_running(full_scan_only: bool = False) -> bool:
    return bool(scanner_processes(full_scan_only))


def shutdown_dispatcher(stop_sweep: bool = True,
                        wait_seconds: float = SHUTDOWN_WAIT_SECONDS) -> None:
    """The shutdown itself (round-3 fix 5, round-4 fix 4) — run by ONE owner
    thread only, see request_shutdown(). Order matters:

    1. Stop admission: under the registry lock, so a launch that already
       passed the check is in the snapshot below and one that has not is
       refused (spawn_scanner returns None, the queue logs and launches
       nothing). The registry lock is held by every registration across its
       spawn, so this waits for a registration in flight and then sees the
       complete registry. Closing admission is final: nothing re-opens it.
    2. Snapshot EVERY tracked child — queue jobs and every other launcher's
       (scheduled full scan, manual /api/scan, UI requeue) — and SIGKILL
       each group through its pidfd (or, unreaped, by numeric pgid).
    3. One bounded wait (shared) for them to exit; a child in
       uninterruptible I/O cannot be hurried and is left to the kernel.
    4. Stop the sweep thread and join it with the same bound.

    Descendants (vcsi, ffmpeg) are best effort: they are signalled as
    members of their group; one that outlives its reaped leader is
    reparented to init (in Docker: PID 1 — which only reaps if it is an
    init, see `docker run --init`), and a process in uninterruptible I/O
    (D state) cannot die until its syscall returns. Idempotent.

    The whole body runs under the lifecycle lock (round-5 fix 5): the
    dispatch thread's reap/timeout pass holds the same lock for its work,
    so this snapshot can never go stale under a concurrent tick and no
    job is ever reaped, signalled or closed by two threads at once."""
    _shutdown_requested.set()
    with _lifecycle_lock:
        with _registry_lock:
            _admission.clear()
            tracked = list(_running.values()) + list(_others)
            _running.clear()
            _others.clear()
        deadline = _monotonic() + wait_seconds
        for job in tracked:
            job.reaped = job.proc.poll() is not None
            job.kill_group()                      # pidfd-directed, or unreaped
            if not job.reaped:
                try:
                    job.proc.kill()
                except Exception:  # pragma: no cover - best effort
                    pass
            _reap(job.proc, deadline - _monotonic())
            job.close()
            log.info("[queue] shutdown: stopped scanner for %s (pid %s)",
                     job.label, getattr(job.proc, "pid", "?"))
        if stop_sweep:
            stop_sweep_thread(max(0.0, deadline - _monotonic()))


def _shutdown_owner(stop_sweep: bool, wait_seconds: float) -> None:
    """Run shutdown_dispatcher() iff no owner has completed it yet; exactly
    one thread gets through (round-4 fix 4). Afterwards a signal that was
    deferred out of the spawn+register critical section is re-raised, so
    the process still terminates on it."""
    global _pending_signal
    with _shutdown_owner_lock:
        if _shutdown_done.is_set():
            return
        try:
            shutdown_dispatcher(stop_sweep, wait_seconds)
        finally:
            _shutdown_done.set()
    if _pending_signal is not None:
        signum, _pending_signal = _pending_signal, None
        log.info("shutdown complete; re-raising deferred signal %d", signum)
        try:
            os.kill(os.getpid(), signum)   # handler on main: done → default action
        except OSError:  # pragma: no cover - defensive
            pass


def request_shutdown(wait: bool = True, stop_sweep: bool = True,
                     wait_seconds: float = SHUTDOWN_WAIT_SECONDS) -> bool:
    """Ask for a shutdown: the signal handler, interpreter exit, or tests.
    The request (_shutdown_requested) stops the dispatch loop and is
    answered by ONE dedicated owner thread, started here on the first
    request, that runs shutdown_dispatcher(); it takes the registry lock,
    so it waits for a registration in flight to complete and then sees the
    complete registry. The cleanup is never run on the calling thread: that
    may be the main thread interrupted by a signal in the middle of a
    registration, and the per-thread signal mask is no process-wide barrier
    (round-4 fix 4). With *wait*, blocks until the owner has finished or
    the bound has passed; returns True when it finished. Must NOT be called
    with wait=True from inside the spawn+register critical section (the
    owner is waiting for that lock): _handle_term defers there."""
    global _shutdown_owner_started
    _shutdown_requested.set()
    with _shutdown_owner_lock:
        if not _shutdown_owner_started:
            _shutdown_owner_started = True
            threading.Thread(target=_shutdown_owner, args=(stop_sweep, wait_seconds),
                             name="scan-shutdown", daemon=True).start()
    if not wait:
        return True
    return _shutdown_done.wait(wait_seconds + REAP_WAIT_SECONDS + 2.0)


def _handle_term(signum, frame):  # pragma: no cover - signal path
    """SIGTERM/SIGINT: request the shutdown, give its owner a bounded time to
    finish it, then terminate. Nothing else happens here (round-4 fix 4).
    The Python-level handler always runs on the main thread, which may be
    INSIDE the spawn+register critical section (a web-launched scan): there
    the owner thread is waiting for the very lock this thread holds, so the
    handler must not wait for it — it records the signal and returns; the
    critical section completes, the owner performs the shutdown with the
    child in its snapshot and re-raises the signal itself."""
    global _pending_signal
    if getattr(_spawn_critical, "active", False):
        _pending_signal = signum
        log.warning("signal %d arrived during spawn+register; shutdown deferred until the "
                    "registration completes", signum)
        request_shutdown(wait=False)
        return
    request_shutdown(wait=True)
    signal.signal(signum, signal.SIG_DFL)
    os.kill(os.getpid(), signum)


def install_signal_cleanup() -> None:
    """Main-thread only: reap scanner groups on SIGTERM/SIGINT and at exit.
    Both paths only REQUEST the shutdown (request_shutdown)."""
    atexit.register(request_shutdown)
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(sig, _handle_term)
        except (ValueError, OSError):
            pass


# ---------------------------------------------------------------------------
# Missing-file sweep: one bounded pass per interval on its own thread, so a
# slow (NFS) stat walk never delays reaping, timeouts or dispatch.
# ---------------------------------------------------------------------------
_sweep_thread = None
_sweep_stop = threading.Event()


def sweep_missing_files(cfg: Config) -> dict:
    """One sweep pass: a scan-affecting database write, so it takes the
    SHARED claim of the admission barrier for its duration (round-4 fix 2)
    — BEFORE the handle is opened (round-5 fix 3): Database() is itself a
    writer (DDL, migrations) and must not open under a restore.
    While a restore holds the exclusive claim the pass is skipped — nothing
    is observed, labelled or returned — and logged. The restore_in_progress
    marker is not consulted (advisory)."""
    with contextlib.ExitStack() as stack:
        try:
            admitted = stack.enter_context(admission_shared(_lock_base(cfg)))
        except OSError as e:
            log.error("[sweep] admission lock storage failed (errno %s): pass skipped",
                      errno.errorcode.get(e.errno or 0, e.errno))
            return {"skipped": True, "missing": 0, "returned": 0, "candidates": 0,
                    "errors": 0, "unhealthy_roots": []}
        if not admitted:
            log.info("[sweep] pass skipped: a database restore holds admission")
            return {"skipped": True, "missing": 0, "returned": 0, "candidates": 0,
                    "errors": 0, "unhealthy_roots": []}
        db = stack.enter_context(contextlib.closing(Database(cfg.DB_FILE)))
        return db.mark_missing_files(cfg.WATCH_FOLDERS, _now().isoformat(),
                                     lock_base=cfg.BASE_DIR)


class RestoreHoldsAdmission(sqlite3.OperationalError):
    """No database handle was opened: a restore holds the admission barrier
    (round-5 fix 3). An expected, transient condition — callers report it
    as "no handle this tick", not as a database failure."""


def _open_db(cfg: Config) -> Database:
    """Open a poller handle UNDER the shared admission claim (round-5 fix
    3): the Database() constructor is a writer (CREATE TABLE, migrations in
    BEGIN IMMEDIATE), so it must not run while a restore holds the
    exclusive claim — its write lock would make the restore's checkpoint
    go busy and abort the restore. Raises RestoreHoldsAdmission while a
    restore holds the barrier and OSError on a broken lock storage."""
    with admission_shared(_lock_base(cfg)) as admitted:
        if not admitted:
            raise RestoreHoldsAdmission(
                "a database restore holds admission; no database handle opened")
        return Database(cfg.DB_FILE)


def run_sweep_loop() -> None:
    while not _sweep_stop.is_set():
        interval = 60
        try:
            cfg = Config()
            interval = max(60, int(cfg.POLL_INTERVAL_SECONDS))
            swept = sweep_missing_files(cfg)
            if swept["missing"] or swept["returned"]:
                log.info("[sweep] %d file(s) confirmed gone → 'missing', %d back",
                         swept["missing"], swept["returned"])
            if swept.get("voided"):
                log.info("[sweep] %d missing row(s) re-observed from scratch: the library "
                         "was remounted, so their absence starts over (fresh 7 days "
                         "before purge)", swept["voided"])
            if swept.get("errors"):
                log.warning("[sweep] %d row(s) could not be stat'ed (indeterminate); "
                            "left untouched", swept["errors"])
            if swept.get("unhealthy_roots"):
                log.warning("[sweep] watch root(s) unhealthy, nothing labelled under "
                            "them: %s", ", ".join(swept["unhealthy_roots"]))
        except Exception:
            log.exception("Missing-file sweep failed")
        _sweep_stop.wait(interval)          # returns at once on stop


def start_sweep_thread() -> None:
    global _sweep_thread
    if _sweep_thread is not None and _sweep_thread.is_alive():
        return
    _sweep_stop.clear()
    _sweep_thread = threading.Thread(target=run_sweep_loop, name="missing-sweep",
                                     daemon=True)
    _sweep_thread.start()


def stop_sweep_thread(timeout: float = SHUTDOWN_WAIT_SECONDS) -> bool:
    """Ask the sweep thread to stop and join it for at most *timeout*
    seconds. False when it is still running afterwards (blocked in a
    filesystem call on a hung mount — it is a daemon thread and cannot be
    hurried)."""
    _sweep_stop.set()
    t = _sweep_thread
    if t is None or not t.is_alive() or t is threading.current_thread():
        return True
    t.join(timeout=max(0.0, timeout))
    if t.is_alive():
        log.warning("[sweep] did not stop within %.0fs (blocked in a filesystem call?); "
                    "leaving it to exit with the process", timeout)
        return False
    return True


# ---------------------------------------------------------------------------
# Loop shared by the Docker entrypoint thread and the systemd poller
# ---------------------------------------------------------------------------

def new_state() -> dict:
    return {"db": None, "inode": None, "last_poll": None}


def _retire_db(state: dict) -> None:
    db = state.get("db")
    state["db"] = None
    if db is not None:
        try:
            db.close()
        except Exception:  # pragma: no cover - best effort
            pass


def _db_handle(state: dict, cfg: Config, report_queue: bool = True) -> Database:
    """Reuse the open Database while the DB file's inode is unchanged;
    reopen after a restore replaced the file (or after a DatabaseError).
    *report_queue*: log the recovered queue depth (the dispatch side's
    message; the poll thread keeps quiet when a dispatch thread owns it)."""
    db = state.get("db")
    try:
        ino = os.stat(cfg.DB_FILE).st_ino
    except OSError:
        ino = None
    if db is not None and ino == state.get("inode"):
        return db
    if db is not None:
        log.info("Database file replaced — reopening poller connection")
        _retire_db(state)
    # Opened UNDER the shared admission claim (round-5 fix 3): the
    # constructor writes, so a restore holding the exclusive claim means no
    # handle this tick (sqlite3.OperationalError, reported by the callers).
    db = _open_db(cfg)
    try:
        state["inode"] = os.stat(cfg.DB_FILE).st_ino
    except OSError:  # pragma: no cover - just created
        state["inode"] = None
    state["db"] = db
    if report_queue:
        depth = db.scan_queue_depth()
        log.info("[queue] %d pending scans recovered from previous run", depth)
    return db


def _summary_for(name: str, outcome: str, detail: str = "") -> None:
    log.info("[%s] history poll: outcome=%s%s", name, outcome,
             f" ({detail})" if detail else "")


def tick(state: dict) -> None:
    """One poller iteration on the poll thread: when due, poll both arrs.
    Reaping, timeouts and launches live on the dedicated dispatch thread
    (run_loop starts one; round-3 fix 5), on their own database handle and
    a bounded tick, so a long history walk or an NFS stat here never delays
    them. Without a dispatch thread (standalone use) the dispatch step runs
    inline exactly as before.

    Every step is isolated. Per-service due clocks (round-3 fix 6): a
    service that could not be attempted (no database handle) keeps its
    clock, so a Sonarr failure never consumes Radarr's interval; a handle
    that failed for Sonarr is retired and REOPENED before Radarr runs, and
    an outcome summary is emitted for every service whatever happened
    (db_open_failed / config_error included)."""
    try:
        cfg = Config()
    except Exception as e:
        # The production entry point of the polls (round-4 fix 5): a config
        # that cannot be read is an explicit outcome with one summary line
        # per service — not a missing line (only _poll_one used to say so).
        log.error("Poller config could not be read: %s", e)
        for name in ("sonarr", "radarr"):
            log.error("[%s] config could not be read: %s", name, e)
            _summary_for(name, "config_error", "config could not be read")
        return
    inline_dispatch = _dispatch_thread is None or not _dispatch_thread.is_alive()
    try:
        db = _db_handle(state, cfg, report_queue=inline_dispatch)
    except RestoreHoldsAdmission as e:
        # Expected while a restore holds the barrier (round-5 fix 3): no
        # handle is opened under it — an explicit outcome per service, and
        # the next tick retries.
        log.info("Poller: %s", e)
        for name in ("sonarr", "radarr"):
            _summary_for(name, "db_open_failed", "a database restore holds admission")
        return
    except Exception as e:
        log.error("Poller database could not be opened: %s", e)
        _retire_db(state)
        for name in ("sonarr", "radarr"):
            _summary_for(name, "db_open_failed", "no database handle this tick")
        return
    if inline_dispatch:
        try:
            dispatch_queue(db, cfg, deadline=_monotonic() + TICK_SECONDS)
        except sqlite3.DatabaseError as e:
            log.error("[queue] Dispatch error: %s\\n%s", e, traceback.format_exc())
            _retire_db(state)          # handle is unusable: reopen for the polls
            try:
                db = _db_handle(state, cfg)
            except Exception as e2:
                log.error("Poller database could not be reopened: %s", e2)
                for name in ("sonarr", "radarr"):
                    _summary_for(name, "db_open_failed", "no database handle this tick")
                return
        except Exception as e:
            log.error("[queue] Dispatch error: %s\\n%s", e, traceback.format_exc())

    clocks = state.setdefault("due", {})   # service -> monotonic of its last attempt
    now = _monotonic()
    todo = [name for name in ("sonarr", "radarr")
            if name not in clocks or now - clocks[name] >= cfg.POLL_INTERVAL_SECONDS]
    if not todo:
        return
    state["last_poll"] = now
    log.info("Poller cycle — sonarr_key_set:%s radarr_key_set:%s interval:%ds",
             bool(cfg.SONARR_API_KEY), bool(cfg.RADARR_API_KEY),
             cfg.POLL_INTERVAL_SECONDS)
    for name, poll in (("sonarr", poll_sonarr), ("radarr", poll_radarr)):
        if name not in todo:
            continue
        if state["db"] is None:
            try:
                db = _db_handle(state, cfg, report_queue=False)
            except Exception as e:
                log.error("Poller database could not be opened: %s", e)
                _summary_for(name, "db_open_failed", "no database handle this tick")
                continue                   # not attempted: its clock is not consumed
        clocks[name] = _monotonic()
        try:
            poll(db)
        except sqlite3.DatabaseError as e:
            log.error("[%s] Poll error: %s\\n%s", name, e, traceback.format_exc())
            _retire_db(state)              # never hand this handle to the next service
        except Exception as e:
            log.error("[%s] Poll error: %s\\n%s", name, e, traceback.format_exc())


# ── Dispatch/watchdog thread (round-3 fix 5) ─────────────────────────
# Reaping, timeouts and ready launches run here, every TICK_SECONDS with a
# bounded tick, on their own database handle — never on the thread that
# walks arr history (HTTP, up to poll_max_pages × 3 requests per type) and
# never on the sweep thread (NFS stats). A slow history walk therefore
# cannot delay a timeout kill or a launch, and vice versa.
_dispatch_thread = None


def dispatch_tick(dstate: dict) -> None:
    cfg = Config()
    try:
        db = _db_handle(dstate, cfg)
    except RestoreHoldsAdmission as e:
        # No handle under a restore (round-5 fix 3): the tick idles, the
        # next one reopens. Reaping needs no database; children that exit
        # meanwhile are reaped then and keep their slots until then.
        log.info("[queue] dispatch tick idle: %s", e)
        return
    try:
        dispatch_queue(db, cfg, deadline=_monotonic() + TICK_SECONDS)
    except sqlite3.DatabaseError as e:
        log.error("[queue] Dispatch error: %s\\n%s", e, traceback.format_exc())
        _retire_db(dstate)                 # reopen on the next tick
    except Exception as e:
        log.error("[queue] Dispatch error: %s\\n%s", e, traceback.format_exc())


def run_dispatch_loop() -> None:
    """The dispatch thread: one bounded tick, then wait TICK_SECONDS — or
    wake at once on a shutdown request, which ends the loop (the shutdown
    itself is performed by request_shutdown's owner thread)."""
    dstate = new_state()
    while not _shutdown_requested.is_set():
        try:
            dispatch_tick(dstate)
        except Exception:
            log.exception("Dispatch tick failed")
        if _shutdown_requested.wait(TICK_SECONDS):
            return


def start_dispatch_thread() -> None:
    """Start the dispatch thread. NEVER re-opens admission (round-4 fix 4):
    once shutdown_dispatcher() closed it, a later startup here must not
    become a path to launching after the shutdown's snapshot."""
    global _dispatch_thread
    if _dispatch_thread is not None and _dispatch_thread.is_alive():
        return
    _dispatch_thread = threading.Thread(target=run_dispatch_loop, name="scan-dispatch",
                                        daemon=True)
    _dispatch_thread.start()


def run_loop(sleep=time.sleep) -> None:
    # Admission is NOT opened here (round-4 fix 4): it is open at import and
    # closing it is final — a shutdown in progress must not be undone by a
    # (re)start of the loop.
    log.info("Safe Scanarr poller starting — interval: %ds",
             Config().POLL_INTERVAL_SECONDS)
    start_sweep_thread()
    start_dispatch_thread()
    state = new_state()
    while True:
        try:
            tick(state)
        except Exception as e:
            log.error("Poller error: %s\\n%s", e, traceback.format_exc())
            sleep(30)
        sleep(TICK_SECONDS)


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        handlers=[logging.StreamHandler(sys.stdout)],
    )
    install_signal_cleanup()
    run_loop()


if __name__ == "__main__":
    main()
