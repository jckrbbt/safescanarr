"""tests/test_v1012_poller_requeue.py — v1.0.12 requeue-on-upgrade.

Spec: .spec-v1.0.12-requeue-on-upgrade.md §4 (T1-T16) plus the parent-added
R11 (scheduler re-arm) and R12 (missing rows) tests, revised for the
round-1 review (docs/v1.0.12-round1-fixes.md, fixes 1-8).

  T1-T9   paginated history fetch → durable scan queue (poller.fetch_history_since,
          poll_sonarr/poll_radarr, Database.enqueue_scans_and_advance)
          + per-type cursors, interleaving, equal-date re-walk, lying totals,
          malformed records, always-one-summary
  T10     bounded dispatcher (poller.dispatch_queue)
          + generations, two-handle restore, launch backoff, root
          revalidation, busy, real process-group kill, shutdown
  T11-T12 scanner --force and exit codes
          + operator-verdict policy, worker-dies-mid-rescan, analysis
          failure, per-file/full-scan locks
  T13-T14 shared loop: per-service isolation (incl. sqlite errors), restore-safe DB handle
  T16     D1: pending/ok rows survive a reopen (R10) + genuine pre-v0.6 schema
  R11     scheduler fires every scheduled night (same-hour next-day jump, busy deferral)
  R12     missing rows: confirmed-absence labelling, outage/recovery, purge
          safety, shared legacy sheets, rejected-row visibility, restore validation
"""

import contextlib
import errno
import io
import os
import shutil
import signal
import sqlite3
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit
from unittest.mock import patch

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_BASE = tempfile.mkdtemp(prefix="safescanarr-v1012-")
os.environ["BASE_DIR"] = _BASE
for _var in ("SS_TOKEN", "SS_PASSWORD_HASH", "SS_COOKIE_SECURE",
             "SS_SESSION_SECRET"):
    os.environ.pop(_var, None)
if REPO not in sys.path:
    sys.path.insert(0, REPO)

import config as config_module
import config_lock
import database as database_module
from database import Database
import fileops
import poller
import scanner
from mountfake import fake_mounts   # shared fake mount topology (round 7)

WATCH = "/tv"          # arr paths live under here (resolved without existing)
TV = "/tv/ep{:03d}.mkv"


# ── helpers ──────────────────────────────────────────────────────────
def write_config(**kw):
    config_lock.mutate(lambda v: v.update(kw) or v)


def rec(rid, path=None, key="importedPath", event_type=3):
    data = {}
    if path is not None:
        data[key] = path
        data["sourcePath"] = "/old/" + os.path.basename(path)
    return {"id": rid, "eventType": event_type, "date": "2026-12-16T00:00:00Z", "data": data}


def episode_records(n, start=1):
    return [rec(i, TV.format(i)) for i in range(start, start + n)]


def _sort_id(r):
    """Numeric id for ordering; malformed records (no int id) sort last."""
    v = (r or {}).get("id") if isinstance(r, dict) else None
    return v if isinstance(v, int) else 0


class FakeArr:
    """Serves /api/v3/history from memory, honouring page/pageSize.
    Default mode slices one id-desc list; ``pages={n: [...]}`` serves fixed
    pages verbatim (for order inversions / page shifts). ``echo_page_size``
    makes the server report (and use) a smaller page size than requested (a
    cap); ``before_serve(call_index, page)`` runs before each response."""

    def __init__(self, by_type=None, pages=None, echo_page_size=None,
                 before_serve=None):
        self.by_type  = by_type or {}
        self.pages    = pages
        self.requests = []
        self.fail_pages = set()
        self.echo_page_size = echo_page_size
        self.before_serve = before_serve

    def __call__(self, url, api_key):
        q = parse_qs(urlsplit(url).query)
        page, size, et = int(q["page"][0]), int(q["pageSize"][0]), int(q["eventType"][0])
        self.requests.append(url)
        if self.before_serve:
            self.before_serve(len(self.requests), page)
        if page in self.fail_pages:
            return None
        if self.pages is not None:
            recs = self.pages.get(page, [])
            total = sum(len(v) for v in self.pages.values())
        else:
            size = self.echo_page_size or size
            recs = sorted(self.by_type.get(et, self.by_type.get(None, [])),
                          key=_sort_id, reverse=True)
            total = len(recs)
            recs = recs[(page - 1) * size: page * size]
        return {"page": page, "pageSize": size, "totalRecords": total,
                "records": recs}

    def queries(self, event_type):
        out = []
        for url in self.requests:
            q = parse_qs(urlsplit(url).query)
            if int(q["eventType"][0]) == event_type:
                out.append((q["page"][0], q["pageSize"][0]))
        return out


def queue_rows(db):
    return {r["path"]: dict(r) for r in db.list_ready_scans(1000, "9999-01-01T00:00:00+00:00")}


def sweep(db, roots, times=2):
    """Run the missing-file sweep until labelling can take effect."""
    result = None
    for _ in range(times):
        result = db.mark_missing_files(roots)
    return result


class _Clock:
    """Freezes poller._now/_monotonic; tests advance it explicitly."""

    def __init__(self):
        self.wall = [datetime(2026, 12, 16, 12, 0, 0, tzinfo=timezone.utc)]
        self.mono = [1000.0]

    def advance(self, seconds):
        self.wall[0] += timedelta(seconds=seconds)
        self.mono[0] += seconds

    @property
    def patches(self):
        return [patch.object(poller, "_now", lambda: self.wall[0]),
                patch.object(poller, "_monotonic", lambda: self.mono[0])]


# ── T1-T9: history → queue ───────────────────────────────────────────
class HistoryQueueTests(unittest.TestCase):

    def setUp(self):
        os.environ["BASE_DIR"] = _BASE
        poller._running.clear()
        self.db = self.fresh_db()
        write_config(sonarr_api_key="k", radarr_api_key="k", watch_folders=[WATCH],
                     poll_max_pages=20, max_concurrent_scans=2)

    def tearDown(self):
        poller._running.clear()

    def fresh_db(self):
        for suffix in ("", "-wal", "-shm", "-journal"):
            try:
                os.unlink(config_module.Config().DB_FILE + suffix)
            except FileNotFoundError:
                pass
        return Database(config_module.Config().DB_FILE)

    def poll(self, service, fake, db=None, logs=None):
        db = db or self.db
        with patch.object(poller, "api_get", fake):
            if logs is None:
                getattr(poller, "poll_" + service)(db)
                return []
            with self.assertLogs(poller.log, level=logs) as ctx:
                getattr(poller, "poll_" + service)(db)
            return ctx.output

    def summary(self, lines, service):
        return [m for m in lines if f"[{service}] history poll:" in m]

    # T1 — the reported bug: >50 events in one window. Fails on 1.0.11.
    def test_t1_overflow_beyond_one_page_is_fully_queued(self):
        fake = FakeArr({3: episode_records(130)})
        self.db.set_poller_state("sonarr_last_id", "10")
        self.poll("sonarr", fake)
        self.assertEqual(len(queue_rows(self.db)), 120)
        self.assertEqual(self.db.get_poller_state("sonarr_last_id"), "130")
        pages3 = fake.queries(3)
        # page 2 is short (30 records): end of the first walk; the walk is
        # then repeated from page 1 (bounded overlap) and agrees → done.
        self.assertEqual(pages3, [("1", "100"), ("2", "100"), ("1", "100"), ("2", "100")])
        for url in fake.requests:
            self.assertIn("sortKey=id", url)
            self.assertEqual(url.count("eventType="), 1, url)

    def test_t2_page_cap_queues_up_to_cap_and_logs_overflow(self):
        write_config(poll_max_pages=2)
        fake = FakeArr({3: episode_records(450)})
        self.db.set_poller_state("sonarr_last_id", "0")
        lines = self.poll("sonarr", fake, logs="INFO")
        self.assertEqual(len(queue_rows(self.db)), 200)
        self.assertEqual(self.db.get_poller_state("sonarr_last_id"), "450")
        self.assertEqual(fake.queries(3)[:2], [("1", "100"), ("2", "100")])
        overflow = [m for m in lines if "POLL-OVERFLOW" in m]
        self.assertEqual(len(overflow), 1)
        # Adjudication (c): the total says the SERVER has more history; it
        # does not prove those rows are unseen by us.
        # Round 7: the line reports the observed cap and the final walk's
        # bound, never what all walks did or did not see.
        self.assertTrue(overflow[0].startswith(
            "ERROR:poller:POLL-OVERFLOW [sonarr] eventType=3: 200 new events fetched, "
            "200 watched and attempted, 200 committed as queue rows since cursor 0; a walk hit "
            "the observed page cap (2 pages per walk, 4 fetched over the walks; oldest id "
            "fetched on the final walk: 251) — history older than that id may be missing from this "
            "cycle (a walk is not a snapshot); run a full scan"), overflow)
        self.assertIn("truncation=proven", overflow[0])
        self.assertIsNotNone(self.db.get_poller_state("sonarr_overflow_at"))
        # The truncation record is durable and classified.
        import json as _json
        detail = _json.loads(self.db.get_poller_state("sonarr_overflow_detail"))
        self.assertEqual(detail["items"][0]["kind"], "proven")
        self.assertEqual((detail["items"][0]["event_type"], detail["items"][0]["oldest_id"]), (3, 251))
        self.assertEqual(detail["items"][0]["walks"], 2)
        self.assertEqual(len(self.summary(lines, "sonarr")), 1)

    def test_cap_without_a_total_is_uncertain_not_silent(self):
        write_config(poll_max_pages=2)
        fake = FakeArr({3: episode_records(450)})
        # No totalRecords at all (the real API may omit / misreport it).
        def no_total(url, key):
            data = fake(url, key)
            data.pop("totalRecords", None)
            return data

        self.db.set_poller_state("sonarr_last_id", "0")
        with patch.object(poller, "api_get", no_total), \
                self.assertLogs(poller.log, level="INFO") as ctx:
            poller.poll_sonarr(self.db)
        lines = ctx.output
        self.assertEqual(len(queue_rows(self.db)), 200)
        self.assertEqual(self.db.get_poller_state("sonarr_last_id"), "450")
        self.assertFalse([m for m in lines if "POLL-OVERFLOW" in m])
        uncertain = [m for m in lines if "POLL-TRUNCATED" in m]
        self.assertEqual(len(uncertain), 1, lines)
        self.assertTrue(uncertain[0].startswith("ERROR:poller:POLL-TRUNCATED [sonarr] eventType=3: "), uncertain)
        self.assertIn("truncation=uncertain", uncertain[0])
        self.assertIsNotNone(self.db.get_poller_state("sonarr_overflow_at"))

    def test_lying_total_never_attests_completeness(self):
        # 130 unseen ids (2..131); the total claims only 100 exist. The walk
        # must not stop early on the total (review: a wrong total dropped
        # 100 of 131).
        fake = FakeArr({3: episode_records(131)})
        def lying(url, key):
            data = fake(url, key)
            data["totalRecords"] = 100
            return data

        self.db.set_poller_state("sonarr_last_id", "1")
        with patch.object(poller, "api_get", lying), self.assertLogs(poller.log, level="INFO") as ctx:
            poller.poll_sonarr(self.db)
        self.assertEqual(len(queue_rows(self.db)), 130)
        self.assertEqual(self.db.get_poller_state("sonarr_last_id"), "131")
        self.assertFalse([m for m in ctx.output if "POLL-" in m])

    def test_exact_cap_with_accurate_total_is_reported_as_uncertain_not_proven(self):
        # 2000 new records, 20 full pages, total says 2000: exhaustion is
        # plausible but not proven — must be reported as uncertain, never
        # as a proven overflow and never silently.
        fake = FakeArr({3: episode_records(2000)})
        def accurate(url, key):
            return fake(url, key)                  # totalRecords == 2000

        self.db.set_poller_state("sonarr_last_id", "0")
        with patch.object(poller, "api_get", accurate), self.assertLogs(poller.log, level="INFO") as ctx:
            poller.poll_sonarr(self.db)
        self.assertEqual(self.db.scan_queue_depth(), 2000)
        self.assertFalse([m for m in ctx.output if "POLL-OVERFLOW" in m])
        self.assertTrue([m for m in ctx.output if "POLL-TRUNCATED" in m and "truncation=uncertain" in m])

    def test_server_side_page_size_cap_does_not_end_the_walk_early(self):
        # We ask 100 per page; the server caps at 50 and says so. A "short"
        # page relative to OUR size must not be mistaken for the end.
        fake = FakeArr({3: episode_records(120)}, echo_page_size=50)
        self.db.set_poller_state("sonarr_last_id", "0")
        self.poll("sonarr", fake)
        self.assertEqual(len(queue_rows(self.db)), 120)
        self.assertEqual(fake.queries(3)[:4], [("1", "100"), ("2", "100"), ("3", "100"), ("1", "100")])

    def test_t3_first_run_is_bounded_to_newest_50(self):
        fake = FakeArr({3: episode_records(130)})
        lines = self.poll("sonarr", fake, logs="INFO")
        rows = queue_rows(self.db)
        self.assertEqual(len(rows), 50)
        self.assertIn(TV.format(130), rows)
        self.assertNotIn(TV.format(80), rows)
        self.assertEqual(self.db.get_poller_state("sonarr_last_id"), "130")
        self.assertEqual(fake.queries(3), [("1", "50")])
        # Cold window: recorded as such, not as an overflow.
        self.assertFalse([m for m in lines if "POLL-OVERFLOW" in m])
        self.assertIsNone(self.db.get_poller_state("sonarr_overflow_at"))
        cold = [m for m in lines if "first run" in m and "truncation=cold" in m]
        self.assertEqual(len(cold), 1, lines)
        import json as _json
        self.assertEqual(_json.loads(self.db.get_poller_state("sonarr_overflow_detail"))["items"][0]["kind"], "cold")
        # An empty never-polled type records no cursor at all.
        self.assertIsNone(self.db.get_poller_state("sonarr_renamed_last_id"))

    def test_t4_event_types_one_single_valued_request_each_with_own_cursors(self):
        fake = FakeArr({
            3: [rec(5, "/tv/a.mkv")],
            6: [rec(6, "/tv/renamed.mkv", key="path"), rec(7, None, key="path")],
            8: [rec(8, "/movies/b.mkv", key="path")],
        })
        write_config(watch_folders=[WATCH, "/movies"])
        self.db.set_poller_state("sonarr_last_id", "0")
        self.db.set_poller_state("radarr_last_id", "0")
        lines = self.poll("sonarr", fake, logs="INFO")
        self.poll("radarr", fake)
        types = {int(parse_qs(urlsplit(u).query)["eventType"][0]) for u in fake.requests}
        self.assertEqual(types, {3, 6, 8})
        self.assertEqual(fake.queries(3), [("1", "100"), ("1", "100")])   # sonarr + radarr
        # The rename streams have never been polled: bounded first-run window.
        self.assertEqual(fake.queries(6), [("1", "50")])
        self.assertEqual(fake.queries(8), [("1", "50")])
        for url in fake.requests:
            self.assertEqual(url.count("eventType="), 1, url)
            self.assertNotIn(",", parse_qs(urlsplit(url).query)["eventType"][0])
        rows = queue_rows(self.db)
        self.assertEqual(rows["/tv/renamed.mkv"]["reason"], "renamed")
        self.assertEqual(rows["/tv/a.mkv"]["reason"], "imported")
        self.assertEqual(rows["/movies/b.mkv"], dict(rows["/movies/b.mkv"], source="radarr"))
        # A rename record without data.path is counted, not queued, and
        # still advances ITS stream's cursor. Cursors are per event type.
        summary = self.summary(lines, "sonarr")[0]
        self.assertIn("nopath=1", summary)
        self.assertIn("cursor[3]=0→5 cursor[6]=None→7", summary)
        self.assertEqual(self.db.get_poller_state("sonarr_last_id"), "5")
        self.assertEqual(self.db.get_poller_state("sonarr_renamed_last_id"), "7")
        # Radarr's import stream saw id 5 (served for eventType 3), its rename
        # stream id 8: never merged into one another.
        self.assertEqual(self.db.get_poller_state("radarr_last_id"), "5")
        self.assertEqual(self.db.get_poller_state("radarr_renamed_last_id"), "8")

    def test_interleaved_import_and_rename_are_not_lost(self):
        # Review probe: cursor 10; import 11 is published after the import
        # query, rename 12 before the rename query returns. With a shared
        # cursor the first cycle acked 12 and the second dropped 11.
        for service, rename_type in (("sonarr", 6), ("radarr", 8)):
            db = Database(os.path.join(_BASE, f"inter-{service}.db"))
            db.set_poller_state(f"{service}_last_id", "10")
            stage = [0]
            key = "path" if rename_type == 8 else "path"

            def fn(url, api_key):
                q = parse_qs(urlsplit(url).query)
                et = int(q["eventType"][0])
                if et == 3:
                    return {"records": [rec(11, "/tv/ep011.mkv")] if stage[0] else []}
                return {"records": [rec(12, "/tv/ep012.mkv", key=key, event_type=et)]}

            with patch.object(poller, "api_get", fn):
                getattr(poller, "poll_" + service)(db)
                stage[0] = 1
                getattr(poller, "poll_" + service)(db)
            paths = sorted(queue_rows(db))
            self.assertEqual(paths, ["/tv/ep011.mkv", "/tv/ep012.mkv"])
            self.assertEqual(db.get_poller_state(f"{service}_last_id"), "11")
            self.assertEqual(db.get_poller_state(f"{service}_renamed_last_id"), "12")
            db.close()

    def test_t5_id_inversion_inside_a_page_keeps_every_new_record(self):
        fake = FakeArr(pages={1: [rec(105, "/tv/105.mkv"), rec(99, "/tv/99.mkv"),
                                 rec(104, "/tv/104.mkv")]})
        self.db.set_poller_state("sonarr_last_id", "100")
        self.poll("sonarr", fake)
        self.assertEqual(sorted(queue_rows(self.db)), ["/tv/104.mkv", "/tv/105.mkv"])
        self.assertEqual(self.db.get_poller_state("sonarr_last_id"), "105")

    def test_cross_page_inversion_walks_past_a_mixed_page(self):
        # Review probe: page 1 ends on an OLD id (99) while page 2 holds new
        # ids (102, 101). Stopping at "a page containing an old record"
        # lost them; the walk now stops only at an entirely old page.
        ids = list(range(201, 102, -1)) + [99, 102, 101]      # 99 + 3 rows
        fake = FakeArr(pages={1: [rec(i, TV.format(i)) for i in ids[:100]],
                              2: [rec(i, TV.format(i)) for i in ids[100:]]})
        self.db.set_poller_state("sonarr_last_id", "100")
        self.poll("sonarr", fake)
        rows = queue_rows(self.db)
        self.assertEqual(len(rows), 101)                       # 201..103, 102, 101
        self.assertIn(TV.format(101), rows)
        self.assertIn(TV.format(102), rows)
        self.assertNotIn(TV.format(99), rows)
        self.assertEqual(self.db.get_poller_state("sonarr_last_id"), "201")

    def test_t6_page_shift_duplicate_is_queued_once(self):
        fake = FakeArr(pages={1: [rec(6, "/tv/6.mkv"), rec(5, "/tv/5.mkv"), rec(4, "/tv/4.mkv")],
                         2: [rec(4, "/tv/4.mkv"), rec(3, "/tv/3.mkv"), rec(2, "/tv/2.mkv")],
                         3: [rec(2, "/tv/2.mkv"), rec(1, "/tv/1.mkv")]})
        self.db.set_poller_state("sonarr_last_id", "0")
        with patch.object(poller, "PAGE_SIZE", 3):
            self.poll("sonarr", fake)
        self.assertEqual(len(queue_rows(self.db)), 6)
        self.assertEqual(self.db.get_poller_state("sonarr_last_id"), "6")
        # walk (1, 2, 3) then the overlap walk from page 1, which agrees.
        self.assertEqual(fake.queries(3), [("1", "3"), ("2", "3"), ("3", "3"),
                                           ("1", "3"), ("2", "3"), ("3", "3")])

    def test_equal_date_boundary_swap_is_recovered_by_the_rewalk(self):
        # Review probe: equal dates, and the tie pair at the page boundary
        # changes order between the page-1 and page-2 requests, so id 32 is
        # served by neither page of the first walk. The second walk sees the
        # moved rows; dedupe keeps everything single; a third walk confirms
        # the set is stable.
        ids = list(range(132, 1, -1))
        state = {"swapped": False}
        requests = []

        def serve(url, key):
            q = parse_qs(urlsplit(url).query)
            page, size, et = int(q["page"][0]), int(q["pageSize"][0]), int(q["eventType"][0])
            requests.append(page)
            if len(requests) == 2 and not state["swapped"]:
                ids[99], ids[100] = ids[100], ids[99]   # rows move mid-walk
                state["swapped"] = True
            recs = [rec(i, TV.format(i)) for i in ids[(page - 1) * size: page * size]] \
                if et == 3 else []
            return {"records": recs}

        self.db.set_poller_state("sonarr_last_id", "1")
        with patch.object(poller, "api_get", serve):
            poller.poll_sonarr(self.db)
        self.assertEqual(len(queue_rows(self.db)), 131)
        self.assertIn(TV.format(32), queue_rows(self.db))
        self.assertEqual(self.db.get_poller_state("sonarr_last_id"), "132")
        # walk 1 (1, 2) missed 32 → walk 2 (1, 2) differs → walk 3 agrees.
        self.assertEqual(requests[:6], [1, 2, 1, 2, 1, 2])

    # ── round-2 fix 3: OFFSET paging is not a snapshot ─────────────────
    def _slicing_server(self, rows, before_serve=None, size=100):
        """A date-ordered OFFSET server over a mutable list (no id sort):
        page N is rows[(N-1)*size : N*size] at the moment it is served."""
        requests = []

        def api(url, key):
            q = parse_qs(urlsplit(url).query)
            page, psize, et = int(q["page"][0]), int(q["pageSize"][0]), int(q["eventType"][0])
            if et != 3:
                return {"records": []}            # rename stream: first run, empty
            requests.append(page)
            if before_serve:
                before_serve(len(requests), page)
            data = rows[(page - 1) * psize: page * psize]
            return {"records": [rec(i, TV.format(i)) for i in data],
                    "pageSize": psize, "totalRecords": len(rows)}

        return api, requests

    def test_page_of_duplicate_new_ids_plus_an_old_id_does_not_stop_the_walk(self):
        # Round-2 probe: the old rule stopped on "an old id and zero UNIQUE
        # new ids", which a page-shift page of duplicate new ids satisfies.
        # Only a page with no new id at all (duplicate or not) stops.
        fake = FakeArr(pages={1: [rec(6, "/tv/6.mkv"), rec(5, "/tv/5.mkv"), rec(4, "/tv/4.mkv")],
                              2: [rec(5, "/tv/5.mkv"), rec(4, "/tv/4.mkv"), rec(1, "/tv/1.mkv")],
                              3: [rec(3, "/tv/3.mkv"), rec(2, "/tv/2.mkv")]})
        self.db.set_poller_state("sonarr_last_id", "1")
        with patch.object(poller, "PAGE_SIZE", 3):
            self.poll("sonarr", fake)
        self.assertEqual(sorted(queue_rows(self.db)),
                         ["/tv/2.mkv", "/tv/3.mkv", "/tv/4.mkv", "/tv/5.mkv", "/tv/6.mkv"])
        self.assertEqual(self.db.get_poller_state("sonarr_last_id"), "6")

    def test_row_deleted_between_pages_is_recovered_by_the_overlap_walk(self):
        # Round-2 probe (single SQL ORDER BY Date DESC OFFSET): id 82 is
        # deleted after page 2, shifting page 3 so surviving id 32 is
        # skipped by the first walk. The second walk serves 32; 82 was
        # served by the first walk before its deletion. Everything is queued.
        rows = list(range(232, 1, -1))

        def mutate(n, page):
            if n == 3:
                rows.pop(150)                   # id 82 goes

        api, requests = self._slicing_server(rows, mutate)
        self.db.set_poller_state("sonarr_last_id", "1")
        with patch.object(poller, "api_get", api):
            poller.poll_sonarr(self.db)
        self.assertEqual(len(queue_rows(self.db)), 231)
        for i in (82, 32, 232, 2):
            self.assertIn(TV.format(i), queue_rows(self.db))
        self.assertEqual(self.db.get_poller_state("sonarr_last_id"), "232")
        self.assertEqual(requests, [1, 2, 3, 1, 2, 3, 1, 2, 3])

    def test_row_inserted_after_the_last_short_page_is_seen_by_the_overlap_walk(self):
        # Round-2 probe: id 133 (older date) lands AFTER the final short-page
        # query of the first walk; a page-1-only re-read cannot see it, a
        # full re-walk can.
        rows = list(range(132, 1, -1))

        def mutate(n, page):
            if n == 2:
                rows.append(133)

        api, requests = self._slicing_server(rows, mutate)
        self.db.set_poller_state("sonarr_last_id", "1")
        with patch.object(poller, "api_get", api):
            poller.poll_sonarr(self.db)
        self.assertEqual(len(queue_rows(self.db)), 132)
        self.assertIn(TV.format(133), queue_rows(self.db))
        self.assertEqual(self.db.get_poller_state("sonarr_last_id"), "133")

    def test_persistent_churn_is_bounded_by_two_rewalks(self):
        # A server that changes between every walk: never more than the
        # walk plus MAX_REWALKS, and the cursor is the max id ever seen.
        rows = list(range(232, 1, -1))
        counter = [0]

        def churn(n, page):
            counter[0] += 1
            if n % 3 == 0:
                rows.insert(0, 300 + counter[0])

        api, requests = self._slicing_server(rows, churn)
        self.db.set_poller_state("sonarr_last_id", "1")
        with patch.object(poller, "api_get", api):
            poller.poll_sonarr(self.db)
        self.assertEqual(len(requests), 3 * 3)
        queued = {int(p[len("/tv/ep"):-4]) for p in queue_rows(self.db)}
        self.assertTrue(set(range(232, 1, -1)) <= queued)
        self.assertEqual(int(self.db.get_poller_state("sonarr_last_id")), max(queued))

    def test_record_with_a_valid_id_but_unusable_payload_is_skipped_not_fatal(self):
        # Round-2 probe: one malformed record object/data type used to raise
        # before the SIBLING event type committed. Now it is skipped and
        # counted per record, and renames still commit.
        fake = FakeArr({3: [rec(11, "/tv/ok.mkv"), {"id": 12, "data": "garbage"},
                            {"id": 13, "data": {"importedPath": 42}}, "not-a-record",
                            ["also", "not"], None, {"id": "x"}, rec(14, "/tv/ok2.mkv")],
                        6: [rec(15, "/tv/renamed.mkv", key="path", event_type=6)]})
        self.db.set_poller_state("sonarr_last_id", "10")
        lines = self.poll("sonarr", fake, logs="INFO")
        rows = queue_rows(self.db)
        self.assertEqual(sorted(rows), ["/tv/ok.mkv", "/tv/ok2.mkv", "/tv/renamed.mkv"])
        self.assertEqual(self.db.get_poller_state("sonarr_last_id"), "14")
        self.assertEqual(self.db.get_poller_state("sonarr_renamed_last_id"), "15")
        summary = self.summary(lines, "sonarr")[0]
        # 12 and 13 (usable id, unusable payload) + "not-a-record", the
        # list, None and {"id": "x"} (no usable id): six, none fatal. Round 6
        # splits the two kinds: 2 malformed payloads among the fetched
        # events, 4 records with no usable id at all.
        self.assertIn("malformed=2", summary)
        self.assertIn("invalid_id=4", summary)
        self.assertIn("nopath=0", summary)
        self.assertIn("outcome=ok", summary)

    def test_malformed_records_are_counted_and_ignored(self):
        fake = FakeArr({3: [{"eventType": 3, "data": {"importedPath": "/tv/noid.mkv"}},
                            {"id": "abc", "data": {"importedPath": "/tv/badid.mkv"}},
                            rec(9, "/tv/ok.mkv"), None]})
        self.db.set_poller_state("sonarr_last_id", "8")
        lines = self.poll("sonarr", fake, logs="INFO")
        self.assertEqual(list(queue_rows(self.db)), ["/tv/ok.mkv"])
        self.assertEqual(self.db.get_poller_state("sonarr_last_id"), "9")
        self.assertIn("invalid_id=3", self.summary(lines, "sonarr")[0])

    def test_t7_multi_episode_file_is_queued_once_and_counted_as_dup(self):
        fake = FakeArr({3: [rec(11, "/tv/S01E01-02.mkv"), rec(12, "/tv/S01E01-02.mkv")]})
        lines = self.poll("sonarr", fake, logs="INFO")
        self.assertEqual(len(queue_rows(self.db)), 1)
        summary = self.summary(lines, "sonarr")[0]
        self.assertIn("events=2 queued=1 dup=1", summary)
        self.assertIn("queue_depth=1", summary)
        self.assertIn("cursor[3]=None→12 cursor[6]=None→None", summary)
        self.assertIn("pages=2", summary)
        self.assertIn("outcome=ok", summary)

    def test_t7b_unwatched_paths_are_counted_with_examples_not_per_path_debug(self):
        fake = FakeArr({3: [rec(21, "/elsewhere/a.mkv"), rec(22, "/elsewhere/b.mkv"),
                            rec(23, "/elsewhere/c.mkv"), rec(24, "/elsewhere/d.mkv"),
                            rec(25, "/tv/kept.mkv")]})
        lines = self.poll("sonarr", fake, logs="INFO")
        self.assertEqual(list(queue_rows(self.db)), ["/tv/kept.mkv"])
        self.assertIn("queued=1 dup=0 unwatched=4", self.summary(lines, "sonarr")[0])
        skipped = [m for m in lines if "outside watch_folders" in m]
        self.assertEqual(len(skipped), 1)
        # Newest-first order: d, c, b are the first three; a is cut off.
        for example in ("/elsewhere/d.mkv", "/elsewhere/c.mkv", "/elsewhere/b.mkv"):
            self.assertIn(example, skipped[0])
        self.assertNotIn("/elsewhere/a.mkv", skipped[0])
        # The cursor still advances past unwatched events.
        self.assertEqual(self.db.get_poller_state("sonarr_last_id"), "25")

    def test_t8_enqueue_and_cursor_advance_are_atomic(self):
        fake = FakeArr({3: [rec(1, "/tv/a.mkv"), rec(2, "/tv/b.mkv")]})
        self.db.set_poller_state("sonarr_last_id", "0")
        original = Database._insert_scan

        def flaky(db_self, item, now_iso):
            original(db_self, item, now_iso)
            if item["path"] == "/tv/b.mkv":
                raise sqlite3.OperationalError("disk I/O error")

        with patch.object(Database, "_insert_scan", flaky):
            with self.assertRaises(sqlite3.OperationalError):
                self.poll("sonarr", fake)
        self.assertEqual(queue_rows(self.db), {})
        self.assertEqual(self.db.get_poller_state("sonarr_last_id"), "0")
        self.assertFalse(self.db._con.in_transaction)

    def test_overflow_record_is_committed_with_the_cursor_or_not_at_all(self):
        # A failing state write rolls back the queue rows AND the cursor
        # together with the truncation evidence: never one without the other.
        write_config(poll_max_pages=1)
        fake = FakeArr({3: episode_records(450)})
        self.db.set_poller_state("sonarr_last_id", "0")
        with patch.object(poller, "api_get", fake), \
                patch.object(Database, "_set_state", side_effect=sqlite3.OperationalError("locked")):
            with self.assertRaises(sqlite3.OperationalError):
                poller.poll_sonarr(self.db)
        self.assertEqual(queue_rows(self.db), {})
        self.assertEqual(self.db.get_poller_state("sonarr_last_id"), "0")
        self.assertIsNone(self.db.get_poller_state("sonarr_overflow_at"))

    def test_t9_mid_pagination_failure_enqueues_nothing_but_still_summarizes(self):
        fake = FakeArr({3: episode_records(130)})
        fake.fail_pages = {2}
        self.db.set_poller_state("sonarr_last_id", "10")
        lines = self.poll("sonarr", fake, logs="INFO")
        self.assertEqual(queue_rows(self.db), {})
        self.assertEqual(self.db.get_poller_state("sonarr_last_id"), "10")
        self.assertTrue(any("[sonarr] eventType=3 history fetch failed on page 2; cursor "
                            "unchanged, will retry" in m for m in lines), lines)
        # R7: ALWAYS one summary, now with the outcome and the committed cursor.
        summaries = self.summary(lines, "sonarr")
        self.assertEqual(len(summaries), 1, lines)
        self.assertIn("outcome=fetch_failed", summaries[0])
        self.assertIn("cursor[3]=10→10", summaries[0])

    def test_one_type_failing_does_not_block_the_other_types_commit(self):
        fake = FakeArr({3: episode_records(130), 6: [rec(400, "/tv/renamed.mkv", key="path", event_type=6)]})
        fake.fail_pages = {2}
        self.db.set_poller_state("sonarr_last_id", "10")
        lines = self.poll("sonarr", fake, logs="INFO")
        rows = queue_rows(self.db)
        self.assertEqual(list(rows), ["/tv/renamed.mkv"])
        self.assertEqual(self.db.get_poller_state("sonarr_last_id"), "10")
        self.assertEqual(self.db.get_poller_state("sonarr_renamed_last_id"), "400")
        self.assertIn("outcome=fetch_failed", self.summary(lines, "sonarr")[0])

    def test_t9b_wrong_shape_counts_as_a_failed_page(self):
        self.db.set_poller_state("sonarr_last_id", "1")
        lines = self.poll("sonarr", lambda url, key: {"records": "not-a-list"}, logs="INFO")
        self.assertTrue(any("history fetch failed on page 1" in m for m in lines))
        self.assertEqual(self.db.get_poller_state("sonarr_last_id"), "1")
        self.assertEqual(len(self.summary(lines, "sonarr")), 1)

    def test_summary_is_emitted_when_nothing_is_new(self):
        fake = FakeArr({3: episode_records(5)})
        self.db.set_poller_state("radarr_last_id", "5")
        lines = self.poll("radarr", fake, logs="INFO")
        s = self.summary(lines, "radarr")[0]
        self.assertIn("cursor[3]=5→5", s)
        self.assertIn("events=0 queued=0", s)
        self.assertEqual(queue_rows(self.db), {})

    def test_summary_is_emitted_for_unconfigured_services(self):
        write_config(sonarr_api_key="")
        lines = self.poll("sonarr", None, logs="INFO")
        s = self.summary(lines, "sonarr")
        self.assertEqual(len(s), 1)
        self.assertIn("outcome=unconfigured", s[0])

    def test_summary_is_emitted_on_a_database_error(self):
        fake = FakeArr({3: episode_records(5)})
        with patch.object(Database, "enqueue_scans_and_advance",
                          side_effect=sqlite3.OperationalError("database is locked")):
            with patch.object(poller, "api_get", fake), \
                    self.assertLogs(poller.log, level="INFO") as ctx, \
                    self.assertRaises(sqlite3.OperationalError):
                poller.poll_sonarr(self.db)
        s = self.summary(ctx.output, "sonarr")
        self.assertEqual(len(s), 1)
        self.assertIn("outcome=db_error", s[0])

    def test_config_keys_clamp(self):
        write_config(max_concurrent_scans=99, poll_max_pages=0)
        cfg = config_module.Config()
        self.assertEqual((cfg.MAX_CONCURRENT_SCANS, cfg.POLL_MAX_PAGES), (8, 1))
        write_config(max_concurrent_scans="abc", poll_max_pages=1000)
        cfg = config_module.Config()
        self.assertEqual((cfg.MAX_CONCURRENT_SCANS, cfg.POLL_MAX_PAGES), (2, 200))
        # Defaults untouched by v1.0.12.
        self.assertEqual(cfg.ZONE_AUTO_APPROVE, config_module._DEFAULTS["zone_auto_approve"])
        self.assertEqual(config_module.Config().version(), "1.0.12")


# ── T10: dispatcher ──────────────────────────────────────────────────
class FakeProc:
    def __init__(self, rc, pid):
        self._rc, self.pid = rc, pid
        self.killed = False

    def poll(self):
        return self._rc

    def kill(self):
        self.killed = True
        self._rc = -9

    def wait(self, timeout=None):
        return self._rc


def item(path, hid=1, reason="imported", source="sonarr"):
    return {"path": path, "source": source, "reason": reason, "history_id": hid}


class DispatcherTests(unittest.TestCase):

    def setUp(self):
        os.environ["BASE_DIR"] = _BASE
        poller._running.clear()
        poller._others.clear()
        # A previous test's shutdown_dispatcher() closed admission for the
        # process (production never re-opens: the process is exiting).
        poller.open_admission()
        for suffix in ("", "-wal", "-shm", "-journal"):
            try:
                os.unlink(config_module.Config().DB_FILE + suffix)
            except FileNotFoundError:
                pass
        self.db = Database(config_module.Config().DB_FILE)
        self.cfg = SimpleNamespace(MAX_CONCURRENT_SCANS=2, VCSI_TIMEOUT_SECONDS=300,
                                   LOG_FILE=os.path.join(_BASE, "dispatch.log"),
                                   WATCH_FOLDERS=[WATCH])
        self.clock = _Clock()
        self.popens = []
        self.rc = None          # None = still running

    def tearDown(self):
        poller._running.clear()
        poller._others.clear()

    def popen(self, cmd, **kw):
        p = FakeProc(self.rc, pid=1000 + len(self.popens))
        p.cmd = cmd
        p.kw = kw
        self.popens.append(p)
        return p

    def dispatch(self, db=None, cfg=None):
        with patch.object(poller.subprocess, "Popen", self.popen):
            poller.dispatch_queue(db or self.db, cfg or self.cfg)

    def enqueue(self, *paths, attempts=0, source="sonarr"):
        items = [item(p, source=source) for p in paths]
        self.db.enqueue_scans_and_advance(items, "sonarr_last_id", "1")
        for p in paths:
            for _ in range(attempts):
                self.db._con.execute(
                    "UPDATE scan_queue SET attempts = attempts + 1 WHERE path = ?", (p,))
        self.db._con.commit()

    def depth(self):
        return self.db.scan_queue_depth()

    def test_only_max_concurrent_children_start_in_their_own_process_group(self):
        self.enqueue(*(TV.format(i) for i in range(1, 6)))
        with self.assertLogs(poller.log, level="INFO") as ctx:
            self.dispatch()
        self.assertEqual(len(self.popens), 2)
        self.assertEqual(self.depth(), 5, "rows stay queued until the child finishes")
        self.assertTrue(any("[queue] start pid=1000 attempt=1 path=" + TV.format(1) in m
                            for m in ctx.output), ctx.output)
        cmd = self.popens[0].cmd
        self.assertEqual(cmd[2:], ["--file", TV.format(1), "--source", "sonarr", "--force"])
        self.assertEqual(cmd[1], poller.SCANNER)
        # Each child is a session of its own so its whole tree can be signalled.
        self.assertTrue(self.popens[0].kw.get("start_new_session"))
        # A running path is never started twice, even on the next pass.
        self.dispatch()
        self.assertEqual(len(self.popens), 2)

    def test_rc0_and_rc4_delete_the_row(self):
        self.enqueue("/tv/a.mkv", "/tv/b.mkv")
        with self.assertLogs(poller.log, level="INFO") as ctx:
            self.dispatch()                      # starts a (attempt 1)
            self.popens[0]._rc = 4
            self.dispatch()                      # reaps a (rc 4), starts b
            self.popens[1]._rc = 0
            self.dispatch()                      # reaps b (rc 0)
        self.assertEqual(self.depth(), 0)
        self.assertTrue(any("[queue] done rc=4 path=/tv/a.mkv" in m for m in ctx.output))
        self.assertTrue(any("[queue] done rc=0 path=/tv/b.mkv" in m for m in ctx.output))
        self.assertEqual(poller._running, {})

    def test_rc3_schedules_a_retry_after_60s(self):
        self.enqueue("/tv/a.mkv")
        with self.clock.patches[0], self.clock.patches[1], \
             self.assertLogs(poller.log, level="WARNING") as ctx:
            self.dispatch()
            self.popens[0]._rc = 3
            self.dispatch()
            row = queue_rows(self.db)["/tv/a.mkv"]
            self.assertEqual(row["attempts"], 1)
            self.assertEqual(row["last_rc"], 3)
            expected = (self.clock.wall[0] + timedelta(seconds=60)).isoformat()
            self.assertEqual(row["next_attempt_at"], expected)
            self.assertTrue(any("SCAN-RETRY rc=3 attempt=1/3 path=/tv/a.mkv" in m
                                for m in ctx.output), ctx.output)
            # Not ready before the backoff elapses …
            self.dispatch()
            self.assertEqual(len(self.popens), 1)
            # … and attempt 2 starts once it has.
            self.clock.advance(61)
            self.dispatch()
            self.assertEqual(len(self.popens), 2)
            self.assertEqual(poller._running["/tv/a.mkv"].attempt, 2)

    def test_rc_minus_9_three_times_is_a_scan_miss(self):
        self.enqueue("/tv/a.mkv")
        self.rc = -9
        with self.clock.patches[0], self.clock.patches[1], \
             self.assertLogs(poller.log, level="INFO") as ctx:
            for delay in (61, 121):
                self.dispatch()                  # start attempt N
                self.dispatch()                  # reap rc=-9 → retry
                self.clock.advance(delay)
            self.dispatch()                      # start attempt 3
            self.dispatch()                      # reap → SCAN-MISS
        self.assertEqual(len(self.popens), 3)
        self.assertEqual(self.depth(), 0)
        errs = self.db._con.execute(
            "SELECT message FROM errors WHERE path = '/tv/a.mkv'").fetchall()
        self.assertEqual([e[0] for e in errs],
                         ["poller scan failed after 3 attempts (rc=-9)"])
        miss = [m for m in ctx.output if "SCAN-MISS rc=-9 path=/tv/a.mkv" in m]
        self.assertEqual(len(miss), 1)
        # No files row exists for a never-scanned path: say so, don't promise a UI requeue.
        self.assertIn("no files row exists for it, so run a full scan", miss[0])

    def test_scan_miss_points_to_the_ui_when_a_files_row_exists(self):
        self.db.upsert_file("/tv/a.mkv", "a.mkv", 1, 1.0, status="ok", review_state="approved")
        self.enqueue("/tv/a.mkv")
        self.rc = -9
        with self.clock.patches[0], self.clock.patches[1], \
                self.assertLogs(poller.log, level="INFO") as ctx:
            for _ in range(3):
                self.dispatch()                  # start attempt N
                self.dispatch()                  # reap rc=-9
                self.clock.advance(241)
        miss = [m for m in ctx.output if "SCAN-MISS" in m]
        self.assertEqual(len(miss), 1, ctx.output)
        self.assertIn("requeue it from the UI or run a full scan", miss[0])

    def test_wall_clock_timeout_kills_the_child_and_retries(self):
        self.enqueue("/tv/a.mkv")
        with self.clock.patches[0], self.clock.patches[1], \
             self.assertLogs(poller.log, level="WARNING") as ctx:
            self.dispatch()
            self.clock.advance(poller.scan_timeout_seconds(self.cfg) + 1)
            self.dispatch()
        self.assertTrue(self.popens[0].killed)
        row = queue_rows(self.db)["/tv/a.mkv"]
        self.assertEqual((row["attempts"], row["last_rc"]), (1, -9))
        self.assertTrue(any("SCAN-RETRY rc=-9 attempt=1/3 path=/tv/a.mkv" in m
                            for m in ctx.output))
        self.assertEqual(poller.scan_timeout_seconds(self.cfg), 1500)

    def test_slot_stays_reserved_until_the_killed_child_has_really_exited(self):
        self.enqueue("/tv/a.mkv", "/tv/b.mkv")
        self.cfg = SimpleNamespace(**{**vars(self.cfg), "MAX_CONCURRENT_SCANS": 1})
        stuck = SimpleNamespace(pid=4321, killed=False)

        def wait(timeout=None):
            return None                          # D state: has not exited yet

        stuck.wait = wait
        stuck.poll = lambda: None
        stuck.kill = lambda: setattr(stuck, "killed", True)
        with self.clock.patches[0], self.clock.patches[1], \
                patch.object(poller.subprocess, "Popen", lambda *a, **k: stuck), \
                self.assertLogs(poller.log, level="WARNING") as ctx:
            poller.dispatch_queue(self.db, self.cfg)     # starts a
            self.clock.advance(poller.scan_timeout_seconds(self.cfg) + 1)
            poller.dispatch_queue(self.db, self.cfg)     # kill requested, not reaped
        self.assertTrue(stuck.killed)
        self.assertTrue(any("killing its process group" in m for m in ctx.output), ctx.output)
        self.assertIn("/tv/a.mkv", poller._running, "slot reserved")
        self.assertEqual(self.depth(), 2, "no outcome applied yet")
        # Once it is gone the outcome is applied and the slot freed.
        stuck.poll = lambda: -9
        self.dispatch()
        self.assertNotIn("/tv/a.mkv", poller._running)
        self.assertEqual(queue_rows(self.db)["/tv/a.mkv"]["last_rc"], -9)

    # ── generations (round-1 fix 3) ───────────────────────────────────
    def test_rename_during_worker_cannot_be_acknowledged_by_the_old_worker(self):
        p = "/tv/same.mkv"
        self.enqueue(p)                                       # generation 1
        self.dispatch()                                       # child starts for gen 1
        self.assertEqual(queue_rows(self.db)[p]["generation"], 1)
        # A newer event for the same path arrives while the child runs.
        self.db.enqueue_scans_and_advance([item(p, 3, reason="renamed")], {"sonarr_last_id": "3"})
        row = queue_rows(self.db)[p]
        self.assertEqual((row["generation"], row["history_id"], row["reason"]), (2, 3, "renamed"))
        self.popens[0]._rc = 0                                 # old worker finishes
        with self.assertLogs(poller.log, level="INFO") as ctx:
            self.dispatch()
        self.assertEqual(queue_rows(self.db)[p]["history_id"], 3, "newer work survives")
        self.assertEqual(self.db.get_poller_state("sonarr_last_id"), "3")
        self.assertTrue(any("newer event for this path is queued" in m for m in ctx.output))
        # The newer generation was dispatched in the same pass, as its own child.
        self.assertEqual(len(self.popens), 2)
        self.assertEqual(poller._running[p].generation, 2)
        self.popens[1]._rc = 0
        self.dispatch()
        self.assertEqual(self.depth(), 0)
        self.assertEqual(poller._running, {})

    def test_retry_and_miss_of_a_superseded_generation_do_not_touch_the_new_row(self):
        p = "/tv/same.mkv"
        self.enqueue(p, attempts=2)                             # gen 1, next is attempt 3
        self.dispatch()
        self.db.enqueue_scans_and_advance([item(p, 9, reason="renamed")], {"sonarr_last_id": "9"})
        self.popens[0]._rc = -9
        with self.clock.patches[0], self.clock.patches[1], \
                self.assertLogs(poller.log, level="INFO") as ctx:
            self.dispatch()
        row = queue_rows(self.db)[p]
        self.assertEqual((row["generation"], row["attempts"], row["last_rc"]), (2, 0, None))
        self.assertFalse([m for m in ctx.output if "SCAN-RETRY" in m or "SCAN-MISS" in m], ctx.output)
        self.assertEqual(self.db._con.execute("SELECT COUNT(*) FROM errors").fetchone()[0], 0)

    def test_fresh_upsert_resets_attempts_backoff_last_rc_and_enqueued_at(self):
        p = "/tv/same.mkv"
        self.enqueue(p)
        self.db._con.execute(
            "UPDATE scan_queue SET attempts = 2, next_attempt_at = '2999-01-01T00:00:00+00:00', "
            "last_rc = 3, enqueued_at = '2020-01-01T00:00:00+00:00' WHERE path = ?", (p,))
        self.db._con.commit()
        self.db.enqueue_scans_and_advance([item(p, 5)], {"sonarr_last_id": "5"})
        row = queue_rows(self.db)[p]
        self.assertEqual((row["attempts"], row["next_attempt_at"], row["last_rc"]), (0, None, None))
        self.assertEqual(row["generation"], 2)
        self.assertGreater(row["enqueued_at"], "2026")

    def test_two_handle_restore_old_completion_never_deletes_the_new_databases_row(self):
        # A restore PUBLISHES a different database file at the same path
        # (new inode) with a fresh queue holding the same path at generation
        # 1 — colliding with the old job on (path, generation). The inode is
        # what tells a restore from a mere reopen, so the old worker is
        # discarded and the new row survives.
        p = "/tv/same.mkv"
        self.cfg = SimpleNamespace(**{**vars(self.cfg), "DB_FILE": config_module.Config().DB_FILE})
        self.enqueue(p)                                       # gen 1 on self.db
        self.dispatch()                                       # child starts on the OLD handle
        self.assertEqual(queue_rows(self.db)[p]["generation"], 1)
        self.assertEqual(poller._running[p].inode, os.stat(self.cfg.DB_FILE).st_ino)
        # A restore publishes a different database file with a fresh queue
        # holding the same path at generation 1 (colliding with the old job).
        other_path = self.cfg.DB_FILE + ".restored"
        for suffix in ("", "-wal", "-shm"):
            try:
                os.unlink(other_path + suffix)
            except FileNotFoundError:
                pass
        new_db = Database(other_path)
        new_db.enqueue_scans_and_advance([item(p, 3)], {"sonarr_last_id": "3"})
        new_db._con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        new_db.close()
        # Like the real publication: the live file's WAL is flushed before
        # it is replaced, so no stale sidecar is replayed onto the new one.
        self.db._con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        os.replace(other_path, self.cfg.DB_FILE)              # published: new inode
        restored = Database(self.cfg.DB_FILE)                 # the poller's reopened handle
        self.popens[0]._rc = 0                                 # old worker finishes
        with self.assertLogs(poller.log, level="INFO") as ctx:
            self.dispatch(db=restored)
        self.assertEqual(restored.scan_queue_depth(), 1, "new DB's row must survive")
        self.assertEqual(restored.get_poller_state("sonarr_last_id"), "3")
        self.assertTrue(any("database was replaced" in m for m in ctx.output), ctx.output)
        # The restored database's row is then dispatched afresh on its own handle.
        self.assertEqual(len(self.popens), 2)
        self.assertIs(poller._running[p].db, restored)
        self.popens[1]._rc = 0
        self.dispatch(db=restored)
        self.assertEqual(restored.scan_queue_depth(), 0)
        poller._running.clear()
        restored.close()

    def test_same_inode_reopen_keeps_the_running_job_and_its_work(self):
        # Round-2 probe: the poller reopens the SAME database file after a
        # database error. That is not a restore: the running child is kept,
        # not killed and re-launched, and its completion applies to the
        # still-queued row.
        p = "/tv/same.mkv"
        self.cfg = SimpleNamespace(**{**vars(self.cfg), "DB_FILE": config_module.Config().DB_FILE})
        self.enqueue(p)
        self.dispatch()                                       # started on the first handle
        inode = os.stat(self.cfg.DB_FILE).st_ino
        self.db._con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        self.db.close()
        reopened = Database(self.cfg.DB_FILE)                 # same file, same inode
        self.assertEqual(os.stat(self.cfg.DB_FILE).st_ino, inode)
        with self.assertLogs(poller.log, level="INFO") as ctx:
            self.dispatch(db=reopened)                        # child still running
        self.assertEqual(len(self.popens), 1, "no second child for the same work")
        self.assertIs(poller._running[p].db, reopened)
        self.assertTrue(any("database handle reopened; continuing" in m for m in ctx.output))
        self.assertEqual(reopened.scan_queue_depth(), 1)
        self.popens[0]._rc = 0
        self.dispatch(db=reopened)
        self.assertEqual(reopened.scan_queue_depth(), 0, "its outcome applied once")
        self.assertEqual(poller._running, {})
        poller._running.clear()
        reopened.close()

    def test_superseded_generation_after_a_reopen_discards_the_old_job(self):
        # Same inode, but a newer event re-enqueued the path while the
        # handle was closed: the old job's generation is gone from the
        # queue → discard it; the newer row is dispatched.
        p = "/tv/same.mkv"
        self.cfg = SimpleNamespace(**{**vars(self.cfg), "DB_FILE": config_module.Config().DB_FILE})
        self.enqueue(p)
        self.dispatch()
        self.db._con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        self.db.close()
        reopened = Database(self.cfg.DB_FILE)
        reopened.enqueue_scans_and_advance([item(p, 5)], {"sonarr_last_id": "5"})
        self.assertEqual(queue_rows(reopened)[p]["generation"], 2)
        self.popens[0]._rc = 0
        with self.assertLogs(poller.log, level="INFO") as ctx:
            self.dispatch(db=reopened)
        self.assertTrue(any("database was replaced" in m for m in ctx.output), ctx.output)
        self.assertEqual(reopened.scan_queue_depth(), 1, "the newer generation survives")
        self.assertEqual(poller._running[p].generation, 2)
        self.assertEqual(len(self.popens), 2)
        poller._running.clear()
        reopened.close()

    def test_deferred_child_rc6_reschedules_without_counting_an_attempt(self):
        # Round-2 fix 4: a scanner that found a restore in progress exits 6.
        self.enqueue("/tv/a.mkv")
        with self.clock.patches[0], self.clock.patches[1], \
                self.assertLogs(poller.log, level="INFO") as ctx:
            self.dispatch()
            self.popens[0]._rc = poller.EXIT_DEFERRED
            self.dispatch()
        row = queue_rows(self.db)["/tv/a.mkv"]
        self.assertEqual(row["attempts"], 0)
        self.assertEqual(row["next_attempt_at"], (self.clock.wall[0] + timedelta(seconds=30)).isoformat())
        self.assertTrue(any("deferred rc=6 (database restore in progress)" in m for m in ctx.output))

    def test_launches_are_paused_while_a_restore_is_in_progress(self):
        # Round-4 fix 2: the admission barrier is what pauses launches — a
        # restore holds the EXCLUSIVE claim of the admission lock, the
        # dispatcher needs the SHARED one for its writes and launches. The
        # restore_in_progress marker is advisory and no longer gates.
        self.enqueue("/tv/a.mkv")
        self.db.set_restore_in_progress()                  # advisory: ignored
        with self.assertLogs(poller.log, level="INFO") as ctx:
            with fileops.admission_exclusive(_BASE, 0) as exclusive:
                self.assertTrue(exclusive, "the test holds the exclusive claim")
                self.dispatch()
        self.assertEqual(self.popens, [])
        self.assertTrue(any("launches paused: a database restore holds admission" in m
                            for m in ctx.output), ctx.output)
        self.assertEqual(queue_rows(self.db)["/tv/a.mkv"]["attempts"], 0)
        self.db.clear_restore_in_progress()
        self.dispatch()
        self.assertEqual(len(self.popens), 1)

    def test_stale_restore_marker_does_not_defer_forever(self):
        # A marker left behind by a crashed restore (older than the stale
        # budget) is a relic: scanning resumes.
        self.db.set_restore_in_progress()
        self.assertTrue(self.db.restore_in_progress())
        self.assertFalse(self.db.restore_in_progress(
            now=datetime.now(timezone.utc) + timedelta(seconds=Database.RESTORE_MARKER_STALE_SECONDS + 1)))
        self.db._con.execute("UPDATE state SET value='garbage' WHERE key='restore_in_progress'")
        self.db._con.commit()
        self.assertTrue(self.db.restore_in_progress(), "unparseable: fail closed")

    # ── launch backoff / roots / busy / pause ─────────────────────────
    def test_launch_failure_backs_off_per_item_and_does_not_starve_the_rest(self):
        self.enqueue("/tv/a.mkv", "/tv/b.mkv")
        real_popen = self.popen
        calls = []

        def flaky(cmd, **kw):
            calls.append(cmd)
            if cmd[3] == "/tv/a.mkv":
                raise OSError(errno.EAGAIN, "Resource temporarily unavailable")
            return real_popen(cmd, **kw)

        with self.clock.patches[0], self.clock.patches[1]:
            with patch.object(poller.subprocess, "Popen", flaky), \
                    self.assertLogs(poller.log, level="WARNING") as ctx:
                poller.dispatch_queue(self.db, self.cfg)
                poller.dispatch_queue(self.db, self.cfg)   # a is in backoff: nothing new
            row = queue_rows(self.db)["/tv/a.mkv"]
            self.assertEqual((row["attempts"], row["last_rc"]), (1, -1))
            self.assertEqual(row["next_attempt_at"], (self.clock.wall[0] + timedelta(seconds=60)).isoformat())
            self.assertTrue(any("SCAN-RETRY rc=-1 attempt=1/3 path=/tv/a.mkv" in m for m in ctx.output), ctx.output)
            self.assertEqual(len(self.popens), 1)
            self.assertEqual(self.popens[0].cmd[3], "/tv/b.mkv", "later work still launched")
            self.popens[0]._rc = 0
            self.dispatch()
            # Two more launch failures make it a terminal miss with its own message.
            for _ in range(2):
                self.clock.advance(241)
                with patch.object(poller.subprocess, "Popen", flaky), \
                        self.assertLogs(poller.log, level="ERROR") as ctx2:
                    poller.dispatch_queue(self.db, self.cfg)
        self.assertEqual(self.depth(), 0)
        self.assertTrue(any("SCAN-MISS rc=-1 path=/tv/a.mkv" in m for m in ctx2.output), ctx2.output)
        self.assertEqual(self.db._con.execute(
            "SELECT message FROM errors WHERE path='/tv/a.mkv'").fetchone()[0],
            "poller could not launch the scanner 3 times (rc=-1)")

    def test_queued_path_outside_the_current_roots_is_dropped_not_launched(self):
        self.enqueue("/tv/a.mkv", "/tv/kept.mkv")
        cfg = SimpleNamespace(**{**vars(self.cfg), "WATCH_FOLDERS": ["/elsewhere"]})
        with self.assertLogs(poller.log, level="INFO") as ctx:
            self.dispatch(cfg=cfg)
        self.assertEqual(self.popens, [])
        self.assertEqual(self.depth(), 0)
        self.assertTrue(any("dropping queued scan, no longer inside watch_folders: /tv/a.mkv" in m
                            for m in ctx.output))

    def test_busy_child_is_deferred_without_counting_an_attempt(self):
        self.enqueue("/tv/a.mkv")
        with self.clock.patches[0], self.clock.patches[1], \
                self.assertLogs(poller.log, level="INFO") as ctx:
            self.dispatch()
            self.popens[0]._rc = poller.EXIT_BUSY
            self.dispatch()
        row = queue_rows(self.db)["/tv/a.mkv"]
        self.assertEqual(row["attempts"], 0)
        self.assertEqual(row["next_attempt_at"], (self.clock.wall[0] + timedelta(seconds=30)).isoformat())
        self.assertTrue(any("busy rc=5" in m for m in ctx.output))

    def test_launches_are_paused_while_a_restore_is_pending(self):
        self.enqueue("/tv/a.mkv")
        self.db.set_poller_state("poller_pause_until",
                                 (datetime.now(timezone.utc) + timedelta(seconds=60)).isoformat())
        with self.assertLogs(poller.log, level="INFO") as ctx:
            self.dispatch()
        self.assertEqual(self.popens, [])
        self.assertTrue(any("launches paused" in m for m in ctx.output))
        # Round-5b fix 2: the line names the advisory hint, not a pending restore.
        self.assertTrue(any("launches paused by the poller_pause_until hint" in m
                            and "not this hint, is what defers scans" in m for m in ctx.output), ctx.output)
        self.assertFalse(any("a database restore is pending" in m for m in ctx.output))
        self.db.set_poller_state("poller_pause_until",
                                 (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat())
        self.dispatch()
        self.assertEqual(len(self.popens), 1)

    def test_shutdown_kills_and_reaps_every_child(self):
        self.enqueue("/tv/a.mkv")
        self.dispatch()
        self.assertEqual(len(poller._running), 1)
        with self.assertLogs(poller.log, level="INFO") as ctx:
            poller.shutdown_dispatcher()
        self.assertEqual(poller._running, {})
        self.assertTrue(any("[queue] shutdown: stopped scanner for /tv/a.mkv" in m for m in ctx.output))

    def test_real_process_group_is_killed_including_descendants(self):
        # A real child that spawns a sleeping descendant: a timeout must
        # take down the whole group, not just the parent (review: the
        # grandchild survived proc.kill()).
        helper_dir = tempfile.mkdtemp(prefix="safescanarr-v1012-grp-")
        helper = os.path.join(helper_dir, "fake_scanner.py")
        pidfile = os.path.join(helper_dir, "pid.txt")
        Path(helper).write_text(
            "import subprocess, sys, time\n"
            "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
            f"open({pidfile!r}, 'w').write(str(p.pid))\n"
            "time.sleep(60)\n")
        self.enqueue("/tv/a.mkv")
        child = None
        try:
            # Real Popen here (no FakeProc): the child is a real process group.
            with patch.object(poller, "SCANNER", helper), \
                    patch.object(poller, "scan_timeout_seconds", return_value=0):
                poller.dispatch_queue(self.db, self.cfg)
                job = poller._running["/tv/a.mkv"]
                for _ in range(250):
                    if os.path.exists(pidfile) and os.path.getsize(pidfile):
                        break
                    time.sleep(0.02)
                child = int(Path(pidfile).read_text())
                self.assertIsNone(job.proc.poll(), "child still running before the timeout")
                time.sleep(0.05)
                poller.dispatch_queue(self.db, self.cfg)   # timeout → killpg → reap
            self.assertEqual(job.proc.returncode, -signal.SIGKILL)
            self.assertFalse(os.path.exists(f"/proc/{job.proc.pid}"), "parent reaped")
            row = queue_rows(self.db)["/tv/a.mkv"]
            self.assertEqual(row["last_rc"], -9)
            # The descendant was in the child's process group: it is gone too
            # (or a zombie waiting for init — never sleeping).
            deadline = time.time() + 3
            state = "S"
            while time.time() < deadline:
                try:
                    state = Path(f"/proc/{child}/stat").read_text().rsplit(")", 1)[1].split()[0]
                except OSError:
                    state = "gone"
                    break
                if state not in ("S", "R"):
                    break
                time.sleep(0.05)
            self.assertNotIn(state, ("S", "R"), f"descendant {child} still alive (state {state})")
        finally:
            poller.shutdown_dispatcher()
            if child is not None:
                try:
                    os.kill(child, signal.SIGKILL)
                except (ProcessLookupError, OSError):
                    pass
            shutil.rmtree(helper_dir, ignore_errors=True)


# ── T11-T12: scanner --force / exit codes / verdict policy ───────────
class ScannerForceTests(unittest.TestCase):

    def setUp(self):
        os.environ["BASE_DIR"] = _BASE
        self.base = tempfile.mkdtemp(prefix="safescanarr-v1012-scan-")
        self.watch = Path(self.base) / "watch"
        self.watch.mkdir()
        video = self.watch / "clip.mp4"
        video.write_bytes(b"MOVIEFILE" + os.urandom(128))
        self.video = video
        st = video.stat()
        write_config(watch_folders=[str(self.watch)],
                     quarantine_dir=os.path.join(self.base, "q"),
                     zone_auto_approve=0.4, zone_quarantine=0.5, zone_auto_reject=0.9)
        # scanner.main() opens Config().DB_FILE (under BASE_DIR), so the test
        # DB must be that file.
        self.db_path = config_module.Config().DB_FILE
        for suffix in ("", "-wal", "-shm", "-journal"):
            try:
                os.unlink(self.db_path + suffix)
            except FileNotFoundError:
                pass
        self.db = Database(self.db_path)
        # An approved row whose fingerprint matches the file on disk.
        self.db.upsert_file(str(video.resolve()), video.name, st.st_size, st.st_mtime,
                            status="ok", review_state="approved")
        self.gen_calls = []
        self.states = []
        real_set_state = self.db.set_review_state
        self.db.set_review_state = lambda path, state, *a, **k: (
            self.states.append(state), real_set_state(path, state, *a, **k))[1]

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def stubs(self, score=0.0):
        return [
            patch.object(scanner, "generate_vcs",
                         lambda *a, **k: self.gen_calls.append(1) or True),
            patch.object(scanner, "analyse_video_file",
                         lambda *a, **k: {"flagged": score >= 0.5, "labels": [],
                                          "max_conf": score, "error": None}),
            patch.object(scanner, "_send_webhook", lambda *a, **k: None),
        ]

    def row(self):
        return self.db.get_file(str(self.video.resolve()))

    def test_t11_forced_reprocess_ignores_the_fingerprint_shortcut(self):
        with self.stubs()[0], self.stubs()[1], self.stubs()[2], \
             self.assertLogs(scanner.log, level="INFO") as ctx:
            status = scanner.process_one(self.video, self.db, "sonarr", force=True)
        self.assertEqual(status, "processed")
        self.assertEqual(len(self.gen_calls), 1)
        # No pre-scan 'pending' write: the previous verdict stays until the
        # new result is committed (a worker dying mid-scan leaves it intact).
        self.assertEqual(self.states, [])
        row = self.row()
        self.assertEqual(row["review_state"], "approved")
        self.assertTrue(any("[sonarr] FORCED re-process (arr event): " in m for m in ctx.output))

    def test_replayed_event_after_operator_approval_does_not_override_the_verdict(self):
        st = self.video.stat()
        self.db.upsert_file(str(self.video.resolve()), self.video.name, st.st_size, st.st_mtime,
                            status="ok", review_state="approved", state_source="user")
        with self.stubs(score=0.7)[0], self.stubs(score=0.7)[1], self.stubs(score=0.7)[2], \
                self.assertLogs(scanner.log, level="INFO") as ctx:
            status = scanner.process_one(self.video, self.db, "sonarr", force=True)
        self.assertEqual(status, "skipped")
        self.assertEqual(self.gen_calls, [], "nothing re-analysed")
        row = self.row()
        self.assertEqual((row["review_state"], row["state_source"]), ("approved", "user"))
        self.assertIsNone(row["quarantine_path"])
        self.assertTrue(self.video.exists(), "same bytes as the verdict: never moved")
        self.assertFalse((Path(self.base) / "q").exists() and list((Path(self.base) / "q").iterdir()))
        self.assertTrue(any("UNCHANGED since operator verdict (state=approved, no verdict hash on "
                            "record: size/mtime heuristic)" in m for m in ctx.output), ctx.output)

    # ── round-2 fix 2: verdicts are bound to the analyzed bytes ─────────
    def _approved_with_hash(self, content=b"MOVIEFILE" + b"x" * 8):
        """Rewrite the file, record a row with its scan_hash and give it a
        user verdict (verdict_hash = that scan_hash), as the real flow does."""
        self.video.write_bytes(content)
        st = self.video.stat()
        h = scanner.partial_content_hash(self.video)
        self.db.upsert_file(str(self.video.resolve()), self.video.name, st.st_size, st.st_mtime,
                            status="ok", review_state="pending", scan_hash=h)
        self.assertTrue(self.db.set_review_state(str(self.video.resolve()), "approved", source="user"))
        return h

    def test_same_size_same_mtime_replacement_is_detected_by_the_verdict_hash(self):
        # Round-2 probe: different bytes, equal size, mtime restored → the
        # size/mtime rule skipped it with ZERO analysis, leaving the
        # replacement 'approved'. The verdict hash sees new media.
        h = self._approved_with_hash()
        row = self.row()
        self.assertEqual((row["verdict_hash"], row["scan_hash"]), (h, h))
        st = self.video.stat()
        replaced = bytearray(self.video.read_bytes()); replaced[0] ^= 0xFF
        self.video.write_bytes(bytes(replaced))
        os.utime(self.video, ns=(st.st_atime_ns, st.st_mtime_ns))
        self.assertEqual((self.video.stat().st_size, self.video.stat().st_mtime),
                         (st.st_size, st.st_mtime), "size/mtime shortcut would skip this")
        self.assertNotEqual(scanner.partial_content_hash(self.video), h)
        with self.stubs(score=0.7)[0], self.stubs(score=0.7)[1], self.stubs(score=0.7)[2], \
                self.assertLogs(scanner.log, level="INFO") as ctx:
            status = scanner.process_one(self.video, self.db, "sonarr", force=True)
        self.assertEqual(status, "processed")
        self.assertEqual(len(self.gen_calls), 1, "analysed as new media")
        self.assertTrue(any("FORCED re-process (arr event)" in m for m in ctx.output), ctx.output)
        row = self.row()
        self.assertEqual((row["review_state"], row["state_source"]), ("quarantined", "auto"))
        self.assertFalse(self.video.exists(), "the replacement was quarantined")

    def test_identical_bytes_skip_the_replayed_event_with_the_hash_on_record(self):
        h = self._approved_with_hash()
        before = self.row()
        with self.stubs(score=0.7)[0], self.stubs(score=0.7)[1], self.stubs(score=0.7)[2], \
                self.assertLogs(scanner.log, level="INFO") as ctx:
            status = scanner.process_one(self.video, self.db, "sonarr", force=True)
        self.assertEqual(status, "skipped")
        self.assertEqual(self.gen_calls, [], "nothing re-analysed")
        self.assertTrue(any("UNCHANGED since operator verdict (state=approved, content hash)" in m
                            for m in ctx.output), ctx.output)
        after = self.row()
        self.assertEqual((after["review_state"], after["state_source"]), ("approved", "user"))
        self.assertEqual((after["revision"], after["verdict_hash"]), (before["revision"], h))
        self.assertTrue(self.video.exists())

    def test_verdict_hash_is_the_rows_scan_hash_not_the_files_current_bytes(self):
        # Round-2 probe: approving a pending row AFTER the source was replaced
        # endorsed the replacement. The verdict is bound to the row's
        # scan_hash (what was analysed), never to the file's current bytes,
        # so the next arr event treats the replacement as new media.
        h = self._approved_with_hash()
        time.sleep(0.01)
        self.video.write_bytes(b"REPLACED" + os.urandom(64))          # nobody analysed this
        self.assertTrue(self.db.set_review_state(str(self.video.resolve()), "approved", source="user"))
        row = self.row()
        self.assertEqual(row["verdict_hash"], h, "bound to the analysed bytes")
        self.assertNotEqual(row["verdict_hash"], scanner.partial_content_hash(self.video))
        with self.stubs(score=0.7)[0], self.stubs(score=0.7)[1], self.stubs(score=0.7)[2], \
                self.assertLogs(scanner.log, level="INFO"):
            status = scanner.process_one(self.video, self.db, "sonarr", force=True)
        self.assertEqual(status, "processed")
        self.assertEqual(self.row()["review_state"], "quarantined")

    def test_operator_action_during_the_scan_is_never_overridden(self):
        # Round-2 probe: approval through another connection WHILE the
        # analysis ran (HTTP 200), then the worker moved the file and
        # committed quarantined/auto. The revision captured at scan start
        # no longer matches → the automatic result is discarded, the
        # operator's state stays, nothing is moved.
        h = self._approved_with_hash()
        self.db.upsert_file(str(self.video.resolve()), self.video.name, self.video.stat().st_size,
                            self.video.stat().st_mtime, status="ok", review_state="pending",
                            scan_hash=h)
        peer = Database(self.db_path)
        approved = []

        def analysis(*a, **k):
            approved.append(peer.set_review_state(str(self.video.resolve()), "approved", source="user"))
            return {"max_conf": 0.7, "labels": []}

        with patch.object(scanner, "generate_vcs", lambda *a, **k: True), \
                patch.object(scanner, "analyse_video_file", analysis), \
                patch.object(scanner, "_send_webhook"), \
                self.assertLogs(scanner.log, level="INFO") as ctx:
            status = scanner.process_one(self.video, self.db, "sonarr", force=True)
        peer.close()
        self.assertEqual(status, "skipped")
        self.assertEqual(approved, [True])
        row = self.row()
        self.assertEqual((row["review_state"], row["state_source"]), ("approved", "user"))
        self.assertEqual(row["verdict_hash"], h)
        self.assertTrue(self.video.exists(), "approved meanwhile: never moved")
        self.assertFalse((Path(self.base) / "q").exists() and list((Path(self.base) / "q").iterdir()))
        self.assertTrue(any("operator acted on" in m and "scan result discarded" in m
                            for m in ctx.output), ctx.output)

    def test_operator_action_during_the_scan_also_discards_an_error_result(self):
        # A failed analysis after an operator action must not reset the row
        # to error/pending either: the operator's verdict survives.
        h = self._approved_with_hash()
        self.db.upsert_file(str(self.video.resolve()), self.video.name, self.video.stat().st_size,
                            self.video.stat().st_mtime, status="ok", review_state="pending",
                            scan_hash=h)

        def analysis(*a, **k):
            self.db.set_review_state(str(self.video.resolve()), "approved", source="user")
            return {"flagged": False, "labels": [], "max_conf": 0.0, "error": "boom"}

        with patch.object(scanner, "generate_vcs", lambda *a, **k: True), \
                patch.object(scanner, "analyse_video_file", analysis), \
                self.assertLogs(scanner.log, level="INFO"):
            status = scanner.process_one(self.video, self.db, "sonarr", force=True)
        self.assertEqual(status, "skipped")
        row = self.row()
        self.assertEqual((row["review_state"], row["status"]), ("approved", "ok"))

    def test_file_replaced_during_analysis_is_never_moved(self):
        # Round-2 probe: the media was replaced DURING analysis and the
        # worker moved the replacement with the earlier size in the row.
        # The fingerprint is re-verified right before the action.
        self.video.write_bytes(b"ORIGINAL" + os.urandom(64))
        st = self.video.stat()
        self.db.upsert_file(str(self.video.resolve()), self.video.name, st.st_size, st.st_mtime,
                            status="ok", review_state="pending", scan_hash=scanner.partial_content_hash(self.video))
        replacement = b"NOT SCANNED" + os.urandom(300)

        def analysis(*a, **k):
            self.video.write_bytes(replacement)
            return {"max_conf": 0.7, "labels": []}

        with patch.object(scanner, "generate_vcs", lambda *a, **k: True), \
                patch.object(scanner, "analyse_video_file", analysis), \
                patch.object(scanner, "_send_webhook"), \
                self.assertLogs(scanner.log, level="ERROR") as ctx:
            status = scanner.process_one(self.video, self.db, "sonarr", force=True)
        self.assertEqual(status, "error")
        self.assertEqual(self.video.read_bytes(), replacement, "the replacement is left alone")
        self.assertFalse((Path(self.base) / "q").exists() and list((Path(self.base) / "q").iterdir()))
        row = self.row()
        self.assertEqual((row["status"], row["review_state"]), ("error", "pending"))
        self.assertEqual(row["size"], st.st_size, "the row describes what was analysed")
        self.assertTrue(any("changed during analysis; no action taken" in m for m in ctx.output), ctx.output)
        errs = [e[0] for e in self.db._con.execute(
            "SELECT message FROM errors WHERE path = ?", (str(self.video.resolve()),)).fetchall()]
        self.assertIn("file changed during analysis; no action taken", errs)

    def test_scan_defers_at_start_while_a_restore_is_in_progress(self):
        # Round-4 fix 2: a restore holds the EXCLUSIVE admission claim; the
        # scanner cannot get its SHARED claim and defers before touching
        # anything. The marker alone (advisory) defers nothing.
        self.db.set_restore_in_progress()
        with self.stubs()[0], self.stubs()[1], self.stubs()[2], \
                self.assertLogs(scanner.log, level="INFO") as ctx:
            self.assertEqual(scanner.process_one(self.video, self.db, "sonarr", force=True), "processed")
        self.assertEqual(len(self.gen_calls), 1, "an advisory marker defers nothing")
        self.db.clear_restore_in_progress()
        with fileops.admission_exclusive(_BASE, 0) as exclusive:
            self.assertTrue(exclusive)
            with self.stubs()[0], self.stubs()[1], self.stubs()[2], \
                    self.assertLogs(scanner.log, level="INFO") as ctx:
                self.assertEqual(scanner.process_one(self.video, self.db, "sonarr", force=True), "deferred")
            self.assertEqual(self.gen_calls, [1], "no second analysis: deferred at start")
            # --file maps it to exit 6 (the dispatcher defers, no attempt burnt).
            with patch.object(sys, "argv", ["scanner.py", "--file", str(self.video), "--force"]), \
                    self.assertRaises(SystemExit) as cm:
                scanner.main()
            self.assertEqual(cm.exception.code, 6)
        self.assertTrue(any("a database restore holds admission; scan of" in m for m in ctx.output),
                        ctx.output)

    def test_scan_holds_admission_so_a_restore_cannot_start_midway(self):
        # Round-4 fix 2: the scanner holds the SHARED claim for its whole
        # work, so a restore attempting the EXCLUSIVE one during the
        # analysis is refused and the scan's result commits normally.
        h = self._approved_with_hash()
        self.db.upsert_file(str(self.video.resolve()), self.video.name, self.video.stat().st_size,
                            self.video.stat().st_mtime, status="ok", review_state="pending",
                            scan_hash=h)
        attempts = []

        def analysis(*a, **k):
            with fileops.admission_exclusive(_BASE, 0.2) as exclusive:
                attempts.append(exclusive)
            return {"max_conf": 0.7, "labels": []}

        with patch.object(scanner, "generate_vcs", lambda *a, **k: True), \
                patch.object(scanner, "analyse_video_file", analysis), \
                patch.object(scanner, "_send_webhook"), \
                self.assertLogs(scanner.log, level="INFO"):
            status = scanner.process_one(self.video, self.db, "sonarr", force=True)
        self.assertEqual(attempts, [False], "the restore could not take admission mid-analysis")
        self.assertEqual(status, "processed")
        self.assertEqual(self.row()["review_state"], "quarantined")
        # With the scan over, admission is free again.
        with fileops.admission_exclusive(_BASE, 0) as exclusive:
            self.assertTrue(exclusive)

    def test_full_scan_defers_while_a_restore_is_in_progress(self):
        with fileops.admission_exclusive(_BASE, 0) as exclusive:
            self.assertTrue(exclusive)
            with self.stubs()[0], self.stubs()[1], self.stubs()[2], \
                    self.assertLogs(scanner.log, level="INFO"):
                self.assertEqual(scanner.run_scan(self.db), "deferred")
            self.assertIsNone(self.db.get_scan_pid())
            self.assertEqual(self.gen_calls, [])
            with patch.object(sys, "argv", ["scanner.py", "--scan"]), self.assertRaises(SystemExit) as cm:
                scanner.main()
            self.assertEqual(cm.exception.code, 6)
        # Released: the same scan runs.
        with self.stubs()[0], self.stubs()[1], self.stubs()[2], \
                self.assertLogs(scanner.log, level="INFO"):
            self.assertIsNone(scanner.run_scan(self.db))

    def test_rename_carries_the_operator_verdict_to_identical_bytes_at_a_new_path(self):
        # Round-2 probe: approved at the old path, renamed on disk with
        # identical bytes, the new path had no row and was quarantined as
        # new media. A MISSING row with the exact fingerprint (size+mtime+
        # scan_hash) and a user verdict now hands its verdict over.
        h = self._approved_with_hash()
        vcs = Path(config_module.Config().OUTPUT_DIR); vcs.mkdir(parents=True, exist_ok=True)
        old_sheet = vcs / scanner.sheet_filename(str(self.video.resolve()))
        old_sheet.write_bytes(b"jpg")
        old_path = str(self.video.resolve())
        st = self.video.stat()
        target = self.watch / "renamed.mkv"
        self.video.rename(target)
        self.db._con.execute(
            "UPDATE files SET status='missing', missing_since=?, revision=revision+1 WHERE path=?",
            ((datetime.now(timezone.utc) - timedelta(days=1)).isoformat(), old_path))
        self.db._con.commit()
        self.assertEqual(self.video.exists(), False)
        with self.stubs(score=0.7)[0], self.stubs(score=0.7)[1], self.stubs(score=0.7)[2], \
                self.assertLogs(scanner.log, level="INFO") as ctx:
            status = scanner.process_one(target, self.db, "sonarr", force=True)
        self.assertEqual(status, "skipped")
        self.assertEqual(self.gen_calls, [], "byte-identical media is not re-analysed")
        self.assertIsNone(self.db.get_file(old_path), "old row retired")
        row = self.db.get_file(str(target.resolve()))
        self.assertEqual((row["status"], row["review_state"], row["state_source"]),
                         ("ok", "approved", "user"))
        self.assertEqual((row["scan_hash"], row["verdict_hash"], row["size"], row["mtime"]),
                         (h, h, st.st_size, st.st_mtime))
        self.assertTrue(target.exists(), "nothing moved")
        self.assertTrue(any("renamed media keeps its operator verdict (approved" in m for m in ctx.output),
                        ctx.output)
        self.assertFalse(old_sheet.exists(), "sheet renamed along")
        self.assertTrue((vcs / scanner.sheet_filename(str(target.resolve()))).exists())

    def test_rename_carry_requires_the_exact_fingerprint(self):
        # Different bytes (even same size and mtime) or an auto verdict or a
        # missing_since-free row: no carry, the new path is ordinary new media.
        h = self._approved_with_hash()
        st = self.video.stat()
        target = self.watch / "renamed.mkv"
        self.video.rename(target)
        data = bytearray(target.read_bytes()); data[-1] ^= 0x01        # same size …
        target.write_bytes(bytes(data))
        os.utime(target, ns=(st.st_atime_ns, st.st_mtime_ns))            # … same mtime
        old_path = str(self.video.resolve())
        self.db._con.execute("UPDATE files SET status='missing' WHERE path=?", (old_path,))
        self.db._con.commit()
        with self.stubs(score=0.7)[0], self.stubs(score=0.7)[1], self.stubs(score=0.7)[2], \
                self.assertLogs(scanner.log, level="INFO"):
            status = scanner.process_one(target, self.db, "sonarr", force=True)
        self.assertEqual(status, "processed")
        self.assertEqual(len(self.gen_calls), 1)
        self.assertIsNotNone(self.db.get_file(old_path), "old row untouched: no carry")
        self.assertEqual(self.db.get_file(str(target.resolve()))["review_state"], "quarantined")

    def test_changed_bytes_after_operator_approval_are_new_media_and_go_through_review(self):
        self.db.set_review_state(str(self.video.resolve()), "approved", source="user")
        time.sleep(0.01)
        self.video.write_bytes(b"REPLACED" + os.urandom(300))        # different bytes/size
        with self.stubs(score=0.7)[0], self.stubs(score=0.7)[1], self.stubs(score=0.7)[2], \
                self.assertLogs(scanner.log, level="INFO"):
            status = scanner.process_one(self.video, self.db, "sonarr", force=True)
        self.assertEqual(status, "processed")
        self.assertEqual(len(self.gen_calls), 1)
        row = self.row()
        self.assertEqual(row["review_state"], "quarantined")
        self.assertEqual(row["state_source"], "auto")
        self.assertFalse(self.video.exists(), "genuinely different media was quarantined")

    def test_worker_dying_mid_rescan_leaves_the_previous_verdict_and_quarantine_location(self):
        st = self.video.stat()
        q = Path(self.base) / "q" / "clip.mp4"
        q.parent.mkdir(parents=True)
        q.write_bytes(b"copy")
        self.db.upsert_file(str(self.video.resolve()), self.video.name, st.st_size, st.st_mtime,
                            status="ok", review_state="quarantined", state_source="user",
                            source_retained=True, quarantine_path=str(q))
        self.video.write_bytes(b"REPLACED" + os.urandom(300))
        with patch.object(scanner, "generate_vcs", lambda *a, **k: True), \
                patch.object(scanner, "analyse_video_file",
                             side_effect=RuntimeError("worker died")):
            with self.assertRaises(RuntimeError):
                scanner.process_one(self.video, self.db, "sonarr", force=True)
        row = self.row()
        self.assertEqual((row["review_state"], row["state_source"]), ("quarantined", "user"))
        self.assertEqual(row["quarantine_path"], str(q))
        self.assertEqual(self.states, [])

    def test_analysis_failure_is_surfaced_as_an_error_not_as_clean_media(self):
        self.video.write_bytes(b"CHANGED" + os.urandom(64))
        with patch.object(scanner, "generate_vcs", lambda *a, **k: True), \
                patch.object(scanner, "analyse_video_file",
                             lambda *a, **k: {"flagged": False, "labels": [], "max_conf": 0.0,
                                              "error": "nudenet is not installed"}), \
                patch.object(scanner, "_send_webhook", lambda *a, **k: None), \
                self.assertLogs(scanner.log, level="ERROR"):
            status = scanner.process_one(self.video, self.db, "sonarr", force=True)
        self.assertEqual(status, "error")
        row = self.row()
        self.assertEqual((row["status"], row["review_state"]), ("error", "pending"))
        errs = self.db._con.execute("SELECT message FROM errors WHERE path = ?",
                                    (str(self.video.resolve()),)).fetchall()
        self.assertTrue(any("NSFW analysis failed: nudenet is not installed" == e[0] for e in errs), errs)

    def test_t11_unchanged_without_force_is_skipped_but_visible_for_arr_sources(self):
        with self.stubs()[0], self.stubs()[1], self.stubs()[2], \
             self.assertLogs(scanner.log, level="INFO") as ctx:
            status = scanner.process_one(self.video, self.db, "sonarr")
        self.assertEqual(status, "skipped")
        self.assertEqual(self.gen_calls, [])
        self.assertEqual(self.states, [])
        self.assertTrue(any("[sonarr] UNCHANGED, skipping: " in m for m in ctx.output))
        # Non-arr sources keep the old DEBUG level.
        with self.stubs()[0], self.stubs()[1], self.stubs()[2]:
            with self.assertNoLogs(scanner.log, level="INFO"):
                self.assertEqual(scanner.process_one(self.video, self.db, "scan"), "skipped")

    def test_same_file_is_never_processed_by_two_scans_at_once(self):
        cfg = config_module.Config()
        # Another scan (any launcher) holds the per-file lock.
        with scanner._scan_lock(scanner._file_lock_name(str(self.video.resolve())), cfg) as held:
            self.assertTrue(held)
            with self.stubs()[0], self.stubs()[1], self.stubs()[2]:
                self.assertEqual(scanner.process_one(self.video, self.db, "sonarr", force=True), "busy")
        self.assertEqual(self.gen_calls, [])
        # Released: processing proceeds.
        with self.stubs()[0], self.stubs()[1], self.stubs()[2]:
            self.assertEqual(scanner.process_one(self.video, self.db, "sonarr", force=True), "processed")

    def test_path_outside_the_current_watch_roots_is_not_processed(self):
        write_config(watch_folders=[str(self.watch / "other")])
        (self.watch / "other").mkdir()
        with self.stubs()[0], self.stubs()[1], self.stubs()[2]:
            self.assertEqual(scanner.process_one(self.video, self.db, "requeue", force=True), "skipped")
        self.assertEqual(self.gen_calls, [])

    def test_source_gone_after_an_operator_verdict_is_not_a_miss(self):
        self.db.set_review_state(str(self.video.resolve()), "rejected", source="user")
        self.video.unlink()
        with self.assertLogs(scanner.log, level="INFO") as ctx:
            self.assertEqual(scanner.process_one(self.video, self.db, "sonarr", force=True), "skipped")
        self.assertTrue(any("source gone after operator verdict (state=rejected)" in m for m in ctx.output))
        # No verdict row: a missing file is still a miss the poller retries.
        self.db.delete_file(str(self.video.resolve()))
        with self.assertLogs(scanner.log, level="ERROR"):
            self.assertEqual(scanner.process_one(self.video, self.db, "sonarr"), "not_found")

    def test_full_scan_lock_prevents_two_library_scans(self):
        cfg = config_module.Config()
        with scanner._scan_lock(scanner.FULL_SCAN_LOCK, cfg) as held:
            self.assertTrue(held)
            with self.assertLogs(scanner.log, level="INFO") as ctx:
                scanner.run_scan(self.db)
        self.assertTrue(any("another full scan is already running" in m for m in ctx.output))
        self.assertIsNone(self.db.get_scan_pid())
        with patch.object(scanner, "generate_vcs", lambda *a, **k: True), \
                patch.object(scanner, "analyse_video_file",
                             lambda *a, **k: {"flagged": False, "labels": [], "max_conf": 0.0}), \
                patch.object(scanner, "_send_webhook", lambda *a, **k: None):
            scanner.run_scan(self.db)
        self.assertIsNone(self.db.get_scan_pid(), "pid cleared after the run")

    def test_t12_exit_codes(self):
        argv = lambda *a: patch.object(sys, "argv", ["scanner.py", *a])
        with argv("--file", str(self.watch / "gone.mp4"), "--source", "sonarr"):
            with self.assertRaises(SystemExit) as cm:
                scanner.main()
        self.assertEqual(cm.exception.code, 3)
        # Forced arr-style scan whose contact sheet generation fails.
        with argv("--file", str(self.video), "--source", "sonarr", "--force"), \
             patch.object(scanner, "generate_vcs", lambda *a, **k: False):
            with self.assertRaises(SystemExit) as cm:
                scanner.main()
        self.assertEqual(cm.exception.code, 4)
        row = self.row()
        self.assertEqual((row["status"], row["review_state"]), ("error", "pending"))
        import contextlib
        with argv("--file", str(self.video), "--source", "sonarr", "--force"), \
             contextlib.ExitStack() as stack:
            for p in self.stubs():
                stack.enter_context(p)
            with self.assertRaises(SystemExit) as cm:
                scanner.main()
        self.assertEqual(cm.exception.code, 0)
        # Busy (another scan holds the file) → 5.
        cfg = config_module.Config()
        with scanner._scan_lock(scanner._file_lock_name(str(self.video.resolve())), cfg), \
                argv("--file", str(self.video), "--source", "sonarr", "--force"):
            with self.assertRaises(SystemExit) as cm:
                scanner.main()
        self.assertEqual(cm.exception.code, 5)
        # Analysis failure → 4, recorded as an error row.
        self.video.write_bytes(b"CHANGED" + os.urandom(64))
        with argv("--file", str(self.video), "--source", "sonarr", "--force"), \
                patch.object(scanner, "generate_vcs", lambda *a, **k: True), \
                patch.object(scanner, "analyse_video_file",
                             lambda *a, **k: {"flagged": False, "labels": [], "max_conf": 0.0,
                                              "error": "boom"}):
            with self.assertRaises(SystemExit) as cm:
                scanner.main()
        self.assertEqual(cm.exception.code, 4)
        self.assertEqual((self.row()["status"], self.row()["review_state"]), ("error", "pending"))
        notes = self.watch / "notes.txt"
        notes.write_text("x")
        self.assertEqual(scanner.process_one(notes, self.db), "not_video")
        self.assertEqual(scanner.process_one(self.watch / "gone.mp4", self.db), "not_found")


# ── T13-T14: shared loop ─────────────────────────────────────────────
class LoopTests(unittest.TestCase):

    def setUp(self):
        os.environ["BASE_DIR"] = _BASE
        poller._running.clear()
        for suffix in ("", "-wal", "-shm", "-journal"):
            try:
                os.unlink(config_module.Config().DB_FILE + suffix)
            except FileNotFoundError:
                pass
        write_config(sonarr_api_key="k", radarr_api_key="k", watch_folders=[WATCH],
                     poll_interval_seconds=600)
        self.clock = _Clock()

    def tearDown(self):
        poller._running.clear()

    def test_t13_sonarr_failure_does_not_skip_radarr(self):
        calls = []
        state = poller.new_state()
        with patch.object(poller, "poll_sonarr", side_effect=RuntimeError("boom")), \
             patch.object(poller, "poll_radarr", lambda db: calls.append("radarr")), \
             patch.object(poller.subprocess, "Popen", lambda *a, **k: self.fail("no children")), \
             self.assertLogs(poller.log, level="ERROR") as ctx:
            poller.tick(state)
        self.assertEqual(calls, ["radarr"])
        self.assertTrue(any("[sonarr] Poll error: boom" in m for m in ctx.output))

    def test_sonarr_database_error_does_not_skip_radarr_and_never_reuses_its_handle(self):
        # Round-3 fix 6: the handle that failed for Sonarr is retired at
        # once and REOPENED before Radarr runs; Radarr gets a fresh one.
        calls = []
        handles = []
        state = poller.new_state()

        def sonarr(db):
            handles.append(db)
            raise sqlite3.OperationalError("database is locked")

        def radarr(db):
            handles.append(db)
            calls.append("radarr")

        with patch.object(poller, "poll_sonarr", sonarr), \
             patch.object(poller, "poll_radarr", radarr), \
             patch.object(poller.subprocess, "Popen", lambda *a, **k: self.fail("no children")), \
             self.assertLogs(poller.log, level="ERROR") as ctx:
            poller.tick(state)
        self.assertEqual(calls, ["radarr"])
        self.assertTrue(any("[sonarr] Poll error: database is locked" in m for m in ctx.output))
        self.assertIsNotNone(state["db"], "a fresh handle for Radarr and the next tick")
        self.assertIsNot(handles[1], handles[0], "Radarr never reuses the handle that failed for Sonarr")

    def test_dispatcher_failure_is_isolated_from_the_polls(self):
        calls = []
        state = poller.new_state()
        with patch.object(poller, "dispatch_queue", side_effect=RuntimeError("spawn")), \
             patch.object(poller, "poll_sonarr", lambda db: calls.append("sonarr")), \
             patch.object(poller, "poll_radarr", lambda db: calls.append("radarr")), \
             self.assertLogs(poller.log, level="ERROR"):
            poller.tick(state)
        self.assertEqual(calls, ["sonarr", "radarr"])

    def test_dispatcher_database_error_reopens_the_handle_and_still_polls(self):
        calls = []
        state = poller.new_state()
        handles = []
        real_handle = poller._db_handle

        def counting_handle(st, cfg, **kw):
            handles.append(1)
            return real_handle(st, cfg, **kw)

        with patch.object(poller, "_db_handle", counting_handle), \
             patch.object(poller, "dispatch_queue",
                          side_effect=sqlite3.OperationalError("database is locked")), \
             patch.object(poller, "poll_sonarr", lambda db: calls.append("sonarr")), \
             patch.object(poller, "poll_radarr", lambda db: calls.append("radarr")), \
             self.assertLogs(poller.log, level="ERROR") as ctx:
            poller.tick(state)
        self.assertEqual(calls, ["sonarr", "radarr"])
        self.assertEqual(len(handles), 2, "a fresh handle for the polls")
        self.assertIsNotNone(state["db"])
        self.assertTrue(any("[queue] Dispatch error: database is locked" in m for m in ctx.output))

    def test_poll_runs_only_when_the_interval_has_elapsed(self):
        calls = []
        state = poller.new_state()
        with self.clock.patches[0], self.clock.patches[1], \
             patch.object(poller, "poll_sonarr", lambda db: calls.append("sonarr")), \
             patch.object(poller, "poll_radarr", lambda db: calls.append("radarr")), \
             patch.object(poller.subprocess, "Popen", lambda *a, **k: self.fail("no children")):
            poller.tick(state)                     # first tick polls immediately
            self.assertEqual(calls, ["sonarr", "radarr"])
            poller.tick(state)                     # 5 s later: dispatch only
            self.assertEqual(calls, ["sonarr", "radarr"])
            self.clock.advance(600)
            poller.tick(state)
            self.assertEqual(calls, ["sonarr", "radarr"] * 2)
            self.assertIs(state["db"], state["db"])
            self.assertEqual(state["last_poll"], self.clock.mono[0])

    def test_pending_rows_are_reported_at_startup_even_when_zero(self):
        state = poller.new_state()
        with patch.object(poller, "poll_sonarr"), patch.object(poller, "poll_radarr"), \
             patch.object(poller.subprocess, "Popen", lambda *a, **k: self.fail("no children")), \
             self.assertLogs(poller.log, level="INFO") as ctx:
            poller.tick(state)
        self.assertTrue(any("[queue] 0 pending scans recovered from previous run" in m
                            for m in ctx.output), ctx.output)
        Database(config_module.Config().DB_FILE).close()
        self.db = Database(config_module.Config().DB_FILE)
        self.db.enqueue_scans_and_advance(
            [{"path": "/tv/x.mkv", "source": "sonarr", "reason": "imported", "history_id": 3}],
            {"sonarr_last_id": "3"})
        state = poller.new_state()
        with patch.object(poller, "poll_sonarr"), patch.object(poller, "poll_radarr"), \
             patch.object(poller.subprocess, "Popen", lambda *a, **k: self.fail("no children")), \
             self.assertLogs(poller.log, level="INFO") as ctx:
            poller.tick(state)
        self.assertTrue(any("[queue] 1 pending scans recovered from previous run" in m
                            for m in ctx.output), ctx.output)

    def test_t14_reopens_after_the_db_file_is_replaced(self):
        state = poller.new_state()
        with patch.object(poller, "poll_sonarr"), patch.object(poller, "poll_radarr"), \
             patch.object(poller.subprocess, "Popen", lambda *a, **k: self.fail("no children")):
            poller.tick(state)
            old = state["db"]
            db_file = config_module.Config().DB_FILE
            old._con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            tmp = db_file + ".copy"
            dest = sqlite3.connect(tmp)
            old._con.backup(dest)
            dest.close()
            os.replace(tmp, db_file)
            with self.assertLogs(poller.log, level="INFO") as ctx:
                poller.tick(state)
        self.assertIsNot(state["db"], old)
        self.assertTrue(any("reopening poller connection" in m for m in ctx.output))
        state["db"].set_poller_state("after_restore", "yes")
        con = sqlite3.connect(db_file)
        try:
            val = con.execute("SELECT value FROM state WHERE key='after_restore'").fetchone()[0]
        finally:
            con.close()
        self.assertEqual(val, "yes")

    def test_run_loop_survives_a_tick_exception(self):
        import entrypoint
        sleeps, ticks = [], []

        def tick(state):
            ticks.append(state)
            if len(ticks) == 1:
                raise RuntimeError("x")
            if len(ticks) == 3:
                raise _StopLoop()

        with patch.object(poller, "tick", tick), \
             patch.object(poller, "Config", lambda: SimpleNamespace(POLL_INTERVAL_SECONDS=600)), \
             patch.object(poller, "start_sweep_thread"), \
             patch.object(poller, "start_dispatch_thread"), \
             self.assertLogs(poller.log, level="ERROR"):
            with self.assertRaises(_StopLoop):
                poller.run_loop(sleep=sleeps.append)
        self.assertEqual(sleeps, [30, 5, 5])
        self.assertEqual(len({id(s) for s in ticks}), 1, "one state object across ticks")
        self.assertTrue(callable(entrypoint.run_poller))


# ── T16 (R10): pending rows survive a reopen ─────────────────────────
class AutoApproveMigrationTests(unittest.TestCase):

    def test_t16_yesterdays_pending_row_stays_pending_after_reopen(self):
        db_path = os.path.join(_BASE, "d1.db")
        db = Database(db_path)
        yesterday = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
        db.upsert_file("/tv/yesterday.mkv", "yesterday.mkv", 1, 1.0,
                       status="ok", review_state="pending")
        db._con.execute("UPDATE files SET updated_at = ? WHERE path = '/tv/yesterday.mkv'",
                        (yesterday,))
        db._con.commit()
        db.close()
        db = Database(db_path)             # the first open after UTC midnight
        row = db.get_file("/tv/yesterday.mkv")
        self.assertEqual(row["review_state"], "pending")
        self.assertEqual(row["status"], "ok")
        # A modern schema never runs the legacy translation, marker or not.
        self.assertIsNone(db.get_poller_state(Database.LEGACY_MIGRATION_MARKER))
        db.close()

    # The files/errors/state DDL of 361d553^ (pre-v0.6): no review_state.
    LEGACY_DDL = """
CREATE TABLE IF NOT EXISTS files (
    path        TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    size        INTEGER NOT NULL,
    mtime       REAL NOT NULL,
    status      TEXT NOT NULL,
    flagged     INTEGER NOT NULL DEFAULT 0,
    flag_reason TEXT,
    updated_at  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS errors (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    path        TEXT NOT NULL,
    message     TEXT,
    recorded_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS state (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

    def test_r10_genuine_pre_v06_schema_is_migrated_once(self):
        db_path = os.path.join(_BASE, "legacy.db")
        con = sqlite3.connect(db_path)
        con.executescript(self.LEGACY_DDL)
        con.execute(
            "INSERT INTO files (path,name,size,mtime,status,flagged,flag_reason,updated_at) "
            "VALUES (?,?,?,?,?,?,?,?)",
            ("/tv/old-ok.mkv", "old-ok.mkv", 1, 1.0, "ok", 0, None, "2025-01-01T00:00:00+00:00"))
        con.execute(
            "INSERT INTO files (path,name,size,mtime,status,flagged,flag_reason,updated_at) "
            "VALUES (?,?,?,?,?,?,?,?)",
            ("/tv/old-err.mkv", "old-err.mkv", 1, 1.0, "error", 0, None, "2025-01-01T00:00:00+00:00"))
        con.commit()
        con.close()
        self.assertNotIn("review_state", {r[1] for r in sqlite3.connect(db_path).execute(
            "PRAGMA table_info(files)")})
        db = Database(db_path)                       # direct upgrade from < v0.6
        self.assertEqual(db.get_file("/tv/old-ok.mkv")["review_state"], "approved",
                         "historical ok rows were implicitly approved before v0.6")
        self.assertEqual(db.get_file("/tv/old-err.mkv")["review_state"], "pending")
        self.assertEqual(db.get_poller_state(Database.LEGACY_MIGRATION_MARKER), "1")
        # Rows reviewed AFTER the migration are ordinary pending rows.
        db.upsert_file("/tv/new.mkv", "new.mkv", 1, 1.0, status="ok", review_state="pending")
        db._con.execute("UPDATE files SET updated_at = '2025-01-02T00:00:00+00:00' "
                        "WHERE path = '/tv/new.mkv'")
        db._con.commit()
        db.close()
        db = Database(db_path)
        self.assertEqual(db.get_file("/tv/new.mkv")["review_state"], "pending")
        db.close()


# ── R11: scheduler re-arm ────────────────────────────────────────────
class _StopLoop(BaseException):
    pass


class SchedulerTests(unittest.TestCase):

    def run_scheduler(self, times, schedule="daily", busy=lambda n: False):
        import entrypoint
        clock = [times[0]]
        it = iter(times[1:])
        started = []
        busy_checks = [0]

        class FakeDatetime:
            now = staticmethod(lambda: clock[0])

        class Proc:
            pid = 4321

            def poll(self):
                return 0                      # previous scan finished

        def fake_sleep(seconds):
            try:
                clock[0] = next(it)
            except StopIteration:
                raise _StopLoop()        # BaseException: leaves the loop

        def other_running():
            busy_checks[0] += 1
            return busy(busy_checks[0])

        cfg = SimpleNamespace(SCAN_SCHEDULE_ENABLED=True, SCAN_SCHEDULE=schedule,
                              LOG_FILE=os.path.join(_BASE, "sched.log"))
        entrypoint._scan_proc = None
        poller.open_admission()          # a shutdown in an earlier test closes it
        poller._others.clear()
        try:
            with patch.object(entrypoint, "datetime", FakeDatetime), \
                 patch.object(entrypoint, "time") as tmod, \
                 patch.object(entrypoint, "Config", lambda: cfg), \
                 patch.object(entrypoint, "_other_scan_running", other_running), \
                 patch.object(poller.subprocess, "Popen",
                              lambda cmd, **kw: started.append(clock[0]) or Proc()), \
                 patch.object(entrypoint.log, "info"):
                tmod.sleep.side_effect = fake_sleep
                with self.assertRaises(_StopLoop):
                    entrypoint.run_midnight_scheduler()
        finally:
            entrypoint._scan_proc = None
            for job in poller._others:
                job.close()
            poller._others.clear()
        return [h.strftime("%Y-%m-%d %H:%M") for h in started]

    def test_scheduler_fires_every_scheduled_night_not_twice_per_hour(self):
        start = datetime(2026, 12, 16, 23, 59)
        times = [start, start + timedelta(minutes=1), start + timedelta(minutes=2),
                 start + timedelta(hours=1), start + timedelta(days=1),
                 start + timedelta(days=1, minutes=1), start + timedelta(days=1, hours=1)]
        self.assertEqual(self.run_scheduler(times),
                         ["2026-12-17 00:00", "2026-12-18 00:00"])

    def test_same_hour_next_day_after_a_long_sleep_still_fires(self):
        # Review probe: observations 24 h apart at the same hour. The numeric
        # hour alone made day 2 look like "already ran".
        start = datetime(2026, 12, 16, 0, 31)
        times = [start, start + timedelta(days=1), start + timedelta(days=1, minutes=1),
                 start + timedelta(days=2)]
        self.assertEqual(self.run_scheduler(times),
                         ["2026-12-16 00:31", "2026-12-17 00:31", "2026-12-18 00:31"])

    def test_clock_rolling_back_into_the_fired_slot_does_not_double_fire(self):
        start = datetime(2026, 12, 17, 0, 5)
        times = [start, start - timedelta(minutes=3), start + timedelta(minutes=1)]
        self.assertEqual(self.run_scheduler(times), ["2026-12-17 00:05"])

    def test_busy_hour_is_deferred_and_retried_within_the_hour(self):
        start = datetime(2026, 12, 17, 0, 1)
        times = [start, start + timedelta(minutes=1), start + timedelta(minutes=2),
                 start + timedelta(days=1)]
        # Another scan runs at the first two observations only.
        self.assertEqual(self.run_scheduler(times, busy=lambda n: n <= 2),
                         ["2026-12-17 00:03", "2026-12-18 00:01"])

    def test_hourly_schedule_fires_once_per_hour(self):
        start = datetime(2026, 12, 16, 0, 31)
        times = [start]
        for h in range(1, 6):
            times.extend([start.replace(minute=0) + timedelta(hours=h),
                          start.replace(minute=1) + timedelta(hours=h)])
        self.assertEqual(len(self.run_scheduler(times, schedule="hourly")), 6)


# ── R12: missing rows ────────────────────────────────────────────────
TOKEN = "v1012-test-token-" + "z" * 20
COOKIE = "safescanarr_session"


class MissingFilesTests(unittest.TestCase):

    def setUp(self):
        os.environ["BASE_DIR"] = _BASE
        from web import auth
        import web.server as s
        self.s, self.auth = s, auth
        s._reset_db()
        for suffix in ("", "-wal", "-shm", "-journal"):
            try:
                os.unlink(config_module.Config().DB_FILE + suffix)
            except FileNotFoundError:
                pass
        os.environ.pop("SS_TOKEN", None)
        auth.configure_token(TOKEN)
        s._init_session_secret()
        s.REMEMBER_DAYS = 30
        s._throttle.clear()
        s._rate_limit.clear()
        self.client = s.app.test_client()
        r = self.client.post("/login", json={"secret": TOKEN, "remember": True})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        with self.client.session_transaction() as ss:
            self.csrf = ss["csrf"]
        self.base = tempfile.mkdtemp(prefix="safescanarr-v1012-missing-")
        # The operator sentinel (round-4 fix 3): created once by hand in the
        # watched root; without it no destructive cleanup of missing rows.
        Path(self.base, Database.ROOT_SENTINEL).write_bytes(b"safe to clean\n")
        write_config(watch_folders=[self.base], scan_schedule_enabled=False)
        self.db_path = config_module.Config().DB_FILE
        with s.db_lease() as db:
            now = datetime.now(timezone.utc).isoformat()
            for path, state, status in [
                (os.path.join(self.base, "gone-approved.mkv"), "approved", "ok"),
                (os.path.join(self.base, "gone-pending.mkv"), "pending", "ok"),
                (os.path.join(self.base, "gone-error.mkv"), "pending", "error"),
                (os.path.join(self.base, "gone-quarantined.mkv"), "quarantined", "ok"),
                (os.path.join(self.base, "gone-rejected.mkv"), "rejected", "ok"),
            ]:
                # Round 8: backing-mount evidence is recorded only from a
                # PRESENT media descriptor, so the fixture's media is
                # present when the row is written and gone afterwards (a
                # row for a path that never existed has no evidence and is
                # never labelled — see round 7's outage test).
                Path(path).write_bytes(b"x")
                db.upsert_file(path, os.path.basename(path), 10, 1.0,
                               status=status, review_state=state, state_source="user")
                os.unlink(path)
                db._con.execute("UPDATE files SET updated_at = ? WHERE path = ?", (now, path))
                db._con.commit()
            self.present = os.path.join(self.base, "present.mp4")
            Path(self.present).write_bytes(b"x")
            db.upsert_file(self.present, "present.mp4", 1, 1.0,
                           status="ok", review_state="approved")
        self.gone = os.path.join(self.base, "gone-approved.mkv")

    def tearDown(self):
        self.s._reset_db()
        shutil.rmtree(self.base, ignore_errors=True)

    def with_db(self, fn):
        with self.s.db_lease() as db:
            return fn(db)

    def sweep_once(self, roots=None, db=None):
        if db is not None:
            return db.mark_missing_files(roots if roots is not None else [self.base])
        with self.s.db_lease() as d:
            return d.mark_missing_files(roots if roots is not None else [self.base])

    def trust(self, roots=None):
        """Observe the root consistent ROOT_IDENTITY_CONFIRM_SWEEPS times so
        it becomes trusted (nothing is labelled before that). Returns the
        trusting sweep's result: candidates are recorded in that same pass."""
        result = None
        for _ in range(Database.ROOT_IDENTITY_CONFIRM_SWEEPS):
            result = self.sweep_once(roots)
        return result

    def sweep(self, times=1, roots=None):
        """Trust the root, then run *times* file observations (the second
        one labels what has been a candidate). Returns the last result."""
        self.trust(roots)
        result = None
        for _ in range(times):
            result = self.sweep_once(roots)
        return result

    def backdate_missing(self, *paths, days=8):
        """A labelled row records missing_since=now; make it purgeable."""
        with self.s.db_lease() as db:
            since = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
            db._con.executemany(
                "UPDATE files SET missing_since = ? WHERE path = ? AND status = 'missing'",
                [(since, p) for p in paths])
            db._con.commit()

    def get(self, path):
        return dict(self.with_db(lambda db: db.get_file(path)))

    def purge(self):
        """Purge through the route with the CONFIRMED rows (round-6 fix 6):
        exactly what the missing list served, at the revision it served."""
        rows = [{"path": r["source_path"], "revision": r["revision"], "incarnation": r["incarnation"]}
                for r in self.client.get("/api/sheets?state=missing",
                                         headers={"X-CSRF-Token": self.csrf}).get_json()]
        return self.client.post("/api/missing/purge",
                               json={"rows": rows},
                               headers={"X-CSRF-Token": self.csrf})

    def test_nothing_is_labelled_until_the_root_identity_is_trusted(self):
        # Round-2 fix 1: the first observation of a root never labels (nor
        # even records a candidate); it takes ROOT_IDENTITY_CONFIRM_SWEEPS
        # consistent observations of the same identity, then the ordinary
        # two-observation confirmation for the file.
        results = [self.sweep_once() for _ in range(Database.ROOT_IDENTITY_CONFIRM_SWEEPS)]
        for r in results[:-1]:
            self.assertEqual((r["missing"], r["candidates"]), (0, 0))
            self.assertEqual(r["unhealthy_roots"], [self.base])
        self.assertEqual(results[-1]["unhealthy_roots"], [])
        self.assertEqual((results[-1]["missing"], results[-1]["candidates"]), (0, 2),
                         "trusted now: first file observation, candidates only")
        self.assertEqual(self.get(self.gone)["status"], "ok")
        labelled = self.sweep_once()
        self.assertEqual((labelled["missing"], labelled["candidates"]), (2, 0),
                         "labelled; no longer candidates")
        self.assertEqual(self.get(self.gone)["status"], "missing")
        since = self.get(self.gone)["missing_since"]
        self.assertIsNotNone(since, "the label records when the absence started")
        self.assertLess(datetime.fromisoformat(since), datetime.now(timezone.utc))

    def test_pass_labels_vanished_rows_and_restores_returned_ones(self):
        swept = self.sweep()
        self.assertEqual(swept["missing"], 2)
        self.assertEqual(self.get(os.path.join(self.base, "gone-pending.mkv"))["status"], "missing")
        # Error rows keep their error status; quarantined/rejected sources
        # are gone on purpose and are never labelled.
        self.assertEqual(self.get(os.path.join(self.base, "gone-error.mkv"))["status"], "error")
        self.assertEqual(self.get(os.path.join(self.base, "gone-quarantined.mkv"))["status"], "ok")
        self.assertEqual(self.get(os.path.join(self.base, "gone-rejected.mkv"))["status"], "ok")
        self.assertEqual(self.get(self.present)["status"], "ok")
        # The file comes back (mount blip): the label is lifted and the
        # operator's verdict source survives the round trip.
        Path(self.gone).write_bytes(b"x")
        self.assertEqual(self.sweep_once()["returned"], 1)
        row = self.get(self.gone)
        self.assertEqual((row["status"], row["review_state"], row["state_source"]),
                         ("ok", "approved", "user"))

    def test_file_back_between_observations_is_never_labelled(self):
        self.assertEqual(self.trust()["candidates"], 2)
        Path(self.gone).write_bytes(b"x")           # arr finished the replace
        self.sweep_once()
        self.assertEqual(self.get(self.gone)["status"], "ok")
        self.assertIsNone(self.get(self.gone)["missing_since"])
        self.assertEqual([r["path"] for r in self.with_db(lambda db: db.list_missing_files())
                          if r["path"] == self.gone], [])
        # A fresh absence starts over: candidate, then label.
        Path(self.gone).unlink()
        self.assertEqual(self.sweep_once()["missing"], 0)
        self.assertEqual(self.sweep_once()["missing"], 1)

    def test_indeterminate_stat_errors_never_label(self):
        self.trust()
        # Round 8: the sweep's one observation OPENS the exact media object
        # (open, fstat, mount id on that descriptor) instead of a stat — an
        # indeterminate error at that open is what must never label.
        real_open = os.open
        videos = (self.present, self.gone, os.path.join(self.base, "gone-pending.mkv"))
        for code in (errno.EACCES, errno.EIO, errno.ESTALE):
            def flaky(path, *a, **k):
                if os.fspath(path) in videos:
                    raise OSError(code, os.strerror(code))
                return real_open(path, *a, **k)
            with patch.object(database_module.os, "open", flaky):
                swept = self.sweep_once()
            self.assertEqual((swept["missing"], swept["errors"]), (0, 3), errno.errorcode[code])
            self.assertEqual(self.get(self.gone)["status"], "ok", errno.errorcode[code])
        # Once the mount answers again, ordinary confirmation applies
        # (the indeterminate observation reset the candidates).
        self.assertEqual(self.sweep_once()["missing"], 0, "error observations reset the count")
        self.assertEqual(self.sweep_once()["missing"], 2)

    def test_unmounted_root_presenting_as_enoent_never_labels(self):
        # Round-2 fix 1 (round-2 probe: a changed identity was rebaselined
        # on a MISMATCH count, so 'ok, ok, ok, missing' labelled and purged
        # under a mount that had gone away). A changed identity starts over:
        # nothing is labelled until the NEW identity has been seen
        # consistent ROOT_IDENTITY_CONFIRM_SWEEPS times.
        self.sweep()                                             # identity recorded, 2 labelled
        other = os.path.join(self.base, "still-here.mkv")
        Path(other).write_bytes(b"x")
        self.with_db(lambda db: db.upsert_file(other, "still-here.mkv", 1, 1.0,
                                               status="ok", review_state="approved"))
        Path(other).unlink()                                     # gone while the mount changes
        real_probe = Database._probe_root
        changed = staticmethod(lambda r, rp=real_probe: ["0:0", "/unmounted"])
        identity = self.with_db(lambda db: db._load_json_state("watch_root_identity"))[self.base]
        for observation in (1, 2):                              # identity changed: unmounted
            with patch.object(Database, "_probe_root", changed):
                swept = self.sweep_once()
            self.assertEqual(swept["missing"], 0)
            self.assertEqual(swept["unhealthy_roots"], [self.base])
            self.assertEqual(self.with_db(lambda db: db._load_json_state("watch_root_identity")),
                             {self.base: {"identity": ["0:0", "/unmounted"], "count": observation}})
        self.assertEqual(self.get(other)["status"], "ok", "never labelled under the new identity")
        # Third consistent observation of the new identity: trusted, and
        # only NOW does the file's own two-observation confirmation start.
        with patch.object(Database, "_probe_root", changed):
            accepted = self.sweep_once()
            self.assertEqual(accepted["unhealthy_roots"], [])
            self.assertEqual((accepted["missing"], accepted["candidates"]), (0, 1))
            self.assertEqual(self.sweep_once()["missing"], 1)
        self.assertEqual(self.get(other)["status"], "missing")
        # The mount returns (identity back to the recorded one): changed
        # again → untrusted again until re-confirmed.
        with patch.object(Database, "_probe_root", staticmethod(lambda r: identity["identity"])):
            self.assertEqual(self.sweep_once()["unhealthy_roots"], [self.base])
            for _ in range(2):
                self.sweep_once()
            self.assertEqual(self.sweep_once()["unhealthy_roots"], [])

    def test_root_identity_is_the_real_mount_from_mountinfo(self):
        # The identity is the mount backing the root (major:minor + mount
        # point + mountinfo mount ID from /proc/self/mountinfo), not an
        # st_dev guess: a bind mount of the same device at another point is
        # a different identity.
        mounts = [("/", "0:30", 100), ("/mnt/media", "8:17", 101),
                  ("/mnt/other", "8:17", 102)]
        # The matching logic is exercised on paths that need not exist on
        # the test host: _probe_root refuses a NONEXISTENT directory outright
        # (round-4 fix 3), so isdir is stubbed for this block only.
        with fake_mounts(staticmethod(lambda: mounts)), \
                patch.object(database_module.os.path, "isdir", lambda p: True):
            self.assertEqual(Database._probe_root("/mnt/media/TV/Kids"),
                             ["8:17", "/mnt/media", 101])
            self.assertEqual(Database._probe_root("/mnt/other/TV/Kids"),
                             ["8:17", "/mnt/other", 102])
            self.assertEqual(Database._probe_root("/mnt/mediax"), ["0:30", "/", 100])
        # A directory that does not exist right now has NO identity, even
        # though mountinfo lists the mount that would back it: an unmounted
        # mount point is not the configured directory (round-4 fix 3).
        self.assertIsNone(Database._probe_root(os.path.join(self.base, "absent")))
        # Octal escapes in mount points are decoded by _mount_table; a
        # decoded mount point with a space matches like any other.
        self.assertEqual(database_module._unescape_mount_path("/mnt/my\\040dir/x"),
                         "/mnt/my dir/x")
        with fake_mounts(staticmethod(lambda: [("/", "0:30", 100), ("/mnt/my dir", "8:17", 101)])), \
                patch.object(database_module.os.path, "isdir", lambda p: True):
            self.assertEqual(Database._probe_root("/mnt/my dir/a"),
                             ["8:17", "/mnt/my dir", 101])
        # Stacked mounts: the HIGHEST mount id is the visible instance
        # (round-6 fix 3), even when it is listed before an older one.
        with fake_mounts(staticmethod(lambda: [("/", "0:30", 100), ("/mnt/stack", "9:9", 90),
                                                ("/mnt/stack", "9:9", 80)])), \
                patch.object(database_module.os.path, "isdir", lambda p: True):
            self.assertEqual(Database._probe_root("/mnt/stack/a"),
                             ["9:9", "/mnt/stack", 90])
        # mountinfo unreadable → the st_dev fallback; neither → None.
        with fake_mounts(staticmethod(lambda: None)), \
                patch.object(database_module.os, "stat",
                             lambda p, *a, **k: SimpleNamespace(st_dev=77, st_mode=0o040755)):
            self.assertEqual(Database._probe_root(self.base), ["stat", 77, False])
        with fake_mounts(staticmethod(lambda: None)), \
                patch.object(database_module.os, "stat", side_effect=OSError(errno.EIO, "io")):
            self.assertIsNone(Database._probe_root(self.base))

    def test_unreachable_root_is_reported_unhealthy_and_resets_candidates(self):
        self.assertEqual(self.trust()["candidates"], 2)
        with patch.object(Database, "_probe_root", staticmethod(lambda r: None)):
            swept = self.sweep_once()
            self.assertEqual((swept["missing"], swept["candidates"]), (0, 0))
            self.assertEqual(swept["unhealthy_roots"], [self.base])
            self.assertEqual(self.with_db(lambda db: db._load_json_state("watch_root_identity")),
                             {self.base: {"identity": self.with_db(
                                 lambda db: db._load_json_state("watch_root_identity"))[self.base]["identity"],
                                 "count": 0}})
            # Still unreachable: the streak does not creep up.
            self.sweep_once()
            self.assertEqual(self.with_db(
                lambda db: db._load_json_state("watch_root_identity"))[self.base]["count"], 0)
        # Back: the identity must be confirmed afresh before anything labels.
        for _ in range(Database.ROOT_IDENTITY_CONFIRM_SWEEPS - 1):
            r = self.sweep_once()
            self.assertEqual((r["missing"], r["candidates"]), (0, 0))
        trusted = self.sweep_once()
        self.assertEqual((trusted["missing"], trusted["candidates"], trusted["unhealthy_roots"]), (0, 2, []))
        self.assertEqual(self.sweep_once()["missing"], 2)

    def test_rows_under_no_configured_root_are_never_labelled(self):
        self.assertEqual(self.sweep(roots=["/elsewhere"])["missing"], 0)
        self.assertEqual(self.get(self.gone)["status"], "ok")

    def test_empty_roots_list_never_labels(self):
        # Round-2 fix 1 (probe: an empty configured roots list labelled on
        # observation 2). Unconfigured = unknown: nothing is labelled, ever.
        for _ in range(6):
            swept = self.sweep_once(roots=[])
        self.assertEqual((swept["missing"], swept["candidates"]), (0, 0))
        self.assertEqual(self.get(self.gone)["status"], "ok")
        self.assertEqual(self.with_db(lambda db: db.purge_missing_files([], output_dir="x")),
                         {"removed": [], "sheets": 0,
                          "refused": []}, "nothing labelled, nothing to purge")

    def test_poller_sweep_thread_function_labels_after_confirmation(self):
        cfg = config_module.Config()
        for _ in range(Database.ROOT_IDENTITY_CONFIRM_SWEEPS):
            self.assertEqual(poller.sweep_missing_files(cfg)["missing"], 0)
        swept = poller.sweep_missing_files(cfg)
        self.assertEqual((swept["missing"], swept["returned"]), (2, 0))
        self.assertEqual(self.get(self.gone)["status"], "missing")

    def test_poller_sweep_pass_defers_while_a_restore_is_in_progress(self):
        # Round-4 fix 2: the sweep takes the SHARED admission claim; a
        # restore holding the EXCLUSIVE one makes the pass skip. The marker
        # (advisory) no longer defers it.
        cfg = config_module.Config()
        self.trust()
        with self.s.db_lease() as db:
            db.set_restore_in_progress()
        self.assertEqual(poller.sweep_missing_files(cfg)["missing"], 2, "advisory marker: no deferral")
        gone = self.get(self.gone)["status"]
        self.assertEqual(gone, "missing")
        with self.s.db_lease() as db:
            db.clear_restore_in_progress()
            db._con.execute("UPDATE files SET status='ok', missing_since=NULL WHERE status='missing'")
            db._con.commit()
        # Re-arm the two-observation confirmation (first observation).
        self.assertEqual(poller.sweep_missing_files(cfg)["missing"], 0)
        with self.assertLogs(poller.log, level="INFO") as ctx:
            with fileops.admission_exclusive(_BASE, 0) as exclusive:
                self.assertTrue(exclusive)
                swept = poller.sweep_missing_files(cfg)
        self.assertTrue(swept["skipped"])
        self.assertEqual((swept["missing"], swept["candidates"]), (0, 0))
        self.assertEqual(self.get(self.gone)["status"], "ok")
        self.assertTrue(any("pass skipped: a database restore holds admission" in m for m in ctx.output))
        self.assertEqual(poller.sweep_missing_files(cfg)["missing"], 2)

    def test_poller_tick_does_not_run_the_stat_sweep(self):
        poller._running.clear()
        state = poller.new_state()
        with patch.object(poller, "poll_sonarr"), patch.object(poller, "poll_radarr"), \
             patch.object(poller.subprocess, "Popen", lambda *a, **k: self.fail("no children")), \
             patch.object(Database, "mark_missing_files", side_effect=AssertionError("on the sweep thread")):
            poller.tick(state)
        state["db"].close()

    def test_full_scan_start_runs_the_sweep(self):
        db = Database(self.db_path)
        with patch.object(scanner, "generate_vcs", lambda *a, **k: True), \
                patch.object(scanner, "analyse_video_file",
                             lambda *a, **k: {"flagged": False, "labels": [], "max_conf": 0.0}), \
                patch.object(scanner, "_send_webhook", lambda *a, **k: None):
            for _ in range(Database.ROOT_IDENTITY_CONFIRM_SWEEPS):
                scanner.run_scan(db)              # root identity observations
            scanner.run_scan(db)                  # candidates
            scanner.run_scan(db)                  # labelled
        row = dict(db.get_file(self.gone))
        db.close()
        self.assertEqual(row["status"], "missing")
        self.assertEqual(len(self.with_db(lambda d: d.list_files())), 6, "nothing deleted")

    def test_stats_exclude_missing_rows_and_full_stats_agree(self):
        self.sweep()
        stats = self.client.get("/api/stats").get_json()
        self.assertEqual(stats["missing"], 2)
        self.assertEqual(stats["approved"], 1)      # present.mp4 only
        self.assertEqual(stats["pending"], 1)       # the error row
        self.assertEqual(stats["quarantined"], 1)
        full = self.client.get("/api/stats/full").get_json()
        self.assertEqual(full["by_state"]["pending"], stats["pending"])
        self.assertEqual(full["missing"], 2)

    def test_sheets_tabs_exclude_missing_and_missing_filter_lists_them(self):
        self.sweep()
        approved = self.client.get("/api/sheets?state=approved").get_json()
        self.assertEqual([s["source_path"] for s in approved], [self.present])
        pending = self.client.get("/api/sheets?state=pending").get_json()
        self.assertEqual([os.path.basename(s["source_path"]) for s in pending],
                         ["gone-error.mkv"])
        missing = self.client.get("/api/sheets?state=missing").get_json()
        self.assertEqual(sorted(os.path.basename(s["source_path"]) for s in missing),
                         ["gone-approved.mkv", "gone-pending.mkv"])
        self.assertTrue(all(s["has_sheet"] is False for s in missing))

    def test_purge_removes_only_confirmed_missing_rows_and_owned_sheets(self):
        vcs = Path(config_module.Config().OUTPUT_DIR)
        vcs.mkdir(parents=True, exist_ok=True)
        gone_pending = os.path.join(self.base, "gone-pending.mkv")
        from pathutil import resolve_sheet
        gone_sheet = resolve_sheet(str(vcs), self.get(gone_pending)["path"])
        gone_sheet.write_bytes(b"jpg")
        kept_sheet = resolve_sheet(str(vcs), self.present)
        kept_sheet.write_bytes(b"jpg")
        self.sweep()
        # Freshly labelled: not purgeable yet — every row refused with a reason.
        r = self.purge()
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertEqual(r.get_json()["removed"], 0)
        self.assertEqual(r.get_json()["skipped"], 2)
        self.assertEqual({x["reason"] for x in r.get_json()["refused"]},
                         {"missing for less than 7 days"})
        self.assertEqual(len(self.with_db(lambda db: db.list_missing_files())), 2)
        # 7+ days of recorded absence, still gone, trusted root → purgeable.
        self.backdate_missing(self.gone, gone_pending)
        r = self.purge()
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertEqual(r.get_json(), {"status": "ok", "removed": 2, "sheets": 1, "skipped": 0,
                                        "refused": []})
        remaining = sorted(os.path.basename(r_["path"])
                           for r_ in self.with_db(lambda db: db.list_files()))
        self.assertEqual(remaining, ["gone-error.mkv", "gone-quarantined.mkv",
                                     "gone-rejected.mkv", "present.mp4"])
        self.assertFalse(gone_sheet.exists())
        self.assertTrue(kept_sheet.exists())
        self.assertEqual(self.client.get("/api/stats").get_json()["missing"], 0)
        # CSRF is enforced like every other state-changing route.
        self.client2 = self.s.app.test_client()
        r = self.client2.post("/api/missing/purge", headers={"X-CSRF-Token": self.csrf})
        self.assertIn(r.status_code, (401, 403))

    def test_purge_refuses_rows_without_missing_since_untrusted_or_unconfigured_roots(self):
        self.sweep()
        gone_pending = os.path.join(self.base, "gone-pending.mkv")
        self.backdate_missing(self.gone, gone_pending)
        # A row labelled by an older build has no missing_since: never purgeable.
        with self.s.db_lease() as db:
            db._con.execute("UPDATE files SET missing_since = NULL WHERE path = ?", (gone_pending,))
            db._con.commit()
            roots = db._resolved_roots([self.base])
            identity = db._load_json_state("watch_root_identity")
            now = datetime.now(timezone.utc)
            row_gone, row_pending = db.get_file(self.gone), db.get_file(gone_pending)
            self.assertEqual(db._purge_eligible(row_pending, roots, identity, now),
                             (False, "missing since unknown (labelled before this build, restored, or voided by a library remount — the record is kept until its file is seen present again)"))
            self.assertEqual(db._purge_eligible(row_gone, db._resolved_roots([]), identity, now),
                             (False, "no watch folder configured"))
            self.assertEqual(db._purge_eligible(row_gone, db._resolved_roots(["/elsewhere"]), identity, now),
                             (False, "outside every watch folder"))
            with patch.object(Database, "_probe_root", staticmethod(lambda r: ["0:0", "/gone"])):
                self.assertEqual(db._purge_eligible(row_gone, roots, identity, now),
                                 (False, "watch root identity not trusted"))
                # … and the purge itself removes nothing in that state.
                result = db.purge_missing_files([self.base])
                self.assertEqual((result["removed"], len(result["refused"])), ([], 2))
            with patch.object(Database, "_probe_root", staticmethod(lambda r: None)):
                self.assertEqual(db._purge_eligible(row_gone, roots, identity, now),
                                 (False, "watch root unreachable"))
            # A freshly labelled row (recent missing_since) is refused first.
            fresh = dict(row_gone, missing_since=datetime.now(timezone.utc).isoformat())
            self.assertEqual(db._purge_eligible(fresh, db._resolved_roots([]), identity, now),
                             (False, "missing for less than 7 days"))
        self.assertEqual(len(self.with_db(lambda db: db.list_missing_files())), 2)

    def test_purge_holds_the_per_path_scan_lock_and_respects_a_row_revision_change(self):
        # A scanner holding the per-file lock → the row is refused (never
        # deleted from under a scan); a row rewritten meanwhile (revision
        # moved) → the compare-and-delete refuses.
        self.sweep()
        gone_pending = os.path.join(self.base, "gone-pending.mkv")
        self.backdate_missing(self.gone, gone_pending)
        cfg = config_module.Config()
        with scanner._scan_lock(scanner._file_lock_name(gone_pending), cfg):
            result = self.with_db(lambda db: db.purge_missing_files([self.base]))
        self.assertEqual([os.path.basename(p) for p, _ in result["refused"]], ["gone-pending.mkv"])
        self.assertEqual(dict(result["refused"])[gone_pending], "a scan of this file is running")
        self.assertEqual([os.path.basename(r["path"]) for r in self.with_db(lambda db: db.list_missing_files())],
                         ["gone-pending.mkv"], "self.gone was removed, gone-pending kept")
        # Revision changed between the listing and the delete: refuse.
        row = self.with_db(lambda db: db.get_file(gone_pending))
        real_lock = database_module.scan_lock

        def racing_lock(base, name):
            with self.s.db_lease() as db:
                db.set_review_state(gone_pending, "approved", source="user")
            return real_lock(base, name)

        with patch.object(database_module, "scan_lock", racing_lock):
            result = self.with_db(lambda db: db.purge_missing_files([self.base]))
        self.assertEqual(dict(result["refused"])[gone_pending], "row changed during cleanup")
        self.assertIsNotNone(self.with_db(lambda db: db.get_file(gone_pending)))

    def test_purge_fresh_stats_and_keeps_rows_whose_file_is_back_or_unconfirmable(self):
        self.sweep()
        gone_pending = os.path.join(self.base, "gone-pending.mkv")
        self.backdate_missing(self.gone, gone_pending)
        # gone-approved came back since the labelling …
        Path(self.gone).write_bytes(b"x")
        # … and gone-pending cannot be checked right now (EIO on the mount).
        real_stat = os.stat

        def flaky(path, *a, **k):
            if os.fspath(path) == gone_pending:
                raise OSError(errno.EIO, os.strerror(errno.EIO))
            return real_stat(path, *a, **k)
        with patch.object(database_module.os, "stat", flaky):
            r = self.purge()
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertEqual(r.get_json()["removed"], 0)
        self.assertEqual(r.get_json()["skipped"], 2)
        self.assertEqual({x["reason"] for x in r.get_json()["refused"]},
                         {"file is present", "stat indeterminate (EIO)"})
        self.assertEqual(len(self.with_db(lambda db: db.list_missing_files())), 2)
        # Unpatched: only the row whose file is really gone goes.
        r = self.purge()
        self.assertEqual(r.get_json()["removed"], 1)
        self.assertEqual(self.get(self.gone)["status"], "missing")   # back → not deleted

    def test_purge_never_deletes_a_legacy_sheet_shared_with_a_live_path(self):
        vcs = Path(config_module.Config().OUTPUT_DIR)
        vcs.mkdir(parents=True, exist_ok=True)
        a = os.path.join(self.base, "show", "episode.mkv")
        b = os.path.join(self.base, "other", "episode.mkv")
        Path(a).parent.mkdir(parents=True)
        Path(a).write_bytes(b"x")
        Path(b).parent.mkdir(parents=True)
        Path(b).write_bytes(b"x")
        legacy = vcs / "episode.jpg"                  # pre-hash sheet, same stem
        legacy.write_bytes(b"jpg")
        with self.s.db_lease() as db:
            db.upsert_file(a, "episode.mkv", 1, 1.0, status="ok", review_state="approved")
            db.upsert_file(b, "episode.mkv", 1, 1.0, status="ok", review_state="approved")
        self.trust()
        Path(a).unlink()                               # A gone, B alive
        self.sweep_once(); self.sweep_once()
        self.assertEqual(self.get(a)["status"], "missing")
        self.assertEqual(self.get(b)["status"], "ok")
        self.backdate_missing(a, self.gone, os.path.join(self.base, "gone-pending.mkv"))
        r = self.purge()
        self.assertEqual(r.get_json()["removed"], 3)   # a + the two pre-existing missing rows
        self.assertTrue(legacy.exists(), "shared legacy sheet belongs to B as well")
        # Display still resolves it for B; deletion would have been wrong.
        self.assertEqual([s_["filename"] for s_ in self.client.get("/api/sheets?state=approved").get_json()
                          if s_["source_path"] == b], ["episode.jpg"])
        # With B gone too (and 7 days), the sheet is unambiguously A/B's and may go.
        Path(b).unlink()
        self.sweep_once(); self.sweep_once()
        self.backdate_missing(b)
        r = self.purge()
        self.assertEqual(r.get_json()["removed"], 1)
        self.assertFalse(legacy.exists())

    def test_stem_lookup_never_lets_a_missing_row_shadow_an_active_one(self):
        a = os.path.join(self.base, "show", "episode.mkv")
        b = os.path.join(self.base, "other", "episode.mkv")
        with self.s.db_lease() as db:
            db.upsert_file(a, "episode.mkv", 1, 1.0, status="ok", review_state="pending")
            db.upsert_file(b, "episode.mkv", 1, 1.0, status="ok", review_state="pending")
            db._con.execute("UPDATE files SET status='missing', updated_at='2999-01-01T00:00:00+00:00' "
                            "WHERE path=?", (a,))
            db._con.commit()
            # a is the MOST RECENT row by updated_at but it is missing: the
            # active row wins.
            self.assertEqual(db.find_file_by_stem("episode")["path"], b)
            db.delete_file(b)
            self.assertIsNone(db.find_file_by_stem("episode"), "only a missing row matches: not found")
        # An action on a stem that only matches a missing row is refused,
        # instead of producing a hidden 'rejected' row no tab lists.
        r = self.client.post("/api/sheets/reject", json={"stem": "episode"},
                             headers={"X-CSRF-Token": self.csrf})
        self.assertEqual(r.status_code, 409)
        self.assertEqual(r.get_json()["failed"], [["episode", "not found"]])
        self.assertEqual(self.get(a)["review_state"], "pending")

    def test_db_clean_applies_the_same_protection_as_the_purge(self):
        # Round-2 fix 1 (probe: /api/db/clean was a second deletion path that
        # bypassed the outage protection). It now removes exactly the rows
        # the purge would: labelled missing ≥ 7 days, still a confirmed
        # ENOENT, trusted root. Absent-but-unlabelled, out-of-watch,
        # sheet-less and quarantined rows are kept.
        vcs = Path(config_module.Config().OUTPUT_DIR)
        vcs.mkdir(parents=True, exist_ok=True)
        a = os.path.join(self.base, "show", "episode.mkv")
        b = os.path.join(self.base, "other", "episode.mkv")
        Path(a).parent.mkdir(parents=True)
        Path(a).write_bytes(b"x")
        Path(b).parent.mkdir(parents=True)
        Path(b).write_bytes(b"x")
        legacy = vcs / "episode.jpg"
        legacy.write_bytes(b"jpg")
        outside = "/elsewhere/outside.mkv"
        with self.s.db_lease() as db:
            db.upsert_file(a, "episode.mkv", 1, 1.0, status="ok", review_state="approved")
            db.upsert_file(b, "episode.mkv", 1, 1.0, status="ok", review_state="approved")
            db.upsert_file(outside, "outside.mkv", 1, 1.0, status="ok", review_state="approved")
            result = db.clean_missing_files([self.base], output_dir=str(vcs))
        # 5 absent rows (not labelled), a/b present without sheets, outside
        # the roots: all kept. Nothing is deleted on a bare "file absent now".
        self.assertEqual((result["records"], result["sheets"]), (0, 0))
        self.assertEqual(result["refused"], 0, "nothing labelled missing yet: nothing to judge")
        self.assertEqual(len(self.with_db(lambda db: db.list_files())), 9)
        self.assertTrue(legacy.exists())
        # Unconfigured roots never turn into a mass deletion either.
        Path(a).unlink()
        self.trust(); self.sweep_once(); self.sweep_once()
        self.backdate_missing(a)
        with self.s.db_lease() as db:
            result = db.clean_missing_files([], output_dir=str(vcs))
        self.assertEqual(result, {"records": 0, "sheets": 0, "refused": 3},
                         "every labelled row refused while no root is configured")
        self.assertIsNotNone(self.with_db(lambda db: db.get_file(a)))
        # Configured and trusted: a goes (legacy sheet kept while b lives),
        # and the route reports the same numbers.
        r = self.client.post("/api/db/clean", headers={"X-CSRF-Token": self.csrf})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        # a is purgeable; the two freshly labelled rows are refused (too recent).
        self.assertEqual(r.get_json(), {"status": "ok", "removed": 1, "sheets": 0, "refused": 2})
        self.assertIsNone(self.with_db(lambda db: db.get_file(a)))
        self.assertTrue(legacy.exists())
        self.assertIsNotNone(self.with_db(lambda db: db.get_file(outside)))
        self.assertEqual(len(self.with_db(lambda db: db.list_files())), 8)
        # CSRF is enforced like every other state-changing route.
        self.client2 = self.s.app.test_client()
        r = self.client2.post("/api/db/clean", headers={"X-CSRF-Token": self.csrf})
        self.assertIn(r.status_code, (401, 403))

    def test_restore_rejects_unknown_status_values(self):
        stage = os.path.join(_BASE, "stage-status.db")

        def build(status):
            for suffix in ("", "-wal", "-shm", "-upload", "-upload-wal", "-upload-shm"):
                try:
                    os.unlink(stage + suffix)
                except FileNotFoundError:
                    pass
            src = Database(stage)
            src.upsert_file("/tv/x.mkv", "x.mkv", 1, 1.0, status=status, review_state="approved")
            src.close()

        build("vanished")                   # a value this build does not know
        with self.assertRaises(RuntimeError):
            self.s._import_backup_to_stage(stage, None, None)
        # The known values, including the new 'missing', import fine.
        build("missing")
        self.s._import_backup_to_stage(stage, None, None)
        staged = Database(stage)
        self.assertEqual(staged.get_file("/tv/x.mkv")["status"], "missing")
        staged.close()

    def test_restore_refuses_while_a_scanner_holds_admission_and_pauses_launches(self):
        # Round-4 fix 2: a scanner holds the SHARED admission claim; the
        # restore's EXCLUSIVE one cannot be granted within the bounded wait
        # → 409, nothing staged, no marker. The /proc sample is a diagnostic
        # that only shapes the message and the courtesy pause hint.
        self.s.RESTORE_ADMISSION_WAIT_SECONDS, saved = 0.3, self.s.RESTORE_ADMISSION_WAIT_SECONDS
        try:
            with fileops.admission_shared(_BASE) as shared:
                self.assertTrue(shared, "the test plays a scanner mid-work")
                with patch.object(poller, "scanner_processes", return_value=[4242], create=True):
                    r = self.client.post("/api/backup/restore/db",
                                         data={"file": (io.BytesIO(b"SQLite format 3\x00"), "x.db")},
                                         headers={"X-CSRF-Token": self.csrf}, content_type="multipart/form-data")
        finally:
            self.s.RESTORE_ADMISSION_WAIT_SECONDS = saved
        self.assertEqual(r.status_code, 409, r.get_data(as_text=True))
        self.assertIn("hold the admission barrier", r.get_json()["message"])
        self.assertIn("paused", r.get_json()["message"])
        with self.s.db_lease() as db:
            until = db.get_poller_state("poller_pause_until")
            self.assertIsNone(db.get_poller_state("restore_in_progress"),
                              "a refused restore never sets the marker")
        self.assertIsNotNone(until)
        self.assertGreater(datetime.fromisoformat(until), datetime.now(timezone.utc))
        # Shared claims held but no scanner visible in /proc: the same
        # refusal — round-5b fix 2: the pause follows the shared claims
        # (the probe proves them), not the /proc sample, and the message
        # carries no visibility diagnostic it cannot back.
        self.s.RESTORE_ADMISSION_WAIT_SECONDS = 0.0
        try:
            with fileops.admission_shared(_BASE) as shared, \
                    patch.object(poller, "scanner_processes", return_value=[], create=True):
                self.assertTrue(shared)
                r = self.client.post("/api/backup/restore/db",
                                     data={"file": (io.BytesIO(b"SQLite format 3\x00"), "x.db")},
                                     headers={"X-CSRF-Token": self.csrf}, content_type="multipart/form-data")
        finally:
            self.s.RESTORE_ADMISSION_WAIT_SECONDS = saved
        self.assertEqual(r.status_code, 409, r.get_data(as_text=True))
        self.assertIn("hold the admission barrier", r.get_json()["message"])
        self.assertNotIn("visible in /proc", r.get_json()["message"])
        with self.s.db_lease() as db:
            self.assertIsNotNone(db.get_poller_state("poller_pause_until"),
                                 "shared claims held: the pause hint is still written")

    def test_restore_refuses_while_a_scanner_process_is_visible_but_holds_no_claim(self):
        # The /proc sample is a DIAGNOSTIC since round-4 fix 2: a visible
        # scanner.py that holds no admission claim (older build, foreign
        # deployment) does not refuse the restore — the per-file lock probe
        # is its net. A 16-byte header is not a database, so the admitted
        # restore fails at staging (500) rather than being refused (409).
        with patch.object(poller, "scanner_processes", return_value=[4242], create=True):
            r = self.client.post("/api/backup/restore/db",
                                 data={"file": (io.BytesIO(b"SQLite format 3\x00"), "x.db")},
                                 headers={"X-CSRF-Token": self.csrf}, content_type="multipart/form-data")
        self.assertEqual(r.status_code, 500, r.get_data(as_text=True))
        with self.s.db_lease() as db:
            self.assertIsNone(db.get_poller_state("restore_in_progress"), "lifted on failure")
            self.assertIsNone(db.get_poller_state("poller_pause_until"), "no pause hint")

    def test_restore_refuses_while_a_scan_lock_is_held(self):
        # Round-2 fix 4: a scanner holding a per-file (or full-scan) lock is
        # mid-work even when /proc cannot see it.
        cfg = config_module.Config()
        backup = os.path.join(_BASE, "lock-backup.db")
        for suffix in ("", "-wal", "-shm"):
            try:
                os.unlink(backup + suffix)
            except FileNotFoundError:
                pass
        src = Database(backup); src.set_poller_state("k", "v"); src.close()
        with scanner._scan_lock(scanner._file_lock_name("/some/file.mkv"), cfg):
            with patch.object(poller, "scanner_processes", return_value=[]):
                r = self.client.post("/api/backup/restore/db", data={"file": (io.BytesIO(open(backup, "rb").read()), "b.db")},
                                     headers={"X-CSRF-Token": self.csrf}, content_type="multipart/form-data")
        self.assertEqual(r.status_code, 409, r.get_data(as_text=True))
        self.assertIn("1 scan lock(s) held", r.get_json()["message"])
        with self.s.db_lease() as db:
            self.assertIsNone(db.get_poller_state("restore_in_progress"))

    def _backup_bytes(self, name="quiesce-backup.db"):
        path = os.path.join(_BASE, name)
        for suffix in ("", "-wal", "-shm"):
            try:
                os.unlink(path + suffix)
            except FileNotFoundError:
                pass
        src = Database(path)
        src.upsert_file("/tv/x.mkv", "x.mkv", 1, 1.0, status="ok", review_state="approved")
        src.set_poller_state("restore_in_progress", "2999-01-01T00:00:00+00:00")   # never published
        src.close()
        with open(path, "rb") as fh:
            return fh.read()

    def test_restore_quiesces_scanners_before_staging_and_lifts_it_after_publication(self):
        seen = {}
        orig = self.s._import_backup_to_stage

        def stage(*a):
            seen["during"] = self.with_db(lambda db: db.restore_in_progress())
            orig(*a)

        with patch.object(self.s, "_import_backup_to_stage", stage), \
                patch.object(poller, "scanner_processes", return_value=[]):
            r = self.client.post("/api/backup/restore/db", data={"file": (io.BytesIO(self._backup_bytes()), "b.db")},
                                 headers={"X-CSRF-Token": self.csrf}, content_type="multipart/form-data")
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertTrue(seen["during"], "the marker is visible to scanners while staging")
        with self.s.db_lease() as db:
            self.assertFalse(db.restore_in_progress(), "lifted after publication")
            self.assertIsNone(db.get_poller_state("restore_in_progress"),
                              "and never imported from the backup")
            self.assertEqual(db.get_file("/tv/x.mkv")["review_state"], "approved")

    def test_failed_restore_lifts_the_quiesce(self):
        with patch.object(self.s, "_import_backup_to_stage", side_effect=RuntimeError("boom")), \
                patch.object(poller, "scanner_processes", return_value=[]):
            r = self.client.post("/api/backup/restore/db", data={"file": (io.BytesIO(self._backup_bytes()), "b.db")},
                                 headers={"X-CSRF-Token": self.csrf}, content_type="multipart/form-data")
        self.assertEqual(r.status_code, 500, r.get_data(as_text=True))
        with self.s.db_lease() as db:
            self.assertFalse(db.restore_in_progress())
            self.assertIsNone(db.get_poller_state("restore_in_progress"))

    def test_restore_drops_transient_state_from_the_backup(self):
        with patch.object(poller, "scanner_processes", return_value=[]):
            r = self.client.post("/api/backup/restore/db", data={"file": (io.BytesIO(self._backup_bytes("transient.db")), "b.db")},
                                 headers={"X-CSRF-Token": self.csrf}, content_type="multipart/form-data")
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        with self.s.db_lease() as db:
            for key in ("restore_in_progress", "poller_pause_until", "missing_candidates", "scan_pid"):
                self.assertIsNone(db.get_poller_state(key), key)

    def test_operator_verdict_through_the_route_is_bound_to_the_rows_scan_hash(self):
        # The approve route records verdict_hash = the row's scan_hash (the
        # analysed bytes), never the file's current bytes.
        p = os.path.join(self.base, "pending.mkv")
        Path(p).write_bytes(b"ORIGINAL-BYTES")
        st = os.stat(p)
        h = scanner.partial_content_hash(Path(p))
        with self.s.db_lease() as db:
            db.upsert_file(p, "pending.mkv", st.st_size, st.st_mtime, status="ok",
                           review_state="pending", scan_hash=h)
        Path(p).write_bytes(b"REPLACED-BYTES")           # swapped after the scan
        r = self.client.post("/api/sheets/approve", json={"stem": "pending"},
                             headers={"X-CSRF-Token": self.csrf})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        row = self.get(p)
        self.assertEqual((row["review_state"], row["state_source"]), ("approved", "user"))
        self.assertEqual(row["verdict_hash"], h)
        self.assertNotEqual(row["verdict_hash"], scanner.partial_content_hash(Path(p)))
        # The next arr event therefore treats the replacement as new media.
        with patch.object(scanner, "generate_vcs", lambda *a, **k: True), \
                patch.object(scanner, "analyse_video_file", lambda *a, **k: {"flagged": False, "labels": [], "max_conf": 0.0}), \
                patch.object(scanner, "_send_webhook", lambda *a, **k: None), \
                self.assertLogs(scanner.log, level="INFO"):
            with self.s.db_lease() as db:
                status = scanner.process_one(Path(p), db, "sonarr", force=True)
        self.assertEqual(status, "processed")
        self.assertEqual(self.get(p)["state_source"], "auto")


if __name__ == "__main__":
    unittest.main()
