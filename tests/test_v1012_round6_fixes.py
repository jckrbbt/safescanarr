"""tests/test_v1012_round6_fixes.py — v1.0.12 round 6 (docs/v1.0.12-round6-request.md).

  item 1  the filesystem action boundary: replacement during a cross-device
          copy keeps both files and marks the row
          replacement_arrived_during_move; two concurrent quarantines of
          the same basename both survive; publication is no-clobber;
          a copy failure rolls back leaving nothing
  item 2  operator decisions delivered after the scan (queued:true, never
          409) — the arrival-at-original-path restore to ``name
          (restored).ext``, the exact locked path, and the arr reject flow
          gated on moved-by-us + the arr's own record matching the
          analyzed size
  item 3  backing-mount evidence recorded while the media is present: a
          nested-mount outage BETWEEN observations authorizes nothing
  item 4  lifecycle ownership: _drop removes and closes under the
          lifecycle lock, a shutdown-detached job is never closed twice,
          and the scheduler asks the owner instead of Popen.poll()
  item 5  admission/launch contract: requeue takes admission before any DB
          or source lookup; scan status/stop PID writes participate in
          admission
  item 6  the purge is bound to the confirmed rows (path + revision)
  item 7  invalid-id skips are counted apart from the skips among the
          unique new ids
"""

import errno
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from test_v1012_round4_fixes import (   # noqa: F401  (shared fixtures/helpers)
    _BASE, REPO, Database, ScannerFixture, WebCase, config_module,
    database_module, fileops, fresh_db, poller, scanner, write_config,
)
from mountfake import fake_mounts   # shared fake mount topology (round 7)


# ── item 1: no media loss at the filesystem action boundary ───────────
class FsBoundaryTests(unittest.TestCase):

    def setUp(self):
        self.fx = ScannerFixture(_BASE, "clip.mkv", content=b"ANALYZED" + b"y" * 4096)
        write_config(zone_quarantine=0.5)

    def tearDown(self):
        self.fx.close()
        shutil.rmtree(self.fx.watch, ignore_errors=True)
        shutil.rmtree(self.fx.q, ignore_errors=True)

    def _stubs(self, score=0.7):
        return self.fx.stubs(score=score)

    def _exdev_for_src(self):
        # Round 8: the publication is the no-replace step (_move_noreplace),
        # so the kernel's cross-device answer is simulated there; the
        # owned-aside capture is a plain rename within the source directory
        # and goes through untouched.
        real = fileops._move_noreplace

        def seam(a, b, *args, **kwargs):
            if os.fspath(a) == str(self.fx.video) \
                    and Path(os.fspath(b)).parent != self.fx.video.parent:
                raise OSError(errno.EXDEV, "cross-device link")
            return real(a, b, *args, **kwargs)
        return seam

    def test_replacement_during_a_cross_device_copy_keeps_both_and_marks_the_row(self):
        # The reviewer's probe: the copy publishes, then a replacement lands
        # at the source path. The old code unlinked whatever sat at the name
        # and the replacement vanished. Round 6: the replacement stays, the
        # verified copy stays in quarantine, and the row is marked for a
        # re-scan with replacement_arrived_during_move naming the copy.
        replacement = b"NEW ARRIVAL" + os.urandom(100)
        real_copy = fileops._copy_from_fd

        def swap_in_a_replacement(fd, size, staging, st):
            real_copy(fd, size, staging, st)
            cand = self.fx.watch / "incoming"
            cand.write_bytes(replacement)
            cand.replace(self.fx.video)          # the replacement lands after publication

        with patch.object(fileops, "_move_noreplace", side_effect=self._exdev_for_src()), \
                patch.object(fileops, "_copy_from_fd", swap_in_a_replacement), \
                self._stubs()[0], self._stubs()[1], self._stubs()[2], \
                self.assertLogs(scanner.log, level="ERROR") as ctx:
            status = scanner.process_one(self.fx.video, self.fx.db, "sonarr", force=True)
        self.assertEqual(status, "error")
        row = self.fx.row()
        self.assertEqual((row["status"], row["review_state"]), ("error", "pending"))
        self.assertEqual(self.fx.video.read_bytes(), replacement,
                         "the replacement is in place — never unlinked")
        self.assertIn("replacement_arrived_during_move", " ".join(ctx.output))
        errs = [e[0] for e in self.fx.db._con.execute(
            "SELECT message FROM errors WHERE path = ?", (str(self.fx.video.resolve()),)).fetchall()]
        self.assertTrue(any("replacement_arrived_during_move" in e for e in errs), errs)
        self.assertTrue(any("quarantine at" in e for e in errs), errs)
        copies = list(self.fx.q.iterdir())
        self.assertEqual(len(copies), 1, "the verified copy stays in quarantine")
        self.assertEqual(copies[0].read_bytes(), self.fx.content)

    def test_two_concurrent_quarantines_with_the_same_basename_both_survive(self):
        # The reviewer's probe: two different files with the same basename
        # used to copy into one shared ``same.mkv.sspart`` and one payload
        # was lost. Round 6: unique staging (hash of the full source path +
        # random suffix) and O_CREAT|O_EXCL publication keep BOTH.
        a = self.fx.watch / "a" / "same.mkv"
        b = self.fx.watch / "b" / "same.mkv"
        for path, tag in ((a, b"AAA" * 1024), (b, b"BBB" * 1024)):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(tag)
        gate = threading.Barrier(2, timeout=5)
        real_copy = fileops._copy_from_fd

        def slow_copy(fd, size, staging, st):
            gate.wait(2)                           # both staging files exist at once
            real_copy(fd, size, staging, st)

        real_move = fileops._move_noreplace

        def exdev_out_of_watch(s, d, *args, **kwargs):
            if (os.fspath(s).startswith(str(self.fx.watch) + os.sep)
                    and Path(os.fspath(d)).parent != Path(os.fspath(s)).parent):
                raise OSError(errno.EXDEV, "cross-device link")
            return real_move(s, d, *args, **kwargs)

        moved = {}

        def move(path):
            analyzed = scanner.AnalyzedFile(path)
            try:
                moved[path] = scanner._bound_relocate(path, analyzed, self.fx.q)
            finally:
                analyzed.close()

        with patch.object(fileops, "_move_noreplace", exdev_out_of_watch), \
                patch.object(fileops, "_copy_from_fd", slow_copy):
            threads = [threading.Thread(target=move, args=(p,)) for p in (a, b)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(10)
        self.assertFalse(any(t.is_alive() for t in threads))
        self.assertEqual(len(moved), 2)
        payloads = sorted(c.read_bytes() for c, _ in moved.values())
        self.assertEqual(payloads, [b"AAA" * 1024, b"BBB" * 1024],
                         "both versions survive; neither clobbered")
        names = sorted(c.name for c, _ in moved.values())
        self.assertEqual(len(set(names)), 2, "distinct published names")
        self.assertFalse(a.exists() and b.exists(), "the sources were removed")
        self.assertFalse([p for p in self.fx.q.iterdir() if p.name.endswith(".sspart")],
                         "no staging leftovers")

    def test_publication_collision_never_clobbers_an_occupied_name(self):
        precious = b"PRECIOUS-EXISTING"
        self.fx.q.mkdir(parents=True, exist_ok=True)
        (self.fx.q / "clip.mkv").write_bytes(precious)
        with self._stubs()[0], self._stubs()[1], self._stubs()[2]:
            status = scanner.process_one(self.fx.video, self.fx.db, "sonarr", force=True)
        self.assertEqual(status, "processed")
        self.assertEqual((self.fx.q / "clip.mkv").read_bytes(), precious,
                         "the pre-existing quarantine file is untouched")
        row = self.fx.row()
        moved = Path(row["quarantine_path"])
        self.assertNotEqual(moved.name, "clip.mkv")
        self.assertEqual(moved.read_bytes(), self.fx.content)

    def test_copy_failure_preserves_the_captured_file(self):
        # Round-8 fix 1 (round 7 rolled the captured file back): a failure
        # after the capture PRESERVES the analyzed bytes under their owned
        # recovery name — never a put-back that could collide, never an
        # unlink — the error names it, nothing is published, and the scan
        # records where the media is.
        def enospc(fd, size, staging, st):
            raise OSError(errno.ENOSPC, "no space left")

        notices, captured = [], []
        with patch.object(fileops, "_move_noreplace", side_effect=self._exdev_for_src()), \
                patch.object(fileops, "_copy_from_fd", enospc), \
                self._stubs()[0], self._stubs()[1], self._stubs()[2], \
                self.assertLogs(fileops.log, level="ERROR") as ctx:
            status = scanner.process_one(self.fx.video, self.fx.db, "sonarr", force=True)
        self.assertEqual(status, "error")
        aside = [p for p in self.fx.watch.iterdir() if p.name.startswith(fileops.ASIDE_PREFIX)]
        self.assertEqual([p.read_bytes() for p in aside], [self.fx.content],
                         "the analyzed file is PRESERVED under its recovery name")
        self.assertIn(str(aside[0]), " ".join(ctx.output))
        self.assertFalse(self.fx.q.exists() and list(self.fx.q.iterdir()),
                         "nothing in quarantine, no staging")
        row = self.fx.row()
        self.assertEqual((row["status"], row["media_path"]), ("error", str(aside[0])),
                         "the row records where the analyzed bytes are")
        errs = [e[0] for e in self.fx.db._con.execute(
            "SELECT message FROM errors WHERE path = ?", (str(self.fx.video.resolve()),)).fetchall()]
        self.assertTrue(any(str(aside[0]) in e for e in errs), errs)
        self.assertFalse(self.fx.video.exists(), "the original name is free")


# ── item 2: operator decisions, the arrival at the original path, arr ──
class OperatorDecisionTests(WebCase):

    def setUp(self):
        super().setUp()
        self.server_db = self.s.get_db()
        self.fx = ScannerFixture(_BASE, db=self.server_db)

    def tearDown(self):
        self.fx.close()
        self.s.release_db(self.server_db)
        shutil.rmtree(self.fx.watch, ignore_errors=True)
        shutil.rmtree(self.fx.q, ignore_errors=True)
        super().tearDown()

    def test_approve_restores_to_a_restored_sibling_when_an_arrival_occupies_the_original(self):
        # Round-6 fix 2: an approval restores to the ORIGINAL path; a new
        # arrival that occupies it gets a ``name (restored).ext`` sibling and
        # the actual path is REPORTED (in the response and on the row).
        self.fx.q.mkdir(parents=True, exist_ok=True)
        q = self.fx.q / "clip.mkv"
        q.write_bytes(self.fx.content)
        path = str(self.fx.video.resolve())
        with self.s.db_lease() as db:
            db.upsert_file(path, "clip.mkv", len(self.fx.content), q.stat().st_mtime,
                           status="ok", review_state="quarantined", state_source="auto",
                           quarantine_path=str(q), scan_hash=scanner.partial_content_hash(q))
            db.set_review_state(path, "quarantined", quarantine_path=str(q), source="auto")
        arrival = b"FRESH ARRIVAL" + os.urandom(64)
        self.fx.video.write_bytes(arrival)         # a new file took the original path
        r = self.client.post("/api/sheets/approve", json={"stem": "clip"}, headers=self.hdr)
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        body = r.get_json()
        self.assertEqual(body["approved"], ["clip"])
        restored = body.get("restored") or []
        self.assertEqual(len(restored), 1, body)
        restored_to = restored[0]["restored_to"]
        self.assertEqual(Path(restored_to).name, "clip (restored).mkv")
        self.assertEqual(Path(restored_to).read_bytes(), self.fx.content)
        self.assertEqual(self.fx.video.read_bytes(), arrival,
                         "the arrival stays at the original path")
        row = dict(self.with_db(lambda db: db.get_file(path)))
        self.assertEqual((row["review_state"], row["quarantine_path"]), ("approved", None))
        errs = [e[0] for e in self.with_db(lambda db: db._con.execute(
            "SELECT message FROM errors WHERE path = ?", (path,)).fetchall())]
        self.assertTrue(any("restored to" in e and restored_to in e for e in errs), errs)

    def test_the_action_rereads_the_exact_locked_path_not_the_latest_stem_row(self):
        # Round-6 fix 2: the row is re-read BY PATH under the lock — a
        # newer row of the same stem that appears while the lock is waited
        # for can never receive the action meant for the locked path.
        q = self.fx.q / "clip.mkv"
        q.parent.mkdir(parents=True, exist_ok=True)
        q.write_bytes(self.fx.content)
        older = str(self.fx.video.resolve())
        newer = str((self.fx.watch / "clip.mp4").resolve())
        with self.s.db_lease() as db:
            db.upsert_file(older, "clip.mkv", 1, 1.0, status="ok",
                           review_state="quarantined", state_source="auto",
                           quarantine_path=str(q))
            db.upsert_file(newer, "clip.mp4", 1, 1.0, status="ok",
                           review_state="pending", state_source="auto")

        def drifting(db_, stem):
            # The first lookup selects the quarantined .mkv row (as the
            # operator saw it); a same-stem row that becomes the newest
            # one in the meantime must not receive the action.
            if not hasattr(drifting, "first"):
                drifting.first = True
                return db_.get_file(older)
            return db_.get_file(newer)

        with patch.object(Database, "find_file_by_stem", drifting):
            r = self.client.post("/api/sheets/approve", json={"stem": "clip"}, headers=self.hdr)
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertEqual(r.get_json()["approved"], ["clip"])
        row, other = (self.with_db(lambda db: db.get_file(p)) for p in (older, newer))
        self.assertEqual((row["review_state"], row["state_source"]), ("approved", "user"),
                         "the action was applied to the LOCKED path")
        self.assertEqual((other["review_state"], other["state_source"]), ("pending", "auto"),
                         "the newer same-stem row never received the action")
        restored_sibling = Path(older).with_name("clip (restored).mkv")
        self.assertEqual(restored_sibling.read_bytes(), self.fx.content,
                         "the original path was occupied; the copy restored beside it")
        self.assertEqual(Path(older).read_bytes(), self.fx.content,
                         "the file already at the locked path was untouched")

    def test_arr_delete_is_issued_only_for_media_moved_by_safe_scanarr(self):
        # Round-6 fix 2: the analyzed version merely ABSENT locally (not
        # moved by us) authorizes no arr call; a quarantine copy that is
        # gone (we moved it there) does.
        write_config(delete_on_reject=True, arr_blocklist_on_reject=True,
                     zone_auto_reject=0.6)
        cfg = config_module.Config()
        path = str(self.fx.video.resolve())
        self.fx.video.unlink()
        version = (len(self.fx.content), 1.0, "hash")
        with patch.object(scanner.arr, "reject_in_arr", return_value=[]) as arr, \
                self.assertLogs(scanner.log, level="INFO") as ctx:
            q, outcome, reports = scanner.action_reject(
                self.fx.video, cfg, self.fx.db, path, {},
                allow_delete=True, version=version, from_quarantine=False)
        self.assertIsNone(q)
        self.assertFalse(arr.called, "the file was merely absent: no arr call")
        self.assertTrue(any("absent locally and was not moved by SafeScanarr" in m
                            for m in ctx.output), ctx.output)
        # The analyzed version WAS moved by us (to quarantine) and the copy
        # is gone: the arr flow runs with the analyzed size.
        with patch.object(scanner.arr, "reject_in_arr", return_value=[]) as arr:
            q, outcome, reports = scanner.action_reject(
                self.fx.video, cfg, self.fx.db, path, {},
                allow_delete=True, version=version, from_quarantine=True)
        self.assertIsNone(q)
        arr.assert_called_once()
        self.assertEqual(arr.call_args.kwargs.get("expected_size"), len(self.fx.content))
        self.assertTrue(arr.call_args.kwargs.get("delete_file_in_arr"))
        self.assertEqual(arr.call_args.args[0], path)

    def test_arr_flow_is_skipped_when_the_arr_record_no_longer_matches(self):
        # Round-6 fix 2: the arr's file record is consulted against the
        # analyzed size before anything is issued; a different file at the
        # same path is neither deleted nor blocklisted.
        import arr as arr_module
        import threading as _t
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        requests_seen = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, obj, status=200):
                body = json.dumps(obj).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                requests_seen.append(("GET", self.path))
                if self.path.startswith("/api/v3/series"):
                    self._send([{"id": 1, "path": "/tv/Show"}])
                elif self.path.startswith("/api/v3/episodefile"):
                    self._send([{"id": 10, "path": "/tv/Show/clip.mkv", "size": 99999}])
                else:
                    self._send({})

            def do_DELETE(self):
                requests_seen.append(("DELETE", self.path))
                self._send({})

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        _t.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)
        cfg = SimpleNamespace(SONARR_API_KEY="k", RADARR_API_KEY=None,
                              SONARR_URL=f"http://127.0.0.1:{server.server_port}",
                              ARR_BLOCKLIST_ON_REJECT=True, ARR_SEARCH_AFTER_REJECT=False,
                              WEBHOOK_URL="")
        reports = arr_module.reject_in_arr("/tv/Show/clip.mkv", cfg,
                                           delete_file_in_arr=True, expected_size=42)
        self.assertEqual(len(reports), 1)
        self.assertFalse(reports[0]["file_deleted_in_arr"])
        self.assertFalse(reports[0]["blocklisted"])
        self.assertIn("does not match the analyzed size", reports[0]["reason"])
        self.assertFalse([r for r in requests_seen if r[0] == "DELETE"],
                         "no episodefile delete was issued")

    def test_stale_auto_reject_passes_the_analyzed_size_to_the_arr(self):
        write_config(delete_on_reject=True, arr_blocklist_on_reject=True,
                     quarantine_auto_reject_days=30)
        src = self.fx.watch / "stale.mkv"
        q_file = self.fx.q / "stale.mkv"
        self.fx.q.mkdir(parents=True, exist_ok=True)
        q_file.write_bytes(b"QUARANTINED" + b"z" * 32)
        st = q_file.stat()
        path = str(src.resolve())
        self.fx.db.upsert_file(path, "stale.mkv", st.st_size, st.st_mtime, status="ok",
                               review_state="pending",
                               scan_hash=scanner.partial_content_hash(q_file))
        self.fx.db.set_review_state(path, "quarantined", quarantine_path=str(q_file), source="auto")
        self.fx.db._con.execute("UPDATE files SET state_updated_at = ? WHERE path = ?",
                                ((datetime.now(timezone.utc) - timedelta(days=40)).isoformat(), path))
        self.fx.db._con.commit()
        with patch.object(scanner.arr, "reject_in_arr", return_value=[]) as arr, \
                self.fx.stubs()[0], self.fx.stubs()[1], self.fx.stubs()[2]:
            scanner.run_scan(self.fx.db)
        arr.assert_called_once()
        self.assertEqual(arr.call_args.kwargs.get("expected_size"), st.st_size)


# ── item 3: a nested-mount outage BETWEEN observations authorizes nothing ──
class EvidenceBetweenObservationsTests(unittest.TestCase):

    def setUp(self):
        self.base = Path(os.path.realpath(tempfile.mkdtemp(prefix="safescanarr-r6-ev-")))
        self.media = self.base / "media"
        self.nested = self.media / "nested"
        self.nested.mkdir(parents=True)
        Path(self.media, Database.ROOT_SENTINEL).write_bytes(b"ok\n")
        self.db, _ = fresh_db("r6-evidence.db")
        self.missing = str(self.nested / "gone.mkv")
        write_config(watch_folders=[str(self.media)], scan_schedule_enabled=False)
        Path(self.missing).write_bytes(b"media present on the nested mount")
        self.db.upsert_file(self.missing, "gone.mkv", 10, 1.0, status="ok",
                            review_state="approved", state_source="user")

    def tearDown(self):
        self.db.close()
        shutil.rmtree(self.base, ignore_errors=True)

    @staticmethod
    def table(with_nested, media, nested):
        mounts = [("/", "0:10", 10), (str(media), "0:11", 11)] + \
            ([(str(nested), "0:12", 12)] if with_nested else [])
        return staticmethod(lambda: list(mounts))

    def test_outage_between_observations_authorizes_nothing_on_either_route(self):
        nested_table = self.table(True, self.media, self.nested)
        outage_table = self.table(False, self.media, self.nested)
        # Present on the nested mount: evidence recorded; then it vanishes
        # and becomes a candidate while the nested mount is still up…
        with fake_mounts(nested_table):
            self.db.mark_missing_files([str(self.media)], "2025-01-01T00:00:00+00:00")
            Path(self.missing).unlink()
            for _ in range(Database.ROOT_IDENTITY_CONFIRM_SWEEPS):
                self.db.mark_missing_files([str(self.media)], "2025-01-01T00:00:00+00:00")
        # …the nested mount goes away BETWEEN observations, the label is
        # written under the outage, and the label carries the EVIDENCE
        # (the nested mount that verifiably backed the present media), not
        # the outage's mount table.
        with fake_mounts(outage_table):
            self.db.mark_missing_files([str(self.media)], "2025-01-02T00:00:00+00:00")
        row = self.db.get_file(self.missing)
        self.assertEqual(row["status"], "missing")
        self.assertEqual(json.loads(row["missing_mount"]), ["0:12", str(self.nested), 12])
        self.db._con.execute("UPDATE files SET missing_since = '2025-01-01T00:00:00+00:00'")
        self.db._con.commit()
        with fake_mounts(outage_table):
            purge = self.db.purge_missing_files([str(self.media)], now_iso="2025-01-09T00:00:00+00:00")
            clean = self.db.clean_missing_files([str(self.media)], now_iso="2025-01-09T00:00:00+00:00")
        self.assertEqual((len(purge["removed"]), clean["records"]), (0, 0))
        self.assertTrue(any("backing this path changed" in r for _, r in purge["refused"]),
                        purge["refused"])
        self.assertIsNotNone(self.db.get_file(self.missing))


# ── item 4: lifecycle ownership ────────────────────────────────────────
class LifecycleOwnershipTests(unittest.TestCase):

    def setUp(self):
        os.environ["BASE_DIR"] = _BASE
        poller._running.clear()
        poller._others.clear()
        poller.open_admission()
        self.log = os.path.join(_BASE, "r6-dispatch.log")

    def tearDown(self):
        for job in list(poller._running.values()) + list(poller._others):
            if isinstance(job.proc, subprocess.Popen) and job.proc.poll() is None:
                job.kill_group()
                job.proc.wait(timeout=5)
            job.close()
        poller._running.clear()
        poller._others.clear()
        poller.open_admission()

    def test_drop_removes_and_closes_under_the_lifecycle_lock(self):
        proc = SimpleNamespace(pid=1234)
        proc.poll = lambda: 0
        job = poller._Job(proc, "/tv/a.mkv", 0.0, 1, 1, None)
        poller._running["/tv/a.mkv"] = job
        seen = {}
        real_close = poller._Job.close

        def close(j):
            seen["close_locked"] = poller._lifecycle_lock.locked()
            return real_close(j)

        with patch.object(poller._Job, "close", close):
            poller._drop("/tv/a.mkv", job)
        self.assertEqual(seen, {"close_locked": True})
        self.assertNotIn("/tv/a.mkv", poller._running)

    def test_a_shutdown_detached_job_is_never_closed_twice(self):
        # The fd number is only ever closed once: shutdown detaches the job
        # (closes the pidfd), and a later _drop on the same job finds its
        # pidfd already None — no second close can hit a recycled fd number.
        fd = os.open(os.devnull, os.O_RDONLY)
        proc = SimpleNamespace(pid=1234)
        proc.poll = lambda: 0
        job = poller._Job(proc, "/tv/a.mkv", 0.0, 1, 1, None)
        job.pidfd = fd
        poller._running["/tv/a.mkv"] = job
        closed = []
        real_close = os.close

        def counting_close(fdnum, *a, **k):
            closed.append(fdnum)
            return real_close(fdnum, *a, **k)

        with patch.object(poller.os, "close", counting_close):
            poller.shutdown_dispatcher(stop_sweep=False)      # detaches and closes
            self.assertIn(fd, closed)
            poller._drop("/tv/a.mkv", job)                    # the late removal
        self.assertEqual(closed.count(fd), 1, "the fd number was closed exactly once")

    def test_the_scheduler_asks_the_owner_instead_of_a_raw_popen_poll(self):
        # Round-6 fix 4: entrypoint routes its running check through the
        # lifecycle owner; no raw Popen.poll() remains in the scheduler.
        source = Path(REPO, "entrypoint.py").read_text()
        self.assertIn("launcher_running", source,
                      "the scheduler must ask the lifecycle owner")
        self.assertNotIn("proc.poll()", source,
                         "the scheduler must not poll a child outside the owner")

    def test_launcher_running_polls_under_the_lifecycle_lock(self):
        script = Path(_BASE, "r6-sleeper.py")
        script.write_text("import time\ntime.sleep(30)\n")
        proc = poller.spawn_scanner([sys.executable, str(script)], self.log, "r6 sleeper")
        self.addCleanup(proc.wait)
        seen = {}
        real_poll = subprocess.Popen.poll

        def poll(p, *a, **k):
            seen["locked"] = poller._lifecycle_lock.locked()
            return real_poll(p, *a, **k)

        try:
            with patch.object(subprocess.Popen, "poll", poll):
                self.assertTrue(poller.launcher_running(proc))
        finally:
            proc.kill()
            proc.wait(timeout=5)
            for job in list(poller._others):
                job.close()
            poller._others.clear()
        self.assertEqual(seen, {"locked": True},
                          "the poll runs under the lifecycle lock")
        self.assertFalse(poller._lifecycle_lock.locked(), "released afterwards")


# ── item 5: admission/launch response contract ─────────────────────────
class AdmissionContractTests(WebCase):

    def test_requeue_takes_admission_before_any_row_or_source_lookup(self):
        # Round-6 fix 5: during a restore, a requeue is an explicit
        # 'deferred' EVEN for a stem with no record at all — the barrier is
        # checked before the DB and the source lookup, never after them.
        with patch.object(poller, "spawn_scanner") as spawn, \
                fileops.admission_exclusive(_BASE, 0) as excl:
            self.assertTrue(excl)
            r = self.client.post("/api/sheets/requeue", json={"stem": "no-such-stem"},
                                 headers=self.hdr)
            self.assertEqual(r.status_code, 409, r.get_data(as_text=True))
            body = r.get_json()
            self.assertEqual(body["status"], "deferred")
            self.assertIn("restore", body["message"])
        self.assertFalse(spawn.called)

    def test_scan_status_and_stop_registration_writes_participate_in_admission(self):
        # Round-6 fix 5: clearing the scan registration is a scan-affecting
        # write; while a restore holds the exclusive claim it is refused,
        # and the ACTIVE registration is then still reported (the stop is
        # retried once the restore finishes). Round 8: only the active
        # scan's own registration counts — a LAUNCH marker alone never
        # reads as running, during a restore or at any other time, and the
        # read-only answer during a restore is verified (its pid must be a
        # live scanner), never a stale or unverified value.
        with self.s.db_lease() as db:
            db.set_scan_pid(os.getpid())          # a launch marker: not proof of anything
            db.register_scan_active(os.getpid())  # the active scan's own registration
        with fileops.admission_exclusive(_BASE, 0) as excl:
            self.assertTrue(excl)
            with patch.object(self.s, "_pid_is_scanner", return_value=True):
                r = self.client.get("/api/scan/status")
                self.assertEqual(r.status_code, 200)
                self.assertTrue(r.get_json()["running"],
                                "the live registration is still reported during the restore")
                r = self.client.post("/api/scan/stop", headers=self.hdr)
                self.assertEqual(r.status_code, 409, r.get_data(as_text=True))
                self.assertIn("restore", r.get_json()["message"])
            # Unverified (the pid is not a scanner): never running, and
            # nothing is cleared while the restore holds admission.
            r = self.client.get("/api/scan/status")
            self.assertFalse(r.get_json()["running"])
            self.assertIsNotNone(self.with_db(lambda db: db.scan_active()))
        # The barrier lifted: the same stop clears the (now stale) registration.
        r = self.client.post("/api/scan/stop", headers=self.hdr)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["status"], "not_running")
        self.assertIsNone(self.with_db(lambda db: db.scan_active()))
        self.assertEqual(self.with_db(lambda db: db.get_scan_pid()), os.getpid(),
                         "the launch marker is not Stop's to clear")


# ── item 6: the purge is bound to the confirmed rows ────────────────────
class ConfirmedPurgeTests(WebCase):

    def setUp(self):
        super().setUp()
        self.base = Path(os.path.realpath(tempfile.mkdtemp(prefix="safescanarr-r6-purge-")))
        Path(self.base, Database.ROOT_SENTINEL).write_bytes(b"ok\n")
        write_config(watch_folders=[str(self.base)], scan_schedule_enabled=False)
        files = [self.base / "one.mkv", self.base / "two.mkv"]
        for p in files:
            p.write_bytes(b"gone")
            self.with_db(lambda db, p=p: db.upsert_file(
                str(p), p.name, 4, 1.0, status="ok", review_state="approved"))
        # One PRESENT observation seeds the backing-mount evidence; the file
        # then vanishes and the ordinary confirmation labels it.
        self.with_db(lambda db: db.mark_missing_files([str(self.base)]))
        for p in files:
            p.unlink()
        for _ in range(Database.ROOT_IDENTITY_CONFIRM_SWEEPS + 1):
            self.with_db(lambda db: db.mark_missing_files([str(self.base)]))
        self.assertEqual(len(self.with_db(lambda db: db.list_missing_files())), 2)
        with self.s.db_lease() as db:
            db._con.execute(
                "UPDATE files SET missing_since=? WHERE status='missing'",
                ((datetime.now(timezone.utc) - timedelta(days=8)).isoformat(),))
            db._con.commit()

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)
        super().tearDown()

    def _rows(self):
        return [{"path": r["source_path"], "revision": r["revision"], "incarnation": r["incarnation"]}
                for r in self.client.get("/api/sheets?state=missing", headers=self.hdr).get_json()]

    def test_the_purge_removes_only_the_confirmed_rows(self):
        rows = self._rows()
        self.assertEqual(len(rows), 2)
        one = [r for r in rows if r["path"].endswith("one.mkv")][0]
        two = [r for r in rows if r["path"].endswith("two.mkv")][0]
        r = self.client.post("/api/missing/purge", json={"rows": [one]}, headers=self.hdr)
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        body = r.get_json()
        self.assertEqual((body["removed"], body["skipped"]), (1, 1))
        reasons = [x["reason"] for x in body["refused"]]
        self.assertTrue(any("not among the rows confirmed" in x for x in reasons), reasons)
        # The unconfirmed row survives.
        self.assertIsNotNone(self.with_db(lambda db: db.get_file(two["path"])))
        # A revision the operator never saw authorizes nothing either.
        stale = dict(two)
        stale["revision"] = two["revision"] + 40
        r = self.client.post("/api/missing/purge", json={"rows": [stale]}, headers=self.hdr)
        body = r.get_json()
        self.assertEqual(body["removed"], 0)
        self.assertTrue(any("changed since the confirmation" in x["reason"]
                            for x in body["refused"]), body["refused"])
        # The full, current confirmation purges the survivor.
        r = self.client.post("/api/missing/purge", json={"rows": self._rows()}, headers=self.hdr)
        self.assertEqual(r.get_json()["removed"], 1)

    def test_a_purge_without_confirmed_rows_is_refused(self):
        for kw in ({}, {"json": {"rows": []}}, {"json": None}):
            r = self.client.post("/api/missing/purge", headers=self.hdr, **kw)
            self.assertEqual(r.status_code, 400, r.get_data(as_text=True))
            self.assertIn("confirmed rows", r.get_json()["message"])


# ── item 7: invalid-id skips counted apart ─────────────────────────────
class InvalidIdCountsTests(unittest.TestCase):

    def setUp(self):
        self.db, self.path = fresh_db("r6-hist.db")
        write_config(sonarr_api_key="k", watch_folders=["/tv"], poll_max_pages=20)
        # No stored cursors: a genuine first run, whose newest page is the
        # cold-start window.

    def tearDown(self):
        self.db.close()
        write_config(poll_max_pages=20)

    def test_invalid_id_records_are_counted_apart_from_the_skips(self):
        # The reviewer's cold-start probe: one page holding a record with no
        # usable id and one queueable record. The skips among the unique new
        # ids are ZERO (the invalid-id record never became an event), and
        # the invalid-id count is reported separately.
        def fake(url, key):
            from urllib.parse import parse_qs, urlsplit
            et = int(parse_qs(urlsplit(url).query)["eventType"][0])
            records = ([{"id": 12, "data": {"importedPath": "/tv/ok.mkv"}},
                        {"id": "garbage", "data": {"importedPath": "/tv/bad.mkv"}},
                        {"date": "2026-12-16T00:00:00Z", "data": {}}]
                       if et == 3 else [])
            return {"pageSize": 1, "totalRecords": 1, "records": records}

        with patch.object(poller, "api_get", fake), self.assertLogs(poller.log, level="INFO") as ctx:
            poller._poll_service(self.db, config_module.Config(), "sonarr", "http://fixture",
                                 "k", poller.SONARR_EVENTS)
        cold = [m for m in ctx.output if "truncation=cold" in m]
        self.assertEqual(len(cold), 1)
        self.assertIn("1 committed as queue rows", cold[0])
        self.assertIn("this stream skipped 0 among the unique new ids "
                      "(unwatched=0 nopath=0 duplicate=0 malformed=0)", cold[0])
        self.assertIn("2 record(s) on the served pages had no usable id and were not "
                      "fetched as events", cold[0])
        summary = [m for m in ctx.output if "[sonarr] history poll:" in m][0]
        self.assertIn("invalid_id=2", summary)
        self.assertIn("malformed=0", summary)
        self.assertEqual(self.db.scan_queue_depth(), 1)


if __name__ == "__main__":
    unittest.main()
