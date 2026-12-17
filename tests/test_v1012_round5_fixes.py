"""tests/test_v1012_round5_fixes.py — v1.0.12 round 5 (docs/v1.0.12-round5-request.md).

  item 1  allow_delete authorization on the action layer: background scans
          (process_one, the CLI) only ever MOVE to quarantine, even with
          delete_on_reject; the UI reject and the stale auto-reject are the
          only delete paths, bound to the analyzed version; an operator
          approve/reject waiting on the per-path lock wins after a scan
  item 2  the action is bound to the open descriptor of the analyzed bytes:
          a replacement after the final check is left in place, one that
          lands during the move is moved back (ACTION-ROLLBACK), and
          delete_verified binds the unlink to the analyzed inode
  item 3  admission before any writable database connection (scanner CLI,
          poller handle, sweep); /api/scan and requeue are truthful during a
          restore; a stale handle never publishes old work
  item 4  the sentinel must be on the root's own mount, cleanup needs the
          mountinfo identity, the backing mount recorded at label time is
          rechecked (under the cleanup lock); a nested-mount outage under a
          sentinel-bearing parent authorizes nothing
  item 5  one lifecycle owner for reap/signal/close; the spawn+register flag
          outlives the signal-mask restoration; per-event-type truncation
          counts
"""

import errno
import io
import json
import os
import shutil
import signal
import sqlite3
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
    _BASE, REPO, Database, ScannerFixture, WebCase, _proc_state, config_module,
    database_module, fileops, fresh_db, poller, scanner, write_config,
)
from mountfake import fake_mounts   # shared fake mount topology (round 7)


# ── item 1: background scans never delete; operator endpoints do, bound ──
class BackgroundNeverDeletesTests(WebCase):

    def setUp(self):
        super().setUp()
        # The operator routes work on the server's shared handle, so the
        # scanner under test uses the very same database.
        self.server_db = self.s.get_db()
        self.fx = ScannerFixture(_BASE, db=self.server_db)
        self.s.OPERATOR_LOCK_WAIT_SECONDS = 10.0

    def tearDown(self):
        self.fx.close()
        self.s.OPERATOR_LOCK_WAIT_SECONDS = 5.0
        self.s.release_db(self.server_db)
        shutil.rmtree(self.fx.watch, ignore_errors=True)
        shutil.rmtree(self.fx.q, ignore_errors=True)
        super().tearDown()

    def _stubs(self, score=0.95):
        return self.fx.stubs(score=score)

    def test_background_reject_with_delete_on_reject_is_a_quarantine_move(self):
        write_config(delete_on_reject=True, zone_auto_reject=0.6, arr_blocklist_on_reject=True)
        with patch.object(scanner.arr, "reject_in_arr", return_value=[]) as arr, \
                self._stubs()[0], self._stubs()[1], self._stubs()[2], \
                self.assertLogs(scanner.log, level="WARNING") as ctx:
            status = scanner.process_one(self.fx.video, self.fx.db, "sonarr", force=True)
        self.assertEqual(status, "processed")
        row = self.fx.row()
        self.assertEqual((row["review_state"], row["state_source"]), ("quarantined", "auto"),
                         "a 'rejected' outcome from a background scan is recorded as a move")
        q = Path(row["quarantine_path"])
        self.assertTrue(q.exists() and q.read_bytes() == self.fx.content, "the bytes sit in quarantine")
        self.assertFalse(self.fx.video.exists())
        self.assertFalse(arr.called, "no arr reject flow from a background scan")
        self.assertTrue(any("background scan" in m and "permanent deletion needs an operator action" in m
                            for m in ctx.output), ctx.output)
        self.assertTrue(any("REJECTED (quarantined, not deleted)" in m for m in ctx.output), ctx.output)

    def test_cli_file_scan_quarantines_even_with_delete_on_reject(self):
        # `scanner.py --file` is background work whichever launcher started it
        # (queue child, arr event, UI requeue): exit 0, moved, nothing deleted.
        write_config(delete_on_reject=True, zone_auto_reject=0.6)
        with patch.object(sys, "argv", ["scanner.py", "--file", str(self.fx.video), "--force",
                                        "--source", "requeue"]), \
                self._stubs()[0], self._stubs()[1], self._stubs()[2], \
                self.assertLogs(scanner.log, level="WARNING"), self.assertRaises(SystemExit) as cm:
            scanner.main()
        self.assertEqual(cm.exception.code, 0)
        self.assertFalse(self.fx.video.exists())
        row = self.fx.row()
        self.assertEqual(row["review_state"], "quarantined")
        self.assertEqual(Path(row["quarantine_path"]).read_bytes(), self.fx.content,
                         "deleted nothing: the file is in quarantine")

    def test_ui_reject_deletes_the_analyzed_version_under_allow_delete(self):
        # The operator's reject is the delete path: allow_delete=True, under the
        # per-path lock, with the row's fingerprint re-verified by the action layer.
        write_config(delete_on_reject=True, arr_blocklist_on_reject=True)
        report = [{"service": "sonarr", "blocklisted": True}]
        with patch.object(scanner.arr, "reject_in_arr", return_value=report) as arr, \
                self.assertLogs(scanner.log, level="WARNING"):
            r = self.client.post("/api/sheets/reject", json={"stem": self.fx.video.stem}, headers=self.hdr)
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertEqual((r.get_json()["status"], r.get_json()["rejected"], r.get_json()["mode"]),
                         ("ok", [self.fx.video.stem], "delete"))
        self.assertFalse(self.fx.video.exists(), "deleted by the OPERATOR's reject")
        row = self.fx.row()
        self.assertEqual((row["review_state"], row["state_source"]), ("rejected", "user"))
        self.assertEqual(json.loads(row["arr_result"]), report)
        self.assertTrue(arr.called)

    def test_ui_reject_quarantines_a_replaced_file_instead_of_deleting_it(self):
        # The file was replaced after the scan: nobody analyzed these bytes, so
        # the operator's delete is refused by the action layer — quarantined instead.
        write_config(delete_on_reject=True, arr_blocklist_on_reject=True)
        replacement = b"NEW VERSION" + os.urandom(100)
        self.fx.video.write_bytes(replacement)
        with patch.object(scanner.arr, "reject_in_arr") as arr, \
                self.assertLogs(scanner.log, level="WARNING") as ctx:
            r = self.client.post("/api/sheets/reject", json={"stem": self.fx.video.stem}, headers=self.hdr)
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        row = self.fx.row()
        self.assertEqual(row["review_state"], "quarantined", "not deleted")
        self.assertFalse(self.fx.video.exists())
        self.assertEqual(Path(row["quarantine_path"]).read_bytes(), replacement,
                         "the replacement is in quarantine, reversible")
        self.assertFalse(arr.called)
        self.assertTrue(any("not the version that was analyzed" in m for m in ctx.output), ctx.output)

    def test_ui_reject_refuses_to_delete_a_legacy_row_without_a_scan_hash(self):
        write_config(delete_on_reject=True)
        path = str(self.fx.video.resolve())
        with self.s.db_lease() as db:
            db._con.execute("UPDATE files SET scan_hash = NULL WHERE path = ?", (path,))
            db._con.commit()
        with patch.object(scanner.arr, "reject_in_arr") as arr, self.assertLogs(scanner.log, level="WARNING"):
            r = self.client.post("/api/sheets/reject", json={"stem": self.fx.video.stem}, headers=self.hdr)
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertEqual(self.fx.row()["review_state"], "quarantined", "unverifiable: not deleted")
        self.assertFalse(arr.called)

    def test_stale_auto_reject_refuses_a_row_without_a_scan_hash(self):
        src = self.fx.watch / "stale.mkv"
        q_file = self.fx.q / "stale.mkv"
        self.fx.q.mkdir(parents=True, exist_ok=True)
        content = b"QUARANTINED-BYTES" + b"z" * 32
        q_file.write_bytes(content)
        st = q_file.stat()
        path = str(src.resolve())
        self.fx.db.upsert_file(path, "stale.mkv", st.st_size, st.st_mtime, status="ok",
                               review_state="pending", scan_hash="will be cleared")
        self.fx.db.set_review_state(path, "quarantined", quarantine_path=str(q_file), source="auto")
        self.fx.db._con.execute("UPDATE files SET scan_hash = NULL, state_updated_at = ? WHERE path = ?",
                                ((datetime.now(timezone.utc) - timedelta(days=40)).isoformat(), path))
        self.fx.db._con.commit()
        write_config(quarantine_auto_reject_days=30, delete_on_reject=True)
        with patch.object(scanner.arr, "reject_in_arr", return_value=[]) as arr, \
                self._stubs()[0], self._stubs()[1], self._stubs()[2], \
                self.assertLogs(scanner.log, level="ERROR") as ctx:
            self.assertIsNone(scanner.run_scan(self.fx.db))
        self.assertTrue(q_file.exists(), "nothing deleted without a verifiable hash")
        self.assertFalse(arr.called)
        self.assertEqual(self.fx.db.get_file(path)["review_state"], "quarantined")
        self.assertTrue(any("no scan hash" in m for m in ctx.output), ctx.output)

    # ── operator wins against a scan holding the per-path lock ──────
    def _reject_in_thread(self, outcome, started):
        def run():
            started.set()
            r = self.client.post("/api/sheets/reject", json={"stem": self.fx.video.stem},
                                 headers=self.hdr)
            outcome["status"] = r.status_code
            outcome["body"] = r.get_json()
        t = threading.Thread(target=run)
        t.start()
        return t

    def _scan_with_operator_waiting(self, delete_on_reject):
        write_config(delete_on_reject=delete_on_reject, zone_auto_reject=0.6)
        original = scanner._fingerprint_unchanged
        outcome, started = {}, threading.Event()
        thread = {}

        def seam(analyzed):
            ok = original(analyzed)
            thread["t"] = self._reject_in_thread(outcome, started)   # lands in the window
            self.assertTrue(started.wait(2))
            time.sleep(0.2)                                           # blocked on the per-path lock
            self.assertNotIn("status", outcome, "the reject waits for the scan's action")
            return ok

        with patch.object(scanner, "_fingerprint_unchanged", seam), \
                self._stubs()[0], self._stubs()[1], self._stubs()[2], \
                self.assertLogs(scanner.log, level="WARNING") as ctx:
            status = scanner.process_one(self.fx.video, self.fx.db, "radarr", force=True)
        thread["t"].join(10)
        # Round 6: the operator's decision was recorded while the scan ran,
        # so the scan discards its automatic result, the operator's decision
        # is applied by the scan itself (the waiting route then finds
        # nothing left to do), and process_one reports 'skipped'.
        self.assertEqual(status, "skipped")
        self.assertTrue(any("REJECTED (quarantined" in m for m in ctx.output),
                        "the background scan only moved")
        return outcome

    def test_operator_reject_waiting_on_the_lock_deletes_after_a_scan_that_only_moved(self):
        # delete_on_reject: the scan still only quarantines; once it releases
        # the lock the operator's reject proceeds normally — the quarantine
        # copy (the analyzed bytes) is deleted, state rejected, no 409.
        outcome = self._scan_with_operator_waiting(delete_on_reject=True)
        self.assertEqual(outcome["status"], 200, outcome)
        self.assertEqual(outcome["body"]["rejected"], [self.fx.video.stem])
        row = self.fx.row()
        self.assertEqual((row["review_state"], row["state_source"]), ("rejected", "user"))
        self.assertFalse(self.fx.video.exists())
        self.assertFalse(list(self.fx.q.iterdir()) if self.fx.q.exists() else [],
                         "the quarantine copy was deleted by the operator")

    def test_operator_reject_waiting_on_the_lock_relabels_the_scan_result(self):
        # delete_on_reject off: the scan quarantines; the operator's reject
        # keeps it quarantined and records the user verdict. No 409.
        outcome = self._scan_with_operator_waiting(delete_on_reject=False)
        self.assertEqual(outcome["status"], 200, outcome)
        self.assertEqual(outcome["body"]["rejected"], [self.fx.video.stem])
        row = self.fx.row()
        self.assertEqual((row["review_state"], row["state_source"]), ("quarantined", "user"))
        self.assertEqual(Path(row["quarantine_path"]).read_bytes(), self.fx.content)


# ── item 2: the action is bound to the analyzed descriptor ────────────
class AnalyzedDescriptorTests(unittest.TestCase):

    def setUp(self):
        self.fx = ScannerFixture(_BASE, "clip.mkv", content=b"ANALYZED" + b"y" * 64)

    def tearDown(self):
        self.fx.close()
        shutil.rmtree(self.fx.watch, ignore_errors=True)
        shutil.rmtree(self.fx.q, ignore_errors=True)

    def _stubs(self, score=0.7):
        return self.fx.stubs(score=score)

    def _nothing_in_quarantine(self):
        self.assertFalse(self.fx.q.exists() and list(self.fx.q.iterdir()),
                         "nothing in quarantine")

    def test_hash_through_the_descriptor_equals_the_path_hash(self):
        self.fx.video.write_bytes(os.urandom((2 << 20) + 12345))      # larger than the sample
        fd = os.open(self.fx.video, os.O_RDONLY)
        try:
            self.assertEqual(scanner.partial_content_hash_fd(fd, os.fstat(fd).st_size),
                             scanner.partial_content_hash(self.fx.video))
            pos = os.lseek(fd, 0, os.SEEK_CUR)
            self.assertEqual(pos, 0, "pread leaves the descriptor position alone")
        finally:
            os.close(fd)

    def test_descriptor_pins_the_analyzed_inode_and_sees_a_replacement(self):
        analyzed = scanner.AnalyzedFile(self.fx.video)
        try:
            self.assertTrue(analyzed.unchanged())
            replacement = self.fx.watch / "incoming"
            replacement.write_bytes(b"OTHER" + os.urandom(16))
            replacement.replace(self.fx.video)
            self.assertFalse(analyzed.unchanged(), "the path names another inode now")
            self.assertEqual(analyzed.scan_hash, scanner.partial_content_hash_fd(
                analyzed.fd, os.fstat(analyzed.fd).st_size),
                "the descriptor still reads the analyzed (unlinked) inode")
        finally:
            analyzed.close()

    def test_replacement_after_the_final_check_is_left_in_place(self):
        original = scanner._fingerprint_unchanged
        replacement = b"NOT ANALYZED" + os.urandom(50)

        def seam(analyzed):
            ok = original(analyzed)
            self.assertTrue(ok)
            cand = self.fx.watch / "incoming"
            cand.write_bytes(replacement)
            cand.replace(self.fx.video)              # the replacement arrives after the final check
            return ok

        with patch.object(scanner, "_fingerprint_unchanged", seam), \
                self._stubs()[0], self._stubs()[1], self._stubs()[2], \
                self.assertLogs(scanner.log, level="ERROR") as ctx:
            status = scanner.process_one(self.fx.video, self.fx.db, "sonarr", force=True)
        self.assertEqual(status, "error")
        self.assertEqual(self.fx.video.read_bytes(), replacement, "operation aborted: left in place")
        self._nothing_in_quarantine()
        row = self.fx.row()
        self.assertEqual((row["status"], row["review_state"]), ("error", "pending"))
        self.assertTrue(any("changed during analysis; no action taken" in m for m in ctx.output), ctx.output)

    def test_replacement_during_the_move_is_rolled_back_and_never_lost(self):
        replacement = b"NOT ANALYZED" + os.urandom(50)
        # Round 8: the publication is the no-replace step (_move_noreplace),
        # never a clobber-capable rename; the replacement lands in the
        # instants between the last check and that publication.
        real_move = fileops._move_noreplace
        hits = []

        def rename(src, dst, *a, **k):
            if Path(src) == self.fx.video and Path(dst).parent == self.fx.q:
                hits.append(1)
                cand = self.fx.watch / "incoming"
                cand.write_bytes(replacement)
                cand.replace(self.fx.video)
            return real_move(src, dst, *a, **k)

        with patch.object(fileops, "_move_noreplace", rename), \
                self._stubs()[0], self._stubs()[1], self._stubs()[2], \
                self.assertLogs(scanner.log, level="ERROR") as ctx:
            status = scanner.process_one(self.fx.video, self.fx.db, "sonarr", force=True)
        self.assertEqual(hits, [1])
        self.assertEqual(status, "error")
        self.assertEqual(self.fx.video.read_bytes(), replacement,
                         "the replacement was moved back — never lost")
        self._nothing_in_quarantine()
        row = self.fx.row()
        self.assertEqual((row["status"], row["review_state"]), ("error", "pending"))
        self.assertTrue(any("ACTION-ROLLBACK" in m for m in ctx.output), ctx.output)
        errs = [e[0] for e in self.fx.db._con.execute(
            "SELECT message FROM errors WHERE path = ?", (str(self.fx.video.resolve()),)).fetchall()]
        self.assertTrue(any("ACTION-ROLLBACK" in e for e in errs), errs)

    def test_delete_verified_binds_the_unlink_to_the_analyzed_inode(self):
        content = b"ANALYZED" + os.urandom(64)
        p = self.fx.watch / "victim.mkv"
        p.write_bytes(content)
        st, h = p.stat(), scanner.partial_content_hash(p)
        version = (st.st_size, st.st_mtime, h)
        # Not the analyzed version (same size, restored mtime, other bytes): kept.
        p.write_bytes(b"CHANGED!" + content[8:])
        os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
        self.assertEqual(scanner.delete_verified(p, *version), "changed")
        self.assertTrue(p.exists())
        # A row without a hash can never be verified: never deleted.
        self.assertEqual(scanner.delete_verified(p, st.st_size, st.st_mtime, None), "changed")
        self.assertTrue(p.exists())
        # Read-only directory: retained, the caller quarantines instead.
        p.write_bytes(content)
        os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
        self.fx.watch.chmod(0o500)
        try:
            self.assertEqual(scanner.delete_verified(p, *version), "retained")
        finally:
            self.fx.watch.chmod(0o700)
        self.assertEqual(p.read_bytes(), content)
        # The analyzed version: deleted, nothing left beside it.
        self.assertEqual(scanner.delete_verified(p, *version), "deleted")
        self.assertFalse(p.exists())
        self.assertEqual([x.name for x in self.fx.watch.iterdir() if "safescanarr-aside" in x.name], [])
        # Already gone: absent.
        self.assertEqual(scanner.delete_verified(p, *version), "absent")

    def test_delete_verified_puts_back_a_replacement_that_landed_before_the_rename(self):
        content = b"ANALYZED" + os.urandom(64)
        p = self.fx.watch / "victim.mkv"
        p.write_bytes(content)
        st, h = p.stat(), scanner.partial_content_hash(p)
        replacement = b"REPLACEMENT" + os.urandom(64)
        real_rename = os.rename

        def rename(src, dst, *a, **k):
            if Path(src) == p and ".safescanarr-aside." in str(dst):
                cand = p.with_name("incoming")
                cand.write_bytes(replacement)
                cand.replace(p)                     # lands between the final check and the rename
            return real_rename(src, dst, *a, **k)

        with patch("os.rename", rename):
            self.assertEqual(scanner.delete_verified(p, st.st_size, st.st_mtime, h), "changed")
        self.assertEqual(p.read_bytes(), replacement, "the replacement was put back")
        self.assertEqual([x.name for x in self.fx.watch.iterdir() if "safescanarr-aside" in x.name], [])
        # The replacement is itself deletable once it is the analyzed version.
        self.assertEqual(scanner.delete_verified(p, p.stat().st_size, p.stat().st_mtime,
                                                 scanner.partial_content_hash(p)), "deleted")
        self.assertFalse(p.exists())


# ── item 3: admission before any writable database connection ─────────
class BarrierBeforeDatabaseTests(WebCase):

    def test_scanner_cli_claims_admission_before_opening_the_database(self):
        # The reviewer's probe: while a restore holds the exclusive claim the
        # denied CLI used to enter its real migration before rc 6.
        fx = ScannerFixture(_BASE, "cli.mkv")
        order = []

        class ObservedDB(database_module.Database):
            def _run_migrations(self):
                order.append("migration entered")
                return super()._run_migrations()

        try:
            with fileops.admission_exclusive(_BASE, 0) as excl, \
                    patch.object(scanner, "Database", ObservedDB), \
                    patch.object(sys, "argv", ["scanner.py", "--file", str(fx.video), "--force"]), \
                    self.assertRaises(SystemExit) as cm:
                self.assertTrue(excl)
                scanner.main()
            self.assertEqual(cm.exception.code, 6)
            self.assertEqual(order, [], "no writable database connection before the claim")
            self.assertTrue(fx.video.exists())
            self.assertEqual(fx.row()["review_state"], "pending")
        finally:
            fx.close()

    def test_api_scan_is_deferred_during_a_restore_and_writes_no_pid(self):
        with patch.object(poller, "spawn_scanner", return_value=SimpleNamespace(pid=12345)) as spawn:
            with fileops.admission_exclusive(_BASE, 0) as excl:
                self.assertTrue(excl)
                r = self.client.post("/api/scan", headers=self.hdr)
            self.assertEqual(r.status_code, 409, r.get_data(as_text=True))
            body = r.get_json()
            self.assertEqual(body["status"], "deferred")
            self.assertIn("deferred", body["message"])
            self.assertIn("restore is in progress", body["message"])
            self.assertFalse(spawn.called, "nothing launched during a restore")
            self.assertIsNone(self.with_db(lambda db: db.get_scan_pid()), "no PID written")

    def test_api_scan_reports_spawned_only_after_the_barrier_admits(self):
        with patch.object(poller, "spawn_scanner", return_value=SimpleNamespace(pid=4242)) as spawn:
            r = self.client.post("/api/scan", headers=self.hdr)
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        # Round-6 fix 5: "spawned", not "started" — the launch happened under
        # the claim, but the child takes its own claim when it runs, so this
        # promises no more than the spawn.
        self.assertEqual(r.get_json(), {"status": "spawned", "pid": 4242})
        self.assertTrue(spawn.called)
        self.assertEqual(self.with_db(lambda db: db.get_scan_pid()), 4242)
        self.with_db(lambda db: db.clear_scan_pid())
        # A broken lock storage is a 503 with the errno, never "started".
        with patch.object(self.s, "admission_shared", side_effect=OSError(errno.EROFS, "read-only")):
            r = self.client.post("/api/scan", headers=self.hdr)
        self.assertEqual(r.status_code, 503, r.get_data(as_text=True))
        self.assertIn("EROFS", r.get_json()["message"])

    def test_requeue_is_refused_during_a_restore_and_keeps_the_row(self):
        server_db = self.s.get_db()
        fx = ScannerFixture(_BASE, "rq.mkv", db=server_db)
        try:
            with patch.object(poller, "spawn_scanner") as spawn:
                with fileops.admission_exclusive(_BASE, 0) as excl:
                    self.assertTrue(excl)
                    r = self.client.post("/api/sheets/requeue", json={"stem": "rq"}, headers=self.hdr)
                self.assertEqual(r.status_code, 409, r.get_data(as_text=True))
                self.assertIn("restore", r.get_json()["message"])
                self.assertFalse(spawn.called)
            self.assertIsNotNone(self.with_db(lambda db: db.get_file(str(fx.video.resolve()))),
                                 "the row survives a refused requeue")
        finally:
            fx.close()
            self.s.release_db(server_db)

    def test_unlistable_lock_directory_is_a_probe_failure_not_no_locks(self):
        # The reviewer's probe: Path.glob swallowed EACCES on the lock directory
        # and the probe reported "nothing held" instead of failing (round-5 fix 5).
        lock_dir = fileops.scan_lock_dir(_BASE)
        real = os.listdir

        def listing(path="."):
            if Path(path) == lock_dir:
                raise PermissionError(errno.EACCES, "fixture denied directory listing")
            return real(path)

        with patch("os.listdir", listing), self.assertRaises(PermissionError) as cm:
            fileops.held_scan_locks(_BASE)
        self.assertEqual(cm.exception.errno, errno.EACCES)
        self.assertIsInstance(fileops.held_scan_locks(_BASE), list)   # listable again: a probe result
        # Through the restore route the failure is a 503 with the errno.
        backup = os.path.join(_BASE, "r5-probe-backup.db")
        src = Database(backup)
        src.set_poller_state("k", "v")
        src.close()
        payload = open(backup, "rb").read()
        with patch("os.listdir", listing), \
                patch.object(poller, "scanner_processes", return_value=[]):
            r = self.client.post("/api/backup/restore/db",
                                 data={"file": (io.BytesIO(payload), "b.db")},
                                 headers=self.hdr, content_type="multipart/form-data")
        self.assertEqual(r.status_code, 503, r.get_data(as_text=True))
        self.assertIn("EACCES", r.get_json()["message"])


class PollerHandleTests(unittest.TestCase):

    def setUp(self):
        poller.open_admission()

    def tearDown(self):
        poller.open_admission()

    def test_poller_handle_is_not_opened_while_a_restore_holds_admission(self):
        cfg = config_module.Config()
        state = poller.new_state()
        with fileops.admission_exclusive(_BASE, 0) as excl, \
                patch.object(poller, "Database", side_effect=AssertionError("opened under a restore")) as opened:
            self.assertTrue(excl)
            with self.assertRaises(poller.RestoreHoldsAdmission):
                poller._db_handle(state, cfg)
            # tick(): an explicit outcome per service, no traceback, no handle.
            with self.assertLogs(poller.log, level="INFO") as ctx:
                poller.tick(state)
            summaries = [m for m in ctx.output if "history poll: outcome=db_open_failed" in m]
            self.assertEqual(len(summaries), 2, ctx.output)
            self.assertTrue(all("restore holds admission" in m for m in summaries), summaries)
            self.assertFalse(any("Traceback" in m for m in ctx.output), ctx.output)
            # The dispatch tick idles quietly.
            with self.assertLogs(poller.log, level="INFO") as ctx2:
                poller.dispatch_tick(poller.new_state())
            self.assertTrue(any("dispatch tick idle" in m for m in ctx2.output), ctx2.output)
            self.assertIsNone(state["db"])
            self.assertFalse(opened.called)
        # Released: the same call opens a handle under the shared claim.
        db = poller._db_handle(state, cfg)
        self.assertIsNotNone(db)
        self.assertTrue(db.is_live())
        poller._retire_db(state)

    def test_sweep_does_not_open_a_handle_while_a_restore_holds_admission(self):
        cfg = config_module.Config()
        with fileops.admission_exclusive(_BASE, 0) as excl, \
                patch.object(poller, "Database", side_effect=AssertionError("opened under a restore")) as opened:
            self.assertTrue(excl)
            swept = poller.sweep_missing_files(cfg)
            self.assertTrue(swept["skipped"])
            self.assertFalse(opened.called)

    def test_history_commit_on_a_replaced_database_is_not_published(self):
        db, path = fresh_db("r5-stale.db")
        live = None
        try:
            write_config(sonarr_api_key="k", watch_folders=["/tv"], poll_max_pages=20)
            db.set_poller_state("sonarr_last_id", "10")
            # A restore publishes a different file under the same path while
            # this handle stays open on the replaced inode.
            other = path + ".restored"
            new_db = database_module.Database(other)
            new_db.set_poller_state("sonarr_last_id", "5")
            new_db._con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            new_db.close()
            db._con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            os.replace(other, path)
            self.assertFalse(db.is_live(), "the handle is no longer the live database")

            def fake(url, key):
                from urllib.parse import parse_qs, urlsplit
                q = parse_qs(urlsplit(url).query)
                if int(q["eventType"][0]) != 3:
                    return {"page": 1, "pageSize": 100, "totalRecords": 0, "records": []}
                return {"page": 1, "pageSize": 100, "totalRecords": 12,
                        "records": [{"id": i, "eventType": 3, "date": "2026-12-16T00:00:00Z",
                                     "data": {"importedPath": f"/tv/ep{i:03d}.mkv"}} for i in range(11, 13)]}

            with patch.object(poller, "api_get", fake), self.assertLogs(poller.log, level="INFO") as ctx:
                poller.poll_sonarr(db)
            summary = [m for m in ctx.output if "[sonarr] history poll:" in m][0]
            self.assertIn("outcome=db_replaced", summary)
            self.assertIn("cursor[3]=10→10", summary)
            self.assertIn("queued=0 attempted=2", summary)
            live = database_module.Database(path)
            self.assertEqual(live.get_poller_state("sonarr_last_id"), "5", "the live file was not written")
            self.assertEqual(live.scan_queue_depth(), 0)
            self.assertEqual(live._con.execute("SELECT COUNT(*) FROM errors").fetchone()[0], 0)
        finally:
            db.close()
            if live is not None:
                live.close()

    def test_dispatcher_writes_nothing_on_a_replaced_database(self):
        poller._running.clear()
        poller._others.clear()
        poller.open_admission()
        db, path = fresh_db("r5-stale-disp.db")
        procs = []

        def popen(cmd, **kw):
            p = SimpleNamespace(pid=1000 + len(procs), rc=None, killed=False)
            p.poll = lambda: p.rc
            p.kill = lambda: setattr(p, "killed", True) or setattr(p, "rc", -9)
            p.wait = lambda timeout=None: p.rc
            procs.append(p)
            return p

        try:
            cfg = SimpleNamespace(MAX_CONCURRENT_SCANS=1, VCSI_TIMEOUT_SECONDS=300,
                                  LOG_FILE=os.path.join(_BASE, "r5-disp.log"), WATCH_FOLDERS=["/tv"],
                                  DB_FILE=path, BASE_DIR=_BASE)
            db.enqueue_scans_and_advance(
                [{"path": "/tv/a.mkv", "source": "sonarr", "reason": "imported", "history_id": 1},
                 {"path": "/tv/b.mkv", "source": "sonarr", "reason": "imported", "history_id": 2}],
                {"sonarr_last_id": "2"})
            with patch.object(poller.subprocess, "Popen", popen):
                poller.dispatch_queue(db, cfg)                  # a launched
                self.assertEqual(len(procs), 1)
                procs[0].rc = 0                                  # a exited
                other = path + ".restored"
                database_module.Database(other).close()
                db._con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                os.replace(other, path)                          # published: new inode
                with self.assertLogs(poller.log, level="INFO") as ctx:
                    poller.dispatch_queue(db, cfg)              # stale handle
                self.assertTrue(any("database file replaced meanwhile" in m for m in ctx.output), ctx.output)
                self.assertIn("/tv/a.mkv", poller._running, "the exited child stays registered")
                self.assertEqual(len(procs), 1, "no launch on a stale handle")
            live = database_module.Database(path)
            try:
                self.assertEqual(live.scan_queue_depth(), 0, "the live (restored) queue is untouched")
            finally:
                live.close()
        finally:
            for job in list(poller._running.values()) + list(poller._others):
                job.close()
            poller._running.clear()
            poller._others.clear()
            db.close()

    def test_scheduler_probe_sees_a_restore(self):
        import entrypoint
        cfg = config_module.Config()
        with fileops.admission_exclusive(_BASE, 0) as excl:
            self.assertTrue(excl)
            self.assertTrue(entrypoint._restore_holds_admission(cfg))
        self.assertFalse(entrypoint._restore_holds_admission(cfg))


# ── item 4: the sentinel must live on the root's own mount ────────────
class SentinelMountTests(unittest.TestCase):

    def setUp(self):
        self.base = Path(os.path.realpath(tempfile.mkdtemp(prefix="safescanarr-r5-sentinel-")))
        self.media = self.base / "media"
        self.nested = self.media / "nested"
        self.nested.mkdir(parents=True)
        Path(self.media, Database.ROOT_SENTINEL).write_bytes(b"ok\n")
        self.db, _ = fresh_db("r5-sentinel.db")
        self.missing = str(self.nested / "gone.mkv")
        self.db.upsert_file(self.missing, "gone.mkv", 10, 1.0, status="ok",
                            review_state="approved", state_source="user")
        write_config(watch_folders=[str(self.media)], scan_schedule_enabled=False)

    def tearDown(self):
        self.db.close()
        shutil.rmtree(self.base, ignore_errors=True)

    @staticmethod
    def table(with_nested, media, nested):
        mounts = [("/", "0:10", 10), (str(media), "0:11", 11)] + \
            ([(str(nested), "0:12", 12)] if with_nested else [])
        return staticmethod(lambda: list(mounts))

    def label_under(self, with_nested):
        """Trust the root, label the row — with the media observed PRESENT
        under the very mount table this pass uses, so its backing mount is
        recorded as evidence while present (round-6 fix 3) and only then
        vanishes."""
        Path(self.missing).write_bytes(b"present on the nested mount")
        table = self.table(with_nested, self.media, self.nested)
        with fake_mounts(table):
            self.db.mark_missing_files([str(self.media)], "2025-01-01T00:00:00+00:00")
        Path(self.missing).unlink()
        with fake_mounts(table):
            for _ in range(Database.ROOT_IDENTITY_CONFIRM_SWEEPS + 1):
                self.db.mark_missing_files([str(self.media)], "2025-01-01T00:00:00+00:00")
        row = self.db.get_file(self.missing)
        self.assertEqual(row["status"], "missing", dict(row))
        return row

    def backdate(self):
        self.db._con.execute("UPDATE files SET missing_since = '2025-01-01T00:00:00+00:00'")
        self.db._con.commit()

    def test_label_records_the_mount_backing_the_path(self):
        row = self.label_under(with_nested=True)
        self.assertEqual(json.loads(row["missing_mount"]), ["0:12", str(self.nested), 12])
        # A returned file un-labels the row and refreshes the evidence to
        # the mount it is back on.
        Path(self.missing).write_bytes(b"back")
        with fake_mounts(self.table(True, self.media, self.nested)):
            self.db.mark_missing_files([str(self.media)], "2025-01-02T00:00:00+00:00")
        row = self.db.get_file(self.missing)
        self.assertEqual(row["status"], "ok")
        self.assertEqual(json.loads(row["missing_mount"]), ["0:12", str(self.nested), 12],
                         "the evidence refreshed to the mount it is back on")

    def test_nested_mount_outage_before_the_first_label_authorizes_nothing(self):
        # Round 6 (the reviewer's boundary probe): the nested backing mount
        # is ALREADY gone at the first absence observation, and the media
        # was never seen present — no backing-mount evidence exists. The row
        # must never be labelled, and neither cleanup route may reach the
        # deletion boundary.
        self.db._con.execute("UPDATE files SET missing_mount = NULL")
        self.db._con.commit()
        reached = []
        table_outage = self.table(False, self.media, self.nested)
        with fake_mounts(table_outage), \
                patch.object(Database, "_delete_missing_row",
                             side_effect=lambda row, *a, **k: reached.append(row["path"]) or (False, "probe", 0)):
            for _ in range(Database.ROOT_IDENTITY_CONFIRM_SWEEPS + 2):
                self.db.mark_missing_files([str(self.media)], "2025-01-01T00:00:00+00:00")
            self.db._con.execute("UPDATE files SET missing_since = '2025-01-01T00:00:00+00:00'")
            self.db._con.commit()
            purge = self.db.purge_missing_files([str(self.media)], now_iso="2025-01-09T00:00:00+00:00")
            clean = self.db.clean_missing_files([str(self.media)], now_iso="2025-01-09T00:00:00+00:00")
        self.assertEqual(reached, [], "neither cleanup route reached the deletion boundary")
        row = self.db.get_file(self.missing)
        self.assertEqual(row["status"], "ok", "no evidence: never labelled")
        self.assertEqual(purge, {"removed": [], "sheets": 0, "refused": []},
                         "no missing row was ever created")
        self.assertEqual(clean, {"records": 0, "sheets": 0, "refused": 0})

    def test_a_row_without_evidence_never_becomes_purgeable_either(self):
        # A pre-round-6 label (2-element mount, no mount id) authorizes
        # nothing: refused with a reason that says so, on both routes.
        self.db._con.execute(
            "UPDATE files SET status='missing', missing_since='2025-01-01T00:00:00+00:00', "
            "missing_mount=?", (json.dumps(["0:11", str(self.media)]),))
        self.db.set_poller_state(
            "watch_root_identity",
            json.dumps({str(self.media): {"identity": ["0:11", str(self.media), 11],
                                          "count": Database.ROOT_IDENTITY_CONFIRM_SWEEPS}}))
        self.db._con.commit()
        with fake_mounts(self.table(False, self.media, self.nested)):
            purge = self.db.purge_missing_files([str(self.media)], now_iso="2025-01-09T00:00:00+00:00")
            clean = self.db.clean_missing_files([str(self.media)], now_iso="2025-01-09T00:00:00+00:00")
        self.assertEqual((len(purge["removed"]), clean["records"]), (0, 0))
        self.assertIn("without backing-mount evidence", purge["refused"][0][1])
        self.assertIsNotNone(self.db.get_file(self.missing))

    def test_nested_mount_outage_under_a_sentinel_bearing_parent_authorizes_nothing(self):
        # The reviewer's probe: the nested backing mount disappears while the
        # configured parent keeps its identity and its sentinel.
        self.label_under(with_nested=True)
        self.backdate()
        reached = []
        with fake_mounts(self.table(False, self.media, self.nested)), \
                patch.object(Database, "_delete_missing_row",
                             side_effect=lambda row, *a, **k: reached.append(row["path"]) or (False, "probe", 0)):
            for _ in range(4):
                self.db.mark_missing_files([str(self.media)], "2025-01-02T00:00:00+00:00")
            purge = self.db.purge_missing_files([str(self.media)], now_iso="2025-01-09T00:00:00+00:00")
            clean = self.db.clean_missing_files([str(self.media)], now_iso="2025-01-09T00:00:00+00:00")
        self.assertEqual(reached, [], "neither cleanup route reached the deletion boundary")
        self.assertEqual(purge["removed"], [])
        reasons = [r for _, r in purge["refused"]]
        self.assertTrue(any("backing this path changed" in r and "0:12" in r and "0:11" in r
                            for r in reasons), reasons)
        self.assertEqual(clean, {"records": 0, "sheets": 0, "refused": 1})
        self.assertIsNotNone(self.db.get_file(self.missing))

    def test_nested_mount_still_present_is_refused_with_the_configuration_hint(self):
        self.label_under(with_nested=True)
        self.backdate()
        with fake_mounts(self.table(True, self.media, self.nested)):
            result = self.db.purge_missing_files([str(self.media)], now_iso="2025-01-09T00:00:00+00:00")
        self.assertEqual(result["removed"], [])
        reason = result["refused"][0][1]
        self.assertIn("nested mount", reason)
        self.assertIn("own watch folder", reason)
        self.assertIsNotNone(self.db.get_file(self.missing))

    def test_cleanup_needs_the_mountinfo_identity_not_the_st_dev_fallback(self):
        self.label_under(with_nested=False)
        self.backdate()
        with fake_mounts(staticmethod(lambda: None)):
            result = self.db.purge_missing_files([str(self.media)], now_iso="2025-01-09T00:00:00+00:00")
        self.assertEqual(result["removed"], [])
        self.assertIn("mount table unreadable", result["refused"][0][1])
        # With the mount table back, the same ordinary row is purgeable.
        with fake_mounts(self.table(False, self.media, self.nested)):
            result = self.db.purge_missing_files([str(self.media)], now_iso="2025-01-09T00:00:00+00:00")
        self.assertEqual(len(result["removed"]), 1, result)

    def test_sentinel_must_be_on_the_roots_own_mount(self):
        self.label_under(with_nested=False)
        self.backdate()
        real_stat = os.stat
        sentinel = os.path.join(str(self.media), Database.ROOT_SENTINEL)

        def fake_stat(p, *a, **k):
            st = real_stat(p, *a, **k)
            if os.fspath(p) == sentinel:
                return os.stat_result((st.st_mode, st.st_ino, st.st_dev + 1, st.st_nlink, st.st_uid,
                                       st.st_gid, st.st_size, st.st_atime, st.st_mtime, st.st_ctime))
            return st

        with fake_mounts(self.table(False, self.media, self.nested)):
            with patch("os.stat", fake_stat):
                result = self.db.purge_missing_files([str(self.media)], now_iso="2025-01-09T00:00:00+00:00")
            self.assertEqual(result["removed"], [])
            self.assertIn("not on the watch root's own mount", result["refused"][0][1])
            # On the root's own mount (the real st_dev): purgeable.
            result = self.db.purge_missing_files([str(self.media)], now_iso="2025-01-09T00:00:00+00:00")
            self.assertEqual([r["path"] for r in result["removed"]], [self.missing])

    def test_probe_root_reports_the_top_of_a_stack_and_nothing_for_a_nonexistent_dir(self):
        stacked = staticmethod(lambda: [("/", "0:1", 1), (str(self.media), "0:11", 400),
                                       (str(self.media), "0:13", 401)])
        with fake_mounts(stacked):
            self.assertEqual(Database._probe_root(str(self.media)), ["0:13", str(self.media), 401],
                             "the visible (highest-id) mount of a stack is the identity")
            self.assertEqual(Database._probe_root(str(self.nested)), ["0:13", str(self.media), 401])
            self.assertIsNone(Database._probe_root(str(self.nested / "nope")))
        with fake_mounts(self.table(True, self.media, self.nested)):
            sub = self.nested / "sub"
            sub.mkdir()
            self.assertEqual(Database._probe_root(str(sub)), ["0:12", str(self.nested), 12])
            sibling = self.base / "media2"
            sibling.mkdir()
            self.assertEqual(Database._probe_root(str(sibling)), ["0:10", "/", 10],
                             "a sibling whose name extends the mount point is not under it")

    def test_eligibility_is_rechecked_under_the_cleanup_lock(self):
        self.label_under(with_nested=False)
        self.backdate()
        real = Database._purge_eligible
        calls = []

        def flaky(db, row, roots, identity, now):
            calls.append(1)
            if len(calls) == 1:
                return real(db, row, roots, identity, now)        # pre-lock: eligible
            return False, "the sentinel vanished meanwhile"        # under the lock

        with fake_mounts(self.table(False, self.media, self.nested)), \
                patch.object(Database, "_purge_eligible", flaky):
            result = self.db.purge_missing_files([str(self.media)], now_iso="2025-01-09T00:00:00+00:00")
        self.assertEqual(len(calls), 2)
        self.assertEqual(result["removed"], [])
        self.assertEqual(result["refused"], [(self.missing, "the sentinel vanished meanwhile")])
        self.assertIsNotNone(self.db.get_file(self.missing))


# ── item 5: one lifecycle owner; per-event-type counts ────────────────
class LifecycleTests(unittest.TestCase):

    def setUp(self):
        os.environ["BASE_DIR"] = _BASE
        poller._running.clear()
        poller._others.clear()
        poller.open_admission()
        self.log = os.path.join(_BASE, "r5-dispatch.log")

    def tearDown(self):
        for job in list(poller._running.values()) + list(poller._others):
            if isinstance(job.proc, subprocess.Popen) and job.proc.poll() is None:
                job.kill_group()
                job.proc.wait(timeout=5)
            job.close()
        poller._running.clear()
        poller._others.clear()
        poller.open_admission()

    def test_shutdown_owns_the_lifecycle_lock_while_it_reaps_and_closes(self):
        script = Path(_BASE, "r5-sleeper.py")
        script.write_text("import time\ntime.sleep(30)\n")
        proc = poller.spawn_scanner([sys.executable, str(script)], self.log, "r5 sleeper")
        seen = {}
        real_reap, real_close = poller._reap, poller._Job.close

        def reap(p, timeout):
            seen["reap_locked"] = poller._lifecycle_lock.locked()
            return real_reap(p, timeout)

        def close(job):
            seen["close_locked"] = poller._lifecycle_lock.locked()
            return real_close(job)

        with patch.object(poller, "_reap", reap), patch.object(poller._Job, "close", close):
            self.assertTrue(poller.request_shutdown(wait=True, stop_sweep=False))
        self.assertEqual(seen, {"reap_locked": True, "close_locked": True})
        self.assertEqual(_proc_state(proc.pid), "gone")

    def test_dispatch_owns_the_lifecycle_lock_while_it_reaps_a_killed_child(self):
        poller.open_admission()
        db, path = fresh_db("r5-lifecycle.db")
        procs = []

        def popen(cmd, **kw):
            p = SimpleNamespace(pid=1000 + len(procs), rc=None, killed=False)
            p.poll = lambda: p.rc
            p.kill = lambda: setattr(p, "killed", True) or setattr(p, "rc", -9)
            p.wait = lambda timeout=None: p.rc
            procs.append(p)
            return p

        try:
            cfg = SimpleNamespace(MAX_CONCURRENT_SCANS=1, VCSI_TIMEOUT_SECONDS=300, LOG_FILE=self.log,
                                  WATCH_FOLDERS=["/tv"], DB_FILE=path, BASE_DIR=_BASE)
            db.enqueue_scans_and_advance(
                [{"path": "/tv/a.mkv", "source": "sonarr", "reason": "imported", "history_id": 1}],
                {"sonarr_last_id": "1"})
            seen = {}
            real_reap = poller._reap

            def reap(p, timeout):
                seen["locked"] = poller._lifecycle_lock.locked()
                return real_reap(p, timeout)

            with patch.object(poller.subprocess, "Popen", popen):
                poller.dispatch_queue(db, cfg)                       # a launched
                poller._running["/tv/a.mkv"].started -= poller.scan_timeout_seconds(cfg) + 1
                with patch.object(poller, "_reap", reap), self.assertLogs(poller.log, level="INFO"):
                    poller.dispatch_queue(db, cfg)                   # overdue → killed → reaped
            self.assertEqual(seen, {"locked": True})
            self.assertTrue(procs[0].killed)
            self.assertEqual(poller._lifecycle_lock.locked(), False, "released afterwards")
        finally:
            for job in list(poller._running.values()):
                job.close()
            poller._running.clear()
            db.close()

    def test_spawn_critical_flag_outlives_the_signal_mask_restoration(self):
        # A signal delivered at mask restoration runs its handler on the main
        # thread while that thread still holds the registry lock: the flag must
        # still say "inside the critical section" so the handler defers.
        script = Path(_BASE, "r5-short.py")
        script.write_text("print('bye')\n")
        seen = []
        real_mask = signal.pthread_sigmask

        def mask(how, sigs):
            if how == signal.SIG_SETMASK:
                seen.append(getattr(poller._spawn_critical, "active", False))
            return real_mask(how, sigs)

        with patch.object(poller.signal, "pthread_sigmask", mask):
            proc = poller.spawn_scanner([sys.executable, str(script)], self.log, "r5 short")
        self.assertEqual(seen, [True], "the flag is still set when the mask is restored")
        proc.wait(timeout=5)
        self.assertFalse(getattr(poller._spawn_critical, "active", False))


class HistoryPerTypeTests(unittest.TestCase):

    def setUp(self):
        self.db, self.path = fresh_db("r5-hist.db")
        write_config(sonarr_api_key="k", watch_folders=["/tv"], poll_max_pages=1)
        self.db.set_poller_state("sonarr_last_id", "0")
        self.db.set_poller_state("sonarr_renamed_last_id", "0")

    def tearDown(self):
        self.db.close()
        write_config(poll_max_pages=20)

    def test_truncation_lines_count_per_event_type(self):
        # Two streams, both capped. Type 3 has one unwatched, one nopath, one
        # duplicate and one malformed-payload record; type 6 is all queueable.
        # Each truncation line counts ITS stream only — never the service total.
        def rec(rid, data):
            return {"id": rid, "date": "2026-12-16T00:00:00Z", "data": {"importedPath": data}}

        imported = [{"id": i, "date": "2026-12-16T00:00:00Z", "data": {"importedPath": f"/tv/ep{i:03d}.mkv"}}
                    for i in range(1, 97)]                                   # 96 queued
        imported += [rec(97, "/tv/ep001.mkv"),                               # duplicate path
                     rec(98, ""),                                             # nopath
                     rec(99, "/elsewhere/u.mkv"),                             # unwatched
                     {"id": 100, "date": "2026-12-16T00:00:00Z", "data": "garbage"}]  # malformed payload
        renamed = [{"id": i, "date": "2026-12-16T00:00:00Z", "data": {"path": f"/tv/r{i:03d}.mkv"}}
                   for i in range(101, 201)]

        def fake(url, key):
            from urllib.parse import parse_qs, urlsplit
            q = parse_qs(urlsplit(url).query)
            records = imported if int(q["eventType"][0]) == 3 else renamed
            return {"page": 1, "pageSize": 100, "totalRecords": 100, "records": records}

        with patch.object(poller, "api_get", fake), self.assertLogs(poller.log, level="INFO") as ctx:
            poller._poll_service(self.db, config_module.Config(), "sonarr", "http://fixture", "k",
                                 poller.SONARR_EVENTS)
        lines = [m for m in ctx.output if "POLL-TRUNCATED" in m]
        self.assertEqual(len(lines), 2, ctx.output)
        by_type = {3: [m for m in lines if "eventType=3" in m][0], 6: [m for m in lines if "eventType=6" in m][0]}
        self.assertIn("100 new events fetched, 96 watched and attempted, 96 committed as queue rows",
                      by_type[3])
        self.assertIn("this stream skipped 4 among the unique new ids "
                      "(unwatched=1 nopath=1 duplicate=1 malformed=1)", by_type[3])
        self.assertIn("100 new events fetched, 100 watched and attempted, 100 committed as queue rows",
                      by_type[6])
        self.assertIn("this stream skipped 0 among the unique new ids "
                      "(unwatched=0 nopath=0 duplicate=0 malformed=0)", by_type[6])
        summary = [m for m in ctx.output if "[sonarr] history poll:" in m][0]
        self.assertIn("outcome=ok", summary)
        self.assertIn("queued=196", summary)
        self.assertIn("unwatched=1 nopath=1 malformed=1", summary)
        self.assertIn("dup=1", summary)
        self.assertEqual(self.db.scan_queue_depth(), 196)

    def test_per_type_committed_is_zero_for_every_stream_when_the_commit_rolls_back(self):
        def fake(url, key):
            from urllib.parse import parse_qs, urlsplit
            et = int(parse_qs(urlsplit(url).query)["eventType"][0])
            key = "importedPath" if et == 3 else "path"
            return {"page": 1, "pageSize": 100, "totalRecords": 100,
                    "records": [{"id": i, "date": "2026-12-16T00:00:00Z",
                                 "data": {key: f"/tv/{et}-{i}.mkv"}} for i in range(1, 101)]}

        with patch.object(poller, "api_get", fake), \
                patch.object(Database, "enqueue_scans_and_advance",
                             side_effect=sqlite3.OperationalError("database is locked")), \
                self.assertLogs(poller.log, level="INFO") as ctx, self.assertRaises(sqlite3.OperationalError):
            poller.poll_sonarr(self.db)
        lines = [m for m in ctx.output if "POLL-TRUNCATED" in m]
        self.assertEqual(len(lines), 2)
        for line in lines:
            self.assertIn("100 new events fetched, 100 watched and attempted, 0 committed as queue rows", line)
        self.assertEqual(self.db.scan_queue_depth(), 0)


if __name__ == "__main__":
    unittest.main()
