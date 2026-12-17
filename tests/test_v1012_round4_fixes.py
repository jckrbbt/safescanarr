"""tests/test_v1012_round4_fixes.py — v1.0.12 round 4 (docs/v1.0.12-round4-request.md).

  item 1  destructive actions bound to the analyzed version: operator
          actions take the per-path lock so an approval cannot land between
          a scanner's final verification and its file operation; stale
          auto-reject under the per-path lock with revision CAS and a
          quarantine-copy fingerprint check; zero successful model frames
          is an analysis failure; rename carry needs a unique best-rank
          candidate with fresh absence for every candidate, locks both
          paths and verifies sheet ownership
  item 2  the admission barrier: shared/exclusive flock claims of
          BASE_DIR/scan-locks/admission.lock shared by scanners, the
          poller's writers, the web's operator actions and the restore;
          the marker is advisory
  item 3  destructive cleanup of missing rows needs the operator sentinel
          file in the watched root; identity change resets candidates and
          needs a fresh streak of the same new identity; _probe_root has no
          identity for a nonexistent directory; deepest root wins
  item 4  pidfd-directed group signals, single-owner shutdown on request,
          irreversible admission, reaping of ordinary launcher children,
          /api/scan admission check, lock-storage probe failures reported
  item 5  record id validation, fetched/attempted/committed truncation
          logs, outer Config() failure summaries
  item 6  (UI) see tests/js/missing_list_vm_test.mjs
"""

import contextlib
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

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_BASE = tempfile.mkdtemp(prefix="safescanarr-v1012-r4-")
os.environ["BASE_DIR"] = _BASE
for _var in ("SS_TOKEN", "SS_PASSWORD_HASH", "SS_COOKIE_SECURE", "SS_SESSION_SECRET"):
    os.environ.pop(_var, None)
if REPO not in sys.path:
    sys.path.insert(0, REPO)

import config as config_module
import config_lock
import database as database_module
from database import Database
import fileops
import nudenet_scanner
import poller
import scanner
from mountfake import fake_mounts   # shared fake mount topology (round 7)


def write_config(**kw):
    config_lock.mutate(lambda v: v.update(kw) or v)


def fresh_db(name="r4.db"):
    path = os.path.join(_BASE, name)
    for suffix in ("", "-wal", "-shm", "-journal"):
        try:
            os.unlink(path + suffix)
        except FileNotFoundError:
            pass
    return Database(path), path


def _proc_state(pid):
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
    except OSError:
        return "gone"


def _wait_exited(pid, seconds=5.0):
    deadline = time.time() + seconds
    while time.time() < deadline:
        if _proc_state(pid) in ("Z", "gone"):
            return True
        time.sleep(0.02)
    return False


class WebCase(unittest.TestCase):
    """An authenticated test client against the real routes."""

    TOKEN = "r4-test-token-" + "q" * 20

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
        auth.configure_token(self.TOKEN)
        s._init_session_secret()
        s.REMEMBER_DAYS = 30
        s._throttle.clear()
        s._rate_limit.clear()
        self.client = s.app.test_client()
        r = self.client.post("/login", json={"secret": self.TOKEN})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        with self.client.session_transaction() as ss:
            self.csrf = ss["csrf"]
        self.hdr = {"X-CSRF-Token": self.csrf}

    def tearDown(self):
        self.s._reset_db()

    def with_db(self, fn):
        with self.s.db_lease() as db:
            return fn(db)


class ScannerFixture:
    """A watch folder with one pending video and quarantining zones."""

    def __init__(self, base, name="clip.mkv", content=b"MOVIEFILE" + b"y" * 64, db=None):
        self.base = base
        self.watch = Path(base, "watch")
        self.watch.mkdir(parents=True, exist_ok=True)
        self.q = Path(base, "q")
        self.video = self.watch / name
        self.video.write_bytes(content)
        self.content = content
        write_config(watch_folders=[str(self.watch)], quarantine_dir=str(self.q),
                     zone_auto_approve=0.4, zone_quarantine=0.5, zone_auto_reject=0.9,
                     delete_on_reject=False, arr_blocklist_on_reject=False,
                     arr_search_after_reject=False, quarantine_auto_reject_days=0,
                     scan_schedule_enabled=False)
        st = self.video.stat()
        self.own_db = db is None
        self.db = db if db is not None else fresh_db()[0]
        self.db.upsert_file(str(self.video.resolve()), self.video.name, st.st_size, st.st_mtime,
                            status="ok", review_state="pending",
                            scan_hash=scanner.partial_content_hash(self.video))

    def stubs(self, score=0.7, analysis=None):
        analyse = analysis or (lambda *a, **k: {"flagged": score >= 0.5, "labels": [],
                                                "max_conf": score, "error": None})
        return [patch.object(scanner, "generate_vcs", lambda *a, **k: True),
                patch.object(scanner, "analyse_video_file", analyse),
                patch.object(scanner, "_send_webhook", lambda *a, **k: None)]

    def row(self):
        return dict(self.db.get_file(str(self.video.resolve())))

    def close(self):
        if self.own_db:
            self.db.close()


# ── item 1: destructive actions bound to the analyzed version ───────
class DestructiveActionTests(WebCase):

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

    def _approve_in_thread(self, outcome, started):
        def run():
            started.set()
            r = self.client.post("/api/sheets/approve", json={"stem": self.fx.video.stem},
                                 headers=self.hdr)
            outcome["status"] = r.status_code
            outcome["body"] = r.get_json()
        t = threading.Thread(target=run)
        t.start()
        return t

    def test_approval_attempted_between_the_final_check_and_the_action_waits_and_wins(self):
        # Round-4 fix 1: the approve route takes the SAME per-path lock the
        # scanner holds from its final verification to its file operation.
        # Attempted exactly in that window, it cannot land in between: it
        # waits for the scan's action to finish, then is applied to the
        # result (quarantined → restored). The operator's verdict wins; the
        # file ends up back in place with its bytes untouched.
        original = scanner._fingerprint_unchanged
        outcome, started = {}, threading.Event()
        thread = {}

        def seam(*args):
            ok = original(*args)
            self.assertTrue(ok, "the real final check passes: the file is the analyzed one")
            thread["t"] = self._approve_in_thread(outcome, started)   # lands in the window
            self.assertTrue(started.wait(2))
            time.sleep(0.2)                                   # blocked on the per-path lock
            self.assertNotIn("status", outcome, "the approval waits for the scan's action")
            return ok

        with patch.object(scanner, "_fingerprint_unchanged", seam), \
                self.fx.stubs()[0], self.fx.stubs()[1], self.fx.stubs()[2], \
                self.assertLogs(scanner.log, level="INFO"):
            status = scanner.process_one(self.fx.video, self.fx.db, "radarr", force=True)
        thread["t"].join(10)
        # Round 6: the operator's approve was recorded while the scan ran;
        # the scan discarded its automatic result and applied the decision
        # itself (the waiting route then found nothing left to do).
        self.assertEqual(status, "skipped")
        self.assertEqual(outcome["status"], 200, outcome)
        self.assertEqual(outcome["body"]["approved"], [self.fx.video.stem])
        self.assertTrue(self.fx.video.exists(), "back in place after the operator's approval")
        self.assertEqual(self.fx.video.read_bytes(), self.fx.content, "bytes untouched")
        self.assertEqual(self.fx.row()["review_state"], "approved", "the operator won")
        self.assertEqual(self.fx.row()["state_source"], "user")
        self.assertFalse(list(self.fx.q.iterdir()) if self.fx.q.exists() else [],
                         "nothing left in quarantine")

    def test_delete_on_reject_background_scan_still_only_moves_and_a_waiting_approval_wins(self):
        # Round-5 fix 1: with delete_on_reject the scanner's action is STILL
        # only a quarantine move — a background scan never deletes media.
        # An approval attempted in the window waits for the per-path lock
        # and then is applied to the result: the just-quarantined file is
        # restored to its original path, the operator's verdict wins, no
        # 409. (Round 4 accepted a deletion followed by an honest 409 here;
        # the round-5 policy replaces that with operator priority.)
        write_config(delete_on_reject=True, zone_auto_reject=0.6)
        original = scanner._fingerprint_unchanged
        outcome, started = {}, threading.Event()
        thread = {}

        def seam(*args):
            ok = original(*args)
            thread["t"] = self._approve_in_thread(outcome, started)
            self.assertTrue(started.wait(2))
            time.sleep(0.2)
            self.assertNotIn("status", outcome)
            return ok

        with patch.object(scanner, "_fingerprint_unchanged", seam), \
                self.fx.stubs()[0], self.fx.stubs()[1], self.fx.stubs()[2], \
                self.assertLogs(scanner.log, level="WARNING") as ctx:
            status = scanner.process_one(self.fx.video, self.fx.db, "radarr", force=True)
        thread["t"].join(10)
        # Round 6: the approval recorded during the scan was applied by the
        # scan itself; the scan reports 'skipped' (its automatic result was
        # discarded).
        self.assertEqual(status, "skipped")
        self.assertTrue(any("background scan" in m and "permanent deletion needs an operator"
                            " action" in m for m in ctx.output), ctx.output)
        self.assertTrue(any("REJECTED (quarantined, not deleted)" in m for m in ctx.output),
                        ctx.output)
        self.assertEqual(outcome["status"], 200, outcome)
        self.assertEqual(outcome["body"]["approved"], [self.fx.video.stem])
        self.assertTrue(self.fx.video.exists(), "restored by the operator's approval")
        self.assertEqual(self.fx.video.read_bytes(), self.fx.content, "bytes untouched")
        self.assertEqual(self.fx.row()["review_state"], "approved", "the operator won")
        self.assertEqual(self.fx.row()["state_source"], "user")
        self.assertFalse(list(self.fx.q.iterdir()) if self.fx.q.exists() else [],
                         "nothing left in quarantine")

    def test_operator_actions_are_serialised_with_the_scanner_on_the_per_path_lock(self):
        # A scan holds the per-path lock: an operator action on that file
        # waits (bounded) and is refused with 409 when the scan outlasts
        # the wait — never interleaved.
        self.s.OPERATOR_LOCK_WAIT_SECONDS = 0.2
        # The routes work on the server's DB, not the fixture's handle.
        with self.s.db_lease() as db:
            st = self.fx.video.stat()
            db.upsert_file(str(self.fx.video.resolve()), self.fx.video.name, st.st_size, st.st_mtime,
                           status="ok", review_state="pending")
        cfg = config_module.Config()
        with scanner._scan_lock(scanner._file_lock_name(str(self.fx.video.resolve())), cfg):
            r = self.client.post("/api/sheets/quarantine", json={"stem": self.fx.video.stem},
                                 headers=self.hdr)
            # Round 6: the decision is recorded at once and answered
            # 200 applied:false queued:true — never interleaved, never lost.
            self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
            body = r.get_json()
            self.assertEqual((body["applied"], body["queued"], body["reason"]),
                             (False, True, "scan in progress"), body)
            self.assertEqual(self.with_db(lambda db: db.get_file(
                str(self.fx.video.resolve()))["review_state"]), "quarantined",
                "the decision was recorded while the scan held the lock")
            self.assertTrue(self.fx.video.exists(), "nothing was interleaved with the scan")
            r = self.client.post("/api/sheets/requeue", json={"stem": self.fx.video.stem},
                                 headers=self.hdr)
            self.assertEqual(r.status_code, 409, r.get_data(as_text=True))
            self.assertIn("a scan of this file is running", r.get_json()["message"])
        # Released: the same action goes through and is applied.
        r = self.client.post("/api/sheets/quarantine", json={"stem": self.fx.video.stem},
                             headers=self.hdr)
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertEqual(self.with_db(lambda db: db.get_file(str(self.fx.video.resolve()))["review_state"]),
                         "quarantined")

    # ── stale auto-reject ──────────────────────────────────────────
    def _stale_quarantined(self, name="stale.mkv"):
        src = self.fx.watch / name
        content = b"QUARANTINED-BYTES" + b"z" * 32
        q_file = self.fx.q / name
        self.fx.q.mkdir(parents=True, exist_ok=True)
        q_file.write_bytes(content)
        st = src.stat() if src.exists() else q_file.stat()
        src_hash = scanner.partial_content_hash(q_file)
        self.fx.db.upsert_file(str(src.resolve()), name, st.st_size, st.st_mtime, status="ok",
                               review_state="pending", scan_hash=src_hash)
        self.fx.db.set_review_state(str(src.resolve()), "quarantined", quarantine_path=str(q_file),
                                    source="auto")
        self.fx.db._con.execute("UPDATE files SET state_updated_at = ? WHERE path = ?",
                                ((datetime.now(timezone.utc) - timedelta(days=40)).isoformat(),
                                 str(src.resolve())))
        self.fx.db._con.commit()
        vcs = Path(config_module.Config().OUTPUT_DIR)
        vcs.mkdir(parents=True, exist_ok=True)
        sheet = vcs / scanner.sheet_filename(str(src.resolve()))
        sheet.write_bytes(b"jpg")
        return src, q_file, sheet, content

    def _auto_reject_cfg(self, **kw):
        write_config(quarantine_auto_reject_days=30, delete_on_reject=True,
                     arr_blocklist_on_reject=True, **kw)

    def _stale_stubs(self):
        # The fixture's own clip.mp4 is scanned too: keep that cheap.
        return [patch.object(scanner, "generate_vcs", lambda *a, **k: True),
                patch.object(scanner, "analyse_video_file",
                             lambda *a, **k: {"flagged": False, "labels": [], "max_conf": 0.0}),
                patch.object(scanner, "_send_webhook", lambda *a, **k: None)]

    def test_stale_auto_reject_deletes_the_analyzed_copy_and_records_the_verdict(self):
        src, q_file, sheet, _ = self._stale_quarantined()
        self._auto_reject_cfg()
        with patch.object(scanner.arr, "reject_in_arr", return_value=[]) as arr, \
                self._stale_stubs()[0], self._stale_stubs()[1], self._stale_stubs()[2], \
                self.assertLogs(scanner.log, level="INFO"):
            self.assertIsNone(scanner.run_scan(self.fx.db))
        self.assertFalse(q_file.exists())
        self.assertFalse(sheet.exists())
        row = dict(self.fx.db.get_file(str(src.resolve())))
        self.assertEqual((row["review_state"], row["state_source"]), ("rejected", "auto"))
        self.assertEqual(arr.call_count, 1)

    def test_stale_auto_reject_skips_a_row_the_operator_changed_meanwhile(self):
        src, q_file, sheet, _ = self._stale_quarantined()
        self._auto_reject_cfg()
        real = Database.get_stale_quarantined

        def listing(db, *a, **k):
            rows = real(db, *a, **k)
            # An operator action lands after the listing: the revision moves.
            self.fx.db.set_review_state(str(src.resolve()), "approved", source="user")
            return rows

        with patch.object(Database, "get_stale_quarantined", listing), \
                patch.object(scanner.arr, "reject_in_arr", return_value=[]) as arr, \
                self._stale_stubs()[0], self._stale_stubs()[1], self._stale_stubs()[2], \
                self.assertLogs(scanner.log, level="INFO") as ctx:
            self.assertIsNone(scanner.run_scan(self.fx.db))
        self.assertTrue(q_file.exists(), "nothing deleted")
        self.assertTrue(sheet.exists())
        self.assertEqual(self.fx.db.get_file(str(src.resolve()))["review_state"], "approved",
                         "the operator's verdict stands")
        self.assertFalse(arr.called)
        self.assertTrue(any("operator acted" in m for m in ctx.output), ctx.output)

    def test_stale_auto_reject_refuses_a_quarantine_copy_that_is_not_the_analyzed_version(self):
        src, q_file, sheet, content = self._stale_quarantined()
        self._auto_reject_cfg()
        # Same size, same mtime, different middle bytes: the copy is no
        # longer what the row analyzed (size/mtime pass, scan_hash does not).
        row = dict(self.fx.db.get_file(str(src.resolve())))
        with open(q_file, "r+b") as fh:
            fh.seek(len(content) // 2)
            fh.write(b"CHANGED")
        os.utime(q_file, (q_file.stat().st_atime, row["mtime"]))
        self.assertEqual(q_file.stat().st_size, row["size"])
        self.assertLessEqual(abs(q_file.stat().st_mtime - row["mtime"]), 1)
        self.assertNotEqual(scanner.partial_content_hash(q_file), row["scan_hash"])
        with patch.object(scanner.arr, "reject_in_arr", return_value=[]) as arr, \
                self._stale_stubs()[0], self._stale_stubs()[1], self._stale_stubs()[2], \
                self.assertLogs(scanner.log, level="ERROR") as ctx:
            self.assertIsNone(scanner.run_scan(self.fx.db))
        self.assertTrue(q_file.exists(), "the copy is left alone")
        self.assertTrue(sheet.exists())
        self.assertFalse(arr.called)
        self.assertEqual(self.fx.db.get_file(str(src.resolve()))["review_state"], "quarantined")
        self.assertTrue(any("not the analyzed version" in m for m in ctx.output), ctx.output)
        errs = [e[0] for e in self.fx.db._con.execute(
            "SELECT message FROM errors WHERE path = ?", (str(src.resolve()),)).fetchall()]
        self.assertTrue(any("not the analyzed version" in e for e in errs), errs)

    def test_stale_auto_reject_waits_for_a_scan_of_the_same_file(self):
        src, q_file, sheet, _ = self._stale_quarantined()
        self._auto_reject_cfg()
        cfg = config_module.Config()
        with scanner._scan_lock(scanner._file_lock_name(str(src.resolve())), cfg), \
                patch.object(scanner.arr, "reject_in_arr", return_value=[]) as arr, \
                self._stale_stubs()[0], self._stale_stubs()[1], self._stale_stubs()[2], \
                self.assertLogs(scanner.log, level="INFO"):
            self.assertIsNone(scanner.run_scan(self.fx.db))
        self.assertTrue(q_file.exists(), "a scan of the file is running: nothing deleted")
        self.assertFalse(arr.called)

    # ── zero successful model frames ───────────────────────────────
    def test_zero_successful_model_frames_is_an_analysis_failure_never_clean(self):
        # The old dummy-detector probe: every frame fails in the detector.
        video = self.fx.video
        dummy = SimpleNamespace(detect=lambda _: (_ for _ in ()).throw(RuntimeError("fixture")))
        with patch.object(nudenet_scanner, "_get_detector", return_value=dummy), \
                patch.object(nudenet_scanner, "_extract_frames", return_value=["f1", "f2"]), \
                self.assertLogs(nudenet_scanner.log, level="ERROR"):
            result = nudenet_scanner.analyse_video(str(video))
        self.assertTrue(result["error"], "an analysis failure, not a clean verdict")
        self.assertFalse(result["flagged"])
        self.assertEqual(result["max_conf"], 0.0)
        # Partly failing frames are fine: one judged frame is a real result.
        calls = []

        def flaky(_):
            calls.append(1)
            if len(calls) == 1:
                raise RuntimeError("fixture")
            return []

        with patch.object(nudenet_scanner, "_get_detector",
                          return_value=SimpleNamespace(detect=flaky)), \
                patch.object(nudenet_scanner, "_extract_frames", return_value=["f1", "f2"]), \
                self.assertLogs(nudenet_scanner.log, level="WARNING"):
            result = nudenet_scanner.analyse_video(str(video))
        self.assertIsNone(result["error"])
        # Through the scanner: status='error' (exit 4), never 'approved'.
        # (analyse_video_file is re-bound explicitly: an earlier test module
        # replaces it on the scanner module without restoring.)
        real_analyse = lambda v, c: nudenet_scanner.analyse_video(   # noqa: E731
            str(v), threshold=c.NUDENET_THRESHOLD, num_frames=c.NUDENET_FRAMES)
        with patch.object(nudenet_scanner, "_get_detector", return_value=dummy), \
                patch.object(nudenet_scanner, "_extract_frames", return_value=["f1", "f2"]), \
                patch.object(scanner, "analyse_video_file", real_analyse), \
                patch.object(scanner, "generate_vcs", lambda *a, **k: True), \
                patch.object(scanner, "_send_webhook", lambda *a, **k: None), \
                self.assertLogs(scanner.log, level="ERROR"):
            status = scanner.process_one(video, self.fx.db, "radarr", force=True)
        self.assertEqual(status, "error")
        row = self.fx.row()
        self.assertEqual((row["status"], row["review_state"]), ("error", "pending"))
        with patch.object(sys, "argv", ["scanner.py", "--file", str(video), "--force"]), \
                patch.object(nudenet_scanner, "_get_detector", return_value=dummy), \
                patch.object(nudenet_scanner, "_extract_frames", return_value=["f1", "f2"]), \
                patch.object(scanner, "analyse_video_file", real_analyse), \
                patch.object(scanner, "generate_vcs", lambda *a, **k: True), \
                patch.object(scanner, "_send_webhook", lambda *a, **k: None), \
                self.assertLogs(scanner.log, level="ERROR"), self.assertRaises(SystemExit) as cm:
            scanner.main()
        self.assertEqual(cm.exception.code, 4)

    # ── rename carry ───────────────────────────────────────────────
    def _carry_case(self, statuses, same_hash=True, reappeared=False, legacy_sheet=False):
        """Old rows with the new file's fingerprint (size, mtime, scan_hash),
        each with a user verdict; the old paths are ENOENT unless reappeared."""
        fx = self.fx
        new = fx.watch / "renamed.mkv"
        new.write_bytes(fx.content)
        st = new.stat()
        target = scanner.partial_content_hash(new)
        db = fx.db
        olds = []
        for i, status in enumerate(statuses):
            old = fx.watch / f"old-{i}.mkv"
            db.upsert_file(str(old.resolve()), old.name, st.st_size, st.st_mtime, status=status,
                           review_state="approved" if i == 0 else "rejected",
                           scan_hash=target if same_hash else "0" * 64)
            db.set_review_state(str(old.resolve()), "approved" if i == 0 else "rejected")
            if status == "missing":
                db._con.execute("UPDATE files SET status='missing', missing_since=? WHERE path=?",
                                ("2026-01-01T00:00:00+00:00", str(old.resolve())))
                db._con.commit()
            if reappeared:
                old.write_bytes(fx.content)
            olds.append(old)
        vcs = Path(config_module.Config().OUTPUT_DIR)
        vcs.mkdir(parents=True, exist_ok=True)
        from pathutil import sheet_filename
        new_sheet = vcs / sheet_filename(str(new.resolve()))
        for i in range(4):
            (vcs / f"old-{i}.jpg").unlink(missing_ok=True)
            (vcs / sheet_filename(str((fx.watch / f"old-{i}.mkv").resolve()))).unlink(missing_ok=True)
        new_sheet.unlink(missing_ok=True)           # a previous test may have moved one here
        if legacy_sheet:
            sheet = vcs / "old-0.jpg"          # legacy <stem>.jpg, pre-hash name
            sheet.write_bytes(b"jpg")
        else:
            sheet = vcs / sheet_filename(str(olds[0].resolve()))
            sheet.write_bytes(b"jpg")
        return new, olds, sheet, new_sheet

    def _run_carry(self, new):
        with patch.object(scanner, "generate_vcs", return_value=True), \
                patch.object(scanner, "analyse_video_file",
                             return_value={"flagged": False, "labels": [], "max_conf": 0.0}) as a, \
                patch.object(scanner, "_send_webhook"), \
                self.assertLogs(scanner.log, level="INFO"):
            return scanner.process_one(new, self.fx.db, "radarr", force=True), a.call_count

    def test_rename_carries_a_unique_ok_candidate_confirmed_gone(self):
        new, olds, sheet, new_sheet = self._carry_case(["ok"])
        ans, analysed = self._run_carry(new)
        self.assertEqual((ans, analysed), ("skipped", 0), "carried: the verdict stands")
        self.assertIsNone(self.fx.db.get_file(str(olds[0].resolve())), "old row retired")
        self.assertEqual(self.fx.db.get_file(str(new.resolve()))["review_state"], "approved")
        self.assertFalse(sheet.exists())
        self.assertTrue(new_sheet.exists(), "the owned sheet moved along")

    def test_rename_prefers_the_missing_row_over_an_ok_row_with_equal_bytes(self):
        new, olds, sheet, new_sheet = self._carry_case(["ok", "missing"])
        ans, analysed = self._run_carry(new)
        self.assertEqual((ans, analysed), ("skipped", 0))
        self.assertIsNotNone(self.fx.db.get_file(str(olds[0].resolve())), "the ok row stays")
        self.assertIsNone(self.fx.db.get_file(str(olds[1].resolve())), "the missing row carried")
        self.assertEqual(self.fx.db.get_file(str(new.resolve()))["review_state"], "rejected")
        # The ok row's sheet (old-0) is not the carried row's: it must not move.
        self.assertTrue(sheet.exists())

    def test_rename_carries_nothing_for_two_equal_standing_candidates(self):
        for statuses in (["ok", "ok"], ["missing", "missing"]):
            with self.subTest(statuses=statuses):
                db, _ = fresh_db("carry-" + "-".join(statuses))
                self.fx.db = db
                new, olds, sheet, new_sheet = self._carry_case(statuses)
                ans, analysed = self._run_carry(new)
                self.assertEqual((ans, analysed), ("processed", 1), "ambiguous: normal scan")
                for old in olds:
                    self.assertIsNotNone(db.get_file(str(old.resolve())), "nothing retired")
                self.assertTrue(sheet.exists())
                self.assertFalse(new_sheet.exists())
                db.close()

    def test_rename_carries_nothing_for_different_bytes(self):
        new, olds, sheet, new_sheet = self._carry_case(["ok"], same_hash=False)
        ans, analysed = self._run_carry(new)
        self.assertEqual((ans, analysed), ("processed", 1))
        self.assertIsNotNone(self.fx.db.get_file(str(olds[0].resolve())))
        self.assertTrue(sheet.exists())

    def test_reappeared_old_path_loses_its_missing_label_before_any_carry_decision(self):
        new, olds, sheet, new_sheet = self._carry_case(["missing"], reappeared=True)
        ans, analysed = self._run_carry(new)
        self.assertEqual((ans, analysed), ("processed", 1), "two live files: no carry")
        old = dict(self.fx.db.get_file(str(olds[0].resolve())))
        self.assertEqual((old["status"], old["review_state"], old["missing_since"]),
                         ("ok", "approved", None), "the live row keeps its verdict, label lifted")
        self.assertTrue(olds[0].exists())
        self.assertTrue(sheet.exists(), "its sheet stays with the live row")
        self.assertEqual(self.fx.db.get_file(str(new.resolve()))["review_state"], "approved")

    def test_legacy_sheet_shared_with_another_record_is_not_moved(self):
        new, olds, sheet, new_sheet = self._carry_case(["ok"], legacy_sheet=True)
        # Another record shares the stem "old-0": the legacy sheet is not owned.
        other = self.fx.watch / "other" / "old-0.mp4"
        other.parent.mkdir(parents=True, exist_ok=True)
        other.write_bytes(b"other")
        self.fx.db.upsert_file(str(other.resolve()), other.name, 5, 1.0, status="ok",
                               review_state="pending")
        ans, analysed = self._run_carry(new)
        self.assertEqual((ans, analysed), ("skipped", 0), "the verdict is still carried")
        self.assertTrue(sheet.exists(), "the shared legacy sheet did not move")
        self.assertFalse(new_sheet.exists())
        self.assertTrue(other.exists())

    def test_no_carry_while_a_scan_of_the_old_path_is_running(self):
        new, olds, sheet, new_sheet = self._carry_case(["ok"])
        cfg = config_module.Config()
        with scanner._scan_lock(scanner._file_lock_name(str(olds[0].resolve())), cfg):
            ans, analysed = self._run_carry(new)
        self.assertEqual((ans, analysed), ("processed", 1), "old path busy: normal scan")
        self.assertIsNotNone(self.fx.db.get_file(str(olds[0].resolve())))
        self.assertTrue(sheet.exists())


# ── item 2: the admission barrier ───────────────────────────────────
class BarrierTests(WebCase):

    def test_shared_claims_coexist_and_exclude_the_exclusive_one_across_processes(self):
        # Shared + shared: both granted (one held by a child process).
        A = os.path.join(_BASE, "a")
        lock = str(fileops.scan_lock_dir(A) / "x.lock")
        code = ("import fcntl, sys, time\n"
                "fh = open(sys.argv[1], 'a+')\n"
                "fcntl.flock(fh, fcntl.LOCK_SH | fcntl.LOCK_NB)\n"
                "print('held', flush=True)\n"
                "time.sleep(5)\n")
        proc = subprocess.Popen([sys.executable, "-c", code, lock], stdout=subprocess.PIPE, text=True)
        try:
            self.assertEqual(proc.stdout.readline().strip(), "held")
            fh = fileops.acquire_lock(A, "x", shared=True)
            self.assertIsNotNone(fh, "a second shared claim is granted")
            self.assertIsNone(fileops.acquire_lock(A, "x", timeout=0.2),
                              "the exclusive claim waits for the shared ones and gives up")
            fh.close()
            # Drain: the child's claim goes away → exclusive is granted.
            proc.terminate()
            proc.wait(timeout=5)
            excl = fileops.acquire_lock(A, "x", timeout=2.0)
            self.assertIsNotNone(excl, "exclusive once the shared claims are gone")
            self.assertIsNone(fileops.acquire_lock(A, "x", shared=True),
                              "and then no shared claim is granted")
            excl.close()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)

    def test_scanner_child_exits_6_and_touches_nothing_while_a_restore_holds_admission(self):
        fx = ScannerFixture(_BASE)
        try:
            cli = Path(_BASE, "cli.py")
            cli.write_text(
                "import sys\n"
                f"sys.path.insert(0, {REPO!r})\n"
                "from unittest.mock import patch\n"
                "import scanner\n"
                "sys.argv = ['scanner.py', '--file', sys.argv[1], '--force']\n"
                "with patch.object(scanner, 'generate_vcs', return_value=True), \\\n"
                "     patch.object(scanner, 'analyse_video_file', return_value={'flagged': False, 'labels': [], 'max_conf': 0.0}), \\\n"
                "     patch.object(scanner, '_send_webhook'):\n"
                "    scanner.main()\n")
            with fileops.admission_exclusive(_BASE, 0) as excl:
                self.assertTrue(excl)
                r = subprocess.run([sys.executable, str(cli), str(fx.video)],
                                   capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 6, r.stdout + r.stderr)
            self.assertEqual(fx.row()["review_state"], "pending", "no row written")
            self.assertTrue(fx.video.exists())
            # Free again: the same CLI call processes the file.
            r = subprocess.run([sys.executable, str(cli), str(fx.video)],
                               capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertEqual(self.with_db(lambda db: db.get_file(str(fx.video.resolve()))["review_state"]),
                             "approved", "processed by the child (into the server's DB file)")
        finally:
            fx.close()

    def test_restore_holds_the_exclusive_claim_from_preflight_through_publication(self):
        seen = {}
        orig = self.s._import_backup_to_stage

        def stage(*a):
            with fileops.admission_shared(_BASE) as shared:
                seen["during_staging"] = shared
            orig(*a)

        backup = os.path.join(_BASE, "barrier-backup.db")
        for suffix in ("", "-wal", "-shm"):
            try:
                os.unlink(backup + suffix)
            except FileNotFoundError:
                pass
        src = Database(backup)
        src.set_poller_state("sonarr_last_id", "77")
        src.close()
        real_replace = os.replace

        def replace(a, b):
            with fileops.admission_shared(_BASE) as shared:
                seen["at_replace"] = shared
            return real_replace(a, b)

        with patch.object(self.s, "_import_backup_to_stage", stage), \
                patch.object(self.s.os, "replace", replace), \
                patch.object(poller, "scanner_processes", return_value=[]):
            r = self.client.post("/api/backup/restore/db",
                                 data={"file": (io.BytesIO(open(backup, "rb").read()), "b.db")},
                                 headers=self.hdr, content_type="multipart/form-data")
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertEqual(seen, {"during_staging": False, "at_replace": False},
                         "no shared claim is granted while the restore holds the barrier")
        with fileops.admission_exclusive(_BASE, 0) as excl:
            self.assertTrue(excl, "released after the restore")
        self.assertEqual(self.with_db(lambda db: db.get_poller_state("sonarr_last_id")), "77")

    def test_operator_routes_refuse_with_409_while_a_restore_holds_admission(self):
        fx = ScannerFixture(_BASE, "op.mkv")
        try:
            # The routes work on the server's DB, not the fixture's handle.
            with self.s.db_lease() as db:
                st = fx.video.stat()
                db.upsert_file(str(fx.video.resolve()), fx.video.name, st.st_size, st.st_mtime,
                               status="ok", review_state="pending")
                db.upsert_file("/gone/x.mkv", "x.mkv", 1, 1.0, status="ok", review_state="approved")
                db._con.execute("UPDATE files SET status='missing', missing_since='2020-01-01T00:00:00+00:00' "
                                "WHERE path='/gone/x.mkv'")
                db.upsert_file(str((fx.watch / "rej.mkv").resolve()), "rej.mkv", 1, 1.0, status="ok",
                               review_state="rejected")
                db._con.commit()
            with fileops.admission_exclusive(_BASE, 0) as excl:
                self.assertTrue(excl)
                # Round 6: the purge needs the confirmed rows — fetched here
                # (a read is fine during a restore) and then refused like
                # every other route.
                purge_rows = [{"path": r["source_path"], "revision": r["revision"], "incarnation": r["incarnation"]}
                              for r in self.client.get("/api/sheets?state=missing",
                                                       headers=self.hdr).get_json()]
                for path, kw in (
                    ("/api/sheets/approve", {"json": {"stem": "op"}}),
                    ("/api/sheets/reject", {"json": {"stem": "op"}}),
                    ("/api/sheets/quarantine", {"json": {"stem": "op"}}),
                    ("/api/sheets/requeue", {"json": {"stem": "op"}}),
                    ("/api/missing/purge", {"json": {"rows": purge_rows}}),
                    ("/api/db/clean", {}),
                ):
                    r = self.client.post(path, headers=self.hdr, **kw)
                    self.assertIn(r.status_code, (409,), (path, r.get_data(as_text=True)))
                    body = r.get_json()
                    msg = body.get("message") or json.dumps(body.get("failed"))
                    self.assertIn("restore", msg, (path, body))
                # remove-rejected reports a refusal per stem instead of a 409
                # status: the record must survive.
                r = self.client.post("/api/sheets/remove-rejected", json={"stem": "rej"},
                                     headers=self.hdr)
                self.assertEqual(r.get_json()["removed"], [], r.get_data(as_text=True))
                self.assertEqual(self.with_db(lambda db: db.get_file(str((fx.watch / "rej.mkv").resolve()))["review_state"]),
                                 "rejected")
            self.assertEqual(self.with_db(lambda db: db.get_file(str(fx.video.resolve()))["review_state"]),
                             "pending", "nothing applied")
        finally:
            fx.close()

    def test_poller_commit_is_skipped_while_a_restore_holds_admission(self):
        db, path = fresh_db("poll.db")
        try:
            write_config(sonarr_api_key="k", watch_folders=["/tv"], poll_max_pages=20)
            db.set_poller_state("sonarr_last_id", "10")

            def fake(url, key):
                from urllib.parse import parse_qs, urlsplit
                q = parse_qs(urlsplit(url).query)
                if int(q["eventType"][0]) != 3:
                    return {"page": 1, "pageSize": 50, "totalRecords": 0, "records": []}
                return {"page": 1, "pageSize": 100, "totalRecords": 12,
                        "records": [{"id": i, "eventType": 3, "date": "2026-12-16T00:00:00Z",
                                     "data": {"importedPath": f"/tv/ep{i:03d}.mkv"}} for i in range(11, 13)]}

            with patch.object(poller, "api_get", fake), \
                    fileops.admission_exclusive(_BASE, 0) as excl, \
                    self.assertLogs(poller.log, level="INFO") as ctx:
                self.assertTrue(excl)
                poller.poll_sonarr(db)
            summary = [m for m in ctx.output if "[sonarr] history poll:" in m][0]
            self.assertIn("outcome=restore_in_progress", summary)
            self.assertIn("cursor[3]=10→10", summary)
            self.assertIn("queued=0 attempted=2", summary)
            self.assertEqual(db.get_poller_state("sonarr_last_id"), "10", "cursor unchanged")
            self.assertEqual(db.scan_queue_depth(), 0)
            # Released: the same poll commits.
            with patch.object(poller, "api_get", fake), self.assertLogs(poller.log, level="INFO"):
                poller.poll_sonarr(db)
            self.assertEqual(db.get_poller_state("sonarr_last_id"), "12")
            self.assertEqual(db.scan_queue_depth(), 2)
        finally:
            db.close()

    def test_dispatcher_pauses_outcomes_and_launches_while_a_restore_holds_admission(self):
        poller._running.clear()
        poller._others.clear()
        poller.open_admission()
        db, path = fresh_db("disp.db")
        try:
            db.enqueue_scans_and_advance(
                [{"path": "/tv/a.mkv", "source": "sonarr", "reason": "imported", "history_id": 1},
                 {"path": "/tv/b.mkv", "source": "sonarr", "reason": "imported", "history_id": 2}],
                {"sonarr_last_id": "2"})
            cfg = SimpleNamespace(MAX_CONCURRENT_SCANS=1, VCSI_TIMEOUT_SECONDS=300,
                                  LOG_FILE=os.path.join(_BASE, "disp.log"), WATCH_FOLDERS=["/tv"],
                                  DB_FILE=path, BASE_DIR=_BASE)
            procs = []

            def popen(cmd, **kw):
                p = SimpleNamespace(pid=1000 + len(procs), rc=None, killed=False)
                p.poll = lambda: p.rc
                p.kill = lambda: setattr(p, "killed", True) or setattr(p, "rc", -9)
                p.wait = lambda timeout=None: p.rc
                procs.append(p)
                return p

            with patch.object(poller.subprocess, "Popen", popen):
                poller.dispatch_queue(db, cfg)                      # start a
                self.assertEqual(len(procs), 1)
                procs[0].rc = 0                                      # a exited
                with fileops.admission_exclusive(_BASE, 0) as excl, \
                        self.assertLogs(poller.log, level="INFO") as ctx:
                    self.assertTrue(excl)
                    poller.dispatch_queue(db, cfg)                  # paused
                self.assertIn("/tv/a.mkv", poller._running, "the exited child stays registered")
                self.assertEqual(len(procs), 1, "no launch while paused")
                self.assertEqual(db.scan_queue_depth(), 2, "no outcome written")
                self.assertTrue(any("outcomes paused: a database restore holds admission" in m
                                    for m in ctx.output), ctx.output)
                with self.assertLogs(poller.log, level="INFO") as ctx3:
                    poller.dispatch_queue(db, cfg)                  # resumed
                self.assertNotIn("/tv/a.mkv", poller._running)
                self.assertEqual(len(procs), 2, "b launched: %s" % ctx3.output)
                self.assertEqual(db.scan_queue_depth(), 1)
                procs[1].rc = 0
                poller.dispatch_queue(db, cfg)
                self.assertEqual(db.scan_queue_depth(), 0)
        finally:
            for job in list(poller._running.values()) + list(poller._others):
                if isinstance(job.proc, subprocess.Popen) and job.proc.poll() is None:
                    job.kill_group()
                    job.proc.wait(timeout=5)
                job.close()
            poller._running.clear()
            poller._others.clear()
            db.close()

    def test_lock_storage_probe_failures_are_reported_as_503_with_the_errno(self):
        backup = os.path.join(_BASE, "probe-backup.db")
        for suffix in ("", "-wal", "-shm"):
            try:
                os.unlink(backup + suffix)
            except FileNotFoundError:
                pass
        src = Database(backup)
        src.set_poller_state("k", "v")
        src.close()
        payload = open(backup, "rb").read()
        # Directory access failure.
        with patch.object(fileops, "scan_lock_dir", side_effect=OSError(errno.EROFS, "read-only")):
            with self.assertRaises(OSError) as cm:
                fileops.held_scan_locks(_BASE)
            self.assertEqual(cm.exception.errno, errno.EROFS)
        with patch.object(self.s, "admission_exclusive",
                          side_effect=OSError(errno.EROFS, "read-only fs")):
            r = self.client.post("/api/backup/restore/db",
                                 data={"file": (io.BytesIO(payload), "b.db")},
                                 headers=self.hdr, content_type="multipart/form-data")
        self.assertEqual(r.status_code, 503, r.get_data(as_text=True))
        self.assertIn("EROFS", r.get_json()["message"])
        # A lock file that cannot be opened is a probe failure too, not "held".
        lock_dir = fileops.scan_lock_dir(_BASE)
        bad = lock_dir / "broken.lock"
        bad.write_bytes(b"")
        bad.chmod(0o000)
        try:
            with self.assertRaises(PermissionError):
                fileops.held_scan_locks(_BASE)
            real_excl = fileops.admission_exclusive

            @contextlib.contextmanager
            def excl_then_probe(base, timeout):
                # The barrier itself is fine; the per-file probe inside the
                # preflight must surface the EACCES as 503.
                with real_excl(base, timeout) as held:
                    yield held

            with patch.object(self.s, "admission_exclusive", excl_then_probe), \
                    patch.object(poller, "scanner_processes", return_value=[]):
                r = self.client.post("/api/backup/restore/db",
                                     data={"file": (io.BytesIO(payload), "b.db")},
                                     headers=self.hdr, content_type="multipart/form-data")
            self.assertEqual(r.status_code, 503, r.get_data(as_text=True))
            self.assertIn("EACCES", r.get_json()["message"])
        finally:
            bad.chmod(0o644)
            bad.unlink()


# ── item 3: sentinel-gated cleanup ──────────────────────────────────
class SentinelTests(WebCase):

    def setUp(self):
        super().setUp()
        self.base = tempfile.mkdtemp(prefix="safescanarr-r4-sentinel-")
        write_config(watch_folders=[self.base], scan_schedule_enabled=False)
        self.gone = os.path.join(self.base, "gone-approved.mkv")
        self.gone_pending = os.path.join(self.base, "gone-pending.mkv")
        with self.s.db_lease() as db:
            for p, state in ((self.gone, "approved"), (self.gone_pending, "pending")):
                # Round 8: evidence comes from a PRESENT media descriptor —
                # the fixture's media is present when its row is written.
                Path(p).write_bytes(b"x")
                db.upsert_file(p, os.path.basename(p), 10, 1.0, status="ok", review_state=state,
                               state_source="user")
                os.unlink(p)

    def tearDown(self):
        self.s._reset_db()
        shutil.rmtree(self.base, ignore_errors=True)
        super().tearDown()

    def with_db(self, fn):
        with self.s.db_lease() as db:
            return fn(db)

    def sweep(self, roots=None):
        return self.with_db(lambda db: db.mark_missing_files(roots or [self.base]))

    def purge(self):
        """Purge through the route with the CONFIRMED rows (round-6 fix 6):
        exactly what the missing list served, at the revision it served."""
        rows = [{"path": r["source_path"], "revision": r["revision"], "incarnation": r["incarnation"]}
                for r in self.client.get("/api/sheets?state=missing",
                                         headers=self.hdr).get_json()]
        return self.client.post("/api/missing/purge",
                                json={"rows": rows}, headers=self.hdr)

    def trust_and_label(self, probe=None):
        # Trust the root (the trusting pass records the candidates), label,
        # backdate: purgeable but for the identity/sentinel rules.
        ctx = patch.object(Database, "_probe_root", probe) if probe is not None else contextlib.nullcontext()
        with ctx:
            for _ in range(Database.ROOT_IDENTITY_CONFIRM_SWEEPS):
                self.sweep()
            self.sweep()                      # labelled
        self.with_db(lambda db: db._con.execute(
            "UPDATE files SET missing_since = ? WHERE status = 'missing'",
            ((datetime.now(timezone.utc) - timedelta(days=8)).isoformat(),)))
        self.with_db(lambda db: db._con.commit())

    def test_without_the_sentinel_nothing_is_removed_and_the_reason_names_the_fix(self):
        self.trust_and_label()
        self.assertEqual(self.with_db(lambda db: len(db.list_missing_files())), 2)
        r = self.purge()
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertEqual((r.get_json()["removed"], r.get_json()["skipped"]), (0, 2))
        self.assertEqual({x["reason"] for x in r.get_json()["refused"]}, {Database.ROOT_SENTINEL_HINT})
        self.assertIn(".safescanarr-root", Database.ROOT_SENTINEL_HINT)
        self.assertIn("create it once by hand", Database.ROOT_SENTINEL_HINT)
        r = self.client.post("/api/db/clean", headers=self.hdr)
        self.assertEqual((r.get_json()["removed"], r.get_json()["refused"]), (0, 2))
        self.assertEqual(self.with_db(lambda db: len(db.list_missing_files())), 2)
        # Labelling is NOT gated on the sentinel: rows were labelled above.
        # Create the sentinel by hand: now the same rows are purgeable.
        Path(self.base, Database.ROOT_SENTINEL).write_bytes(b"ok\n")
        r = self.purge()
        self.assertEqual((r.get_json()["removed"], r.get_json()["skipped"]), (2, 0), r.get_data(as_text=True))
        self.assertEqual(self.with_db(lambda db: len(db.list_missing_files())), 0)

    def test_identity_change_needs_a_fresh_streak_of_the_same_new_identity_even_with_the_sentinel(self):
        Path(self.base, Database.ROOT_SENTINEL).write_bytes(b"ok\n")
        # Round 5: the root's identity AND the paths' backing mount both come
        # from the mount table, so the identities are injected there. A is
        # the library; B is the same mount point remounted (new device).
        resolved = os.path.realpath(self.base)
        table_a = staticmethod(lambda: [("/", "0:0", 1), (resolved, "8:8", 500)])
        table_b = staticmethod(lambda: [("/", "0:0", 1), (resolved, "9:9", 501)])
        # Round 6: the backing mount is EVIDENCE recorded while the media is
        # present — so both files exist and are observed once under table A.
        for p in (self.gone, self.gone_pending):
            Path(p).write_bytes(b"x")
        with fake_mounts(table_a):
            self.sweep()
        for p in (self.gone, self.gone_pending):
            Path(p).unlink()
        with fake_mounts(table_a):
            self.trust_and_label()
        self.assertIn("8:8", self.with_db(lambda db: db.get_poller_state("watch_root_identity")))
        self.assertEqual(self.with_db(lambda db: len(db.list_missing_files())), 2)
        for observation in (1, 2):
            with fake_mounts(table_b):
                self.sweep()
                result = self.with_db(lambda db: db.purge_missing_files([self.base]))
            self.assertEqual(result["removed"], [],
                             "not purgeable under a %d-observation-old identity" % observation)
            self.assertEqual({r for _, r in result["refused"]}, {"watch root identity not trusted"})
        # Three consistent observations of the NEW identity AND the sentinel
        # (round 7): the remount voids the old labels INERT — their date is
        # cleared and their backing-mount evidence is KEPT (the current
        # topology is not evidence for absent media). Nothing is re-labelled
        # from absence and nothing is purgeable under the new mount; the
        # records are kept until their files are seen present again.
        with fake_mounts(table_b):
            self.sweep()
            result = self.with_db(lambda db: db.purge_missing_files([self.base]))
            self.assertEqual(result["removed"], [])
            self.assertEqual({r for _, r in result["refused"]},
                             {"missing since unknown (labelled before this build, restored, or "
                              "voided by a library remount — the record is kept until its file "
                              "is seen present again)"})
            for _ in range(3):
                self.sweep()
            rows = self.with_db(lambda db: db.list_missing_files())
            self.assertEqual(len(rows), 2, "still missing records, never re-labelled from absence")
            self.assertTrue(all(r["missing_since"] is None and '"8:8"' in r["missing_mount"] for r in rows),
                            [dict(r) for r in rows])
            # A file seen PRESENT again under the new mount is un-labelled
            # with the mount it is verifiably back on as its evidence; when
            # it vanishes once more it is labelled under THAT mount, and
            # after a fresh 7 days it is purgeable.
            Path(self.gone).write_bytes(b"back")
            self.sweep()
            row = self.with_db(lambda db: db.get_file(self.gone))
            self.assertEqual((row["status"], json.loads(row["missing_mount"])[0]), ("ok", "9:9"))
            Path(self.gone).unlink()
            self.sweep()
            self.sweep()
            row = self.with_db(lambda db: db.get_file(self.gone))
            self.assertEqual((row["status"], json.loads(row["missing_mount"])[0]), ("missing", "9:9"))
            self.with_db(lambda db: db._con.execute(
                "UPDATE files SET missing_since = ? WHERE path = ?",
                ((datetime.now(timezone.utc) - timedelta(days=8)).isoformat(), self.gone)))
            self.with_db(lambda db: db._con.commit())
            result = self.with_db(lambda db: db.purge_missing_files([self.base]))
            self.assertEqual([r["path"] for r in result["removed"]], [self.gone], result)
        # Without the sentinel the same trusted new identity still removes nothing.
        self.with_db(lambda db: db.upsert_file(self.gone, "gone-approved.mkv", 10, 1.0, status="ok",
                                               review_state="approved"))
        self.with_db(lambda db: db._con.execute(
            "UPDATE files SET status='missing', missing_since='2020-01-01T00:00:00+00:00' WHERE path=?",
            (self.gone,)))
        self.with_db(lambda db: db._con.commit())
        Path(self.base, Database.ROOT_SENTINEL).unlink()
        with fake_mounts(table_b):
            result = self.with_db(lambda db: db.purge_missing_files([self.base]))
        # (the other, still-voided record is refused with its own reason)
        self.assertEqual(result["removed"], [])
        self.assertEqual(dict(result["refused"]).get(self.gone), Database.ROOT_SENTINEL_HINT)

    def test_identity_change_resets_the_roots_candidates(self):
        self.with_db(lambda db: db.upsert_file(self.gone_pending, "gone-pending.mkv", 10, 1.0,
                                               status="ok", review_state="pending", state_source="user"))
        r = None
        for _ in range(Database.ROOT_IDENTITY_CONFIRM_SWEEPS):
            r = self.sweep()                       # trusted under identity A on the third pass…
        self.assertEqual((r["missing"], r["candidates"]), (0, 2), "…which records the first observation")
        changed = staticmethod(lambda r: ["0:0", "/fallback"])
        with patch.object(Database, "_probe_root", changed):
            for _ in range(Database.ROOT_IDENTITY_CONFIRM_SWEEPS - 1):
                r = self.sweep()
                self.assertEqual((r["missing"], r["candidates"]), (0, 0),
                                 "an absence observed under A is no candidate under B")
            r = self.sweep()                       # B trusted now: candidates start over
            self.assertEqual((r["missing"], r["candidates"]), (0, 2))
            r = self.sweep()
            self.assertEqual(r["missing"], 2, "labelled only on B's own second observation")

    def test_deepest_matching_root_owns_the_path(self):
        tv = os.path.join(self.base, "tv")
        os.makedirs(tv, exist_ok=True)
        roots = Database._resolved_roots([self.base, tv])
        p = os.path.join(tv, "show", "ep.mkv")
        self.assertEqual(Database._root_for(p, roots), tv)
        self.assertEqual(Database._root_for(os.path.join(self.base, "top.mkv"), roots), self.base)
        self.assertEqual(Database._root_for("/elsewhere/x.mkv", roots), None)
        # Only the deepest root's sentinel decides for a path under it.
        Path(tv, Database.ROOT_SENTINEL).write_bytes(b"ok\n")      # tv has it, base does not
        self.with_db(lambda db: db.upsert_file(p, "ep.mkv", 10, 1.0, status="ok",
                                               review_state="approved"))
        self.with_db(lambda db: db._con.execute(
            "UPDATE files SET status='missing', missing_since='2020-01-01T00:00:00+00:00' WHERE path=?", (p,)))
        self.with_db(lambda db: db._con.commit())
        roots = self.with_db(lambda db: db._resolved_roots([self.base, tv]))
        now = datetime.now(timezone.utc)
        row = self.with_db(lambda db: db.get_file(p))
        self.with_db(lambda db: db._con.execute(
            "UPDATE files SET status='missing', missing_since='2020-01-01T00:00:00+00:00' WHERE path=?",
            (self.gone,)))
        self.with_db(lambda db: db._con.commit())
        top = self.with_db(lambda db: db.get_file(self.gone))
        # Round 5: identities come from the mount table; the rows carry the
        # backing mount recorded as EVIDENCE while present (here: by hand,
        # 3-element [device, mount point, mount id] as round 6 records it).
        resolved_base, resolved_tv = os.path.realpath(self.base), os.path.realpath(tv)
        table = staticmethod(lambda: [("/", "0:0", 1), (resolved_base, "8:8", 500),
                                     (resolved_tv, "8:9", 501)])
        ident = {tv: {"identity": ["8:9", resolved_tv, 501], "count": 3},
                 self.base: {"identity": ["8:8", resolved_base, 500], "count": 3}}
        self.with_db(lambda db: db._con.execute(
            "UPDATE files SET missing_mount=? WHERE path=?",
            (json.dumps(["8:9", resolved_tv, 501]), p)))
        self.with_db(lambda db: db._con.execute(
            "UPDATE files SET missing_mount=? WHERE path=?",
            (json.dumps(["8:8", resolved_base, 500]), self.gone)))
        self.with_db(lambda db: db._con.commit())
        row = self.with_db(lambda db: db.get_file(p))
        top = self.with_db(lambda db: db.get_file(self.gone))
        with fake_mounts(table):
            # The deepest root (tv) carries the sentinel → the path under it is purgeable.
            ok, reason = self.with_db(lambda db: db._purge_eligible(row, roots, ident, now))
            self.assertEqual((ok, reason), (True, ""))
            # A path directly under base: base has no sentinel → refused, names the fix.
            ok, reason = self.with_db(lambda db: db._purge_eligible(top, roots, ident, now))
            self.assertEqual((ok, reason), (False, Database.ROOT_SENTINEL_HINT))


# ── item 4: supervision ─────────────────────────────────────────────
class SupervisionTests(unittest.TestCase):

    def setUp(self):
        os.environ["BASE_DIR"] = _BASE
        poller._running.clear()
        poller._others.clear()
        poller.open_admission()
        self.log = os.path.join(_BASE, "r4-dispatch.log")

    def tearDown(self):
        for job in list(poller._running.values()) + list(poller._others):
            if isinstance(job.proc, subprocess.Popen) and job.proc.poll() is None:
                job.kill_group()
                job.proc.wait(timeout=5)
            job.close()
        poller._running.clear()
        poller._others.clear()
        poller.open_admission()

    def test_ordinary_launcher_children_are_reaped_on_normal_exit_and_their_pidfds_closed(self):
        script = Path(_BASE, "short.py")
        script.write_text("print('bye')\n")
        proc = poller.spawn_scanner([sys.executable, str(script)], self.log, "short UI child")
        self.assertIsNotNone(proc)
        self.assertEqual(len(poller._others), 1)
        fd = poller._others[0].pidfd
        self.assertIsNotNone(fd)
        self.assertTrue(_wait_exited(proc.pid), "the child exited on its own")
        cfg = SimpleNamespace(MAX_CONCURRENT_SCANS=1, VCSI_TIMEOUT_SECONDS=300, LOG_FILE=self.log,
                              WATCH_FOLDERS=["/tv"], DB_FILE=os.path.join(_BASE, "r4-sup.db"),
                              BASE_DIR=_BASE)
        db, _ = fresh_db("r4-sup.db")
        try:
            poller.dispatch_queue(db, cfg)                 # a tick reaps it
        finally:
            db.close()
        self.assertEqual(poller._others, [], "no zombie retained in the registry")
        self.assertEqual(_proc_state(proc.pid), "gone", "reaped (not a zombie)")
        with self.assertRaises(OSError):
            os.fstat(fd)                                    # and its pidfd is closed
        self.assertEqual(proc.returncode, 0)

    def test_shutdown_is_a_request_answered_by_one_owner_and_startup_never_reopens_admission(self):
        script = Path(_BASE, "sleeper.py")
        script.write_text("import time\ntime.sleep(30)\n")
        proc = poller.spawn_scanner([sys.executable, str(script)], self.log, "sleeper")
        self.assertIsNotNone(proc)
        self.assertTrue(poller.request_shutdown(wait=True, stop_sweep=False))
        self.assertFalse(poller.admitting(), "closing admission is final")
        self.assertEqual(_proc_state(proc.pid), "gone")
        self.assertEqual(poller._others, [])
        # Neither the dispatch startup nor run_loop re-opens admission.
        poller.start_dispatch_thread()
        deadline = time.time() + 3
        while poller._dispatch_thread.is_alive() and time.time() < deadline:
            time.sleep(0.02)
        self.assertFalse(poller._dispatch_thread.is_alive(), "the loop stops on the request")
        self.assertFalse(poller.admitting(), "startup after shutdown does not reopen admission")
        self.assertIsNone(poller.spawn_scanner([sys.executable, str(script)], self.log, "denied"))

    def test_signal_inside_spawn_and_register_defers_the_owner_until_the_child_is_registered(self):
        # The reviewer's seam: the Python-level handler runs on the main
        # thread between Popen() and the registry write. The handler must
        # not run the cleanup (incomplete snapshot) nor wait for the owner
        # (which is waiting for the lock this thread holds): it defers, the
        # registration completes, the owner kills the child and re-raises.
        script = Path(_BASE, "tree.py")
        script.write_text("import time\ntime.sleep(30)\n")
        real_open = poller._pidfd_open
        observed = {}
        kills, sigsets = [], []
        real_kill, real_signal = os.kill, signal.signal

        def spy_kill(pid, sig):
            kills.append((pid, sig))
            if pid == os.getpid() and sig == signal.SIGTERM:
                return None               # the re-raise: never terminate the test runner
            return real_kill(pid, sig)

        def spy_signal(sig, handler):
            sigsets.append((sig, handler))
            return real_signal(sig, handler)

        def fd_hook(pid):
            observed["registered_during_spawn"] = len(poller._others)
            observed["inside_critical"] = getattr(poller._spawn_critical, "active", False)
            with patch.object(poller.os, "kill", spy_kill), patch.object(poller.signal, "signal", spy_signal):
                poller._handle_term(signal.SIGTERM, None)       # the handler, mid-critical-section
            observed["kills_before_return"] = list(kills)
            observed["sigsets_before_return"] = list(sigsets)
            time.sleep(0.15)                                     # the owner waits on the lock
            observed["owner_waiting"] = not poller._shutdown_done.is_set()
            return real_open(pid)

        try:
            with patch.object(poller, "_pidfd_open", fd_hook), \
                    patch.object(poller.os, "kill", spy_kill), patch.object(poller.signal, "signal", spy_signal):
                proc = poller.spawn_scanner([sys.executable, str(script)], self.log, "mid-registration")
                observed["registered_after"] = len(poller._others)
                self.assertTrue(poller._shutdown_done.wait(5), "the owner finished after the registration")
                observed["others_after"] = len(poller._others)
        finally:
            poller._pending_signal = None
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
        self.assertTrue(observed["inside_critical"], "the handler ran inside spawn+register")
        self.assertEqual(observed["registered_during_spawn"], 0)
        self.assertEqual(observed["kills_before_return"], [], "the handler did not terminate the process")
        self.assertTrue(observed["owner_waiting"], "the owner was blocked on the registry lock, not snapshotting")
        self.assertEqual(observed["registered_after"], 1, "the registration completed first")
        self.assertEqual(observed["others_after"], 0, "then the owner shut the child down")
        self.assertEqual(_proc_state(proc.pid), "gone")
        self.assertFalse(poller.admitting())
        # The deferred path left the main-thread handler table alone…
        self.assertEqual(observed["sigsets_before_return"], [])
        # …and the owner re-raised the deferred signal to terminate the
        # process (after killing the child).
        self.assertEqual([k for k in kills if k[1] == signal.SIGTERM], [(os.getpid(), signal.SIGTERM)])
        self.assertIn((proc.pid, signal.SIGKILL), kills)

    def test_api_scan_answers_503_before_already_running_when_admission_is_closed(self):
        from web import auth
        import web.server as s
        TOKEN = "r4-scan-token-" + "w" * 20
        s._reset_db()
        auth.configure_token(TOKEN)
        s._init_session_secret()
        s.REMEMBER_DAYS = 30
        s._throttle.clear()
        s._rate_limit.clear()
        client = s.app.test_client()
        self.assertEqual(client.post("/login", json={"secret": TOKEN}).status_code, 200)
        with client.session_transaction() as ss:
            csrf = ss["csrf"]
        try:
            with s.db_lease() as db:
                db.set_scan_pid(os.getpid())            # "a scanner is running"
            with patch.object(s, "_pid_is_scanner", return_value=True), \
                    patch.object(poller, "_admission", threading.Event()):   # closed
                r = client.post("/api/scan", headers={"X-CSRF-Token": csrf})
            self.assertEqual(r.status_code, 503, r.get_data(as_text=True))
            self.assertIn("shutdown in progress", r.get_json()["message"])
            self.assertNotEqual(r.get_json().get("status"), "already_running")
        finally:
            s._reset_db()


# ── item 5: history/diagnostics on abnormal input ───────────────────
class HistoryTests(unittest.TestCase):

    def setUp(self):
        self.db, self.path = fresh_db("hist.db")
        write_config(sonarr_api_key="k", radarr_api_key="k", watch_folders=["/tv"],
                     poll_max_pages=20, poll_interval_seconds=600)

    def tearDown(self):
        self.db.close()
        write_config(poll_max_pages=20)

    def summary(self, lines, service):
        return [m for m in lines if f"[{service}] history poll:" in m]

    def test_numeric_overflow_id_is_skipped_and_counted_and_the_sibling_type_still_commits(self):
        huge = json.loads('{"id":1e999,"eventType":3,"date":"2026-12-16T00:00:00Z","data":{"importedPath":"/tv/huge.mkv"}}')
        normal = {"id": 15, "eventType": 3, "date": "2026-12-16T00:00:00Z",
                  "data": {"importedPath": "/tv/ep015.mkv"}}
        rename = {"id": 16, "eventType": 6, "date": "2026-12-16T00:00:00Z",
                  "data": {"path": "/tv/ep016.mkv"}}
        calls = []

        def fake(url, key):
            from urllib.parse import parse_qs, urlsplit
            q = parse_qs(urlsplit(url).query)
            et = int(q["eventType"][0])
            calls.append(et)
            if et == 3:
                return {"page": 1, "pageSize": 100, "totalRecords": 2, "records": [normal, huge]}
            return {"page": 1, "pageSize": 100, "totalRecords": 1, "records": [rename]}

        with patch.object(poller, "api_get", fake), self.assertLogs(poller.log, level="INFO") as ctx:
            poller._poll_service(self.db, config_module.Config(), "sonarr", "http://fixture", "k",
                                 poller.SONARR_EVENTS)
        self.assertEqual(sorted(calls), [3, 6], "the sibling event type was still attempted")
        rows = {r["path"] for r in self.db.list_ready_scans(100, "9999-01-01T00:00:00+00:00")}
        self.assertEqual(rows, {"/tv/ep015.mkv", "/tv/ep016.mkv"}, "the valid record before it queued")
        self.assertEqual(self.db.get_poller_state("sonarr_last_id"), "15")
        self.assertEqual(self.db.get_poller_state("sonarr_renamed_last_id"), "16")
        s = self.summary(ctx.output, "sonarr")[0]
        self.assertIn("outcome=ok", s)
        self.assertIn("invalid_id=1", s)     # the id-less record: round-6 fix 7
        self.assertIn("queued=2", s)
        for bad in (1e999, float("inf"), float("nan"), "12", 12.0, True, None, 0, -3, 2 ** 63):
            self.assertEqual(poller._record_id({"id": bad}), 0, bad)
        self.assertEqual(poller._record_id({"id": 2 ** 63 - 1}), 2 ** 63 - 1)

    def test_truncation_log_distinguishes_fetched_attempted_and_committed_on_rollback(self):
        write_config(poll_max_pages=2)
        self.db.set_poller_state("sonarr_last_id", "0")
        records = [{"id": i, "eventType": 3, "date": "2026-12-16T00:00:00Z",
                    "data": {"importedPath": f"/tv/ep{i:03d}.mkv"}} for i in range(1, 451)]

        def fake(url, key):
            from urllib.parse import parse_qs, urlsplit
            q = parse_qs(urlsplit(url).query)
            page, size = int(q["page"][0]), int(q["pageSize"][0])
            if int(q["eventType"][0]) != 3:
                return {"page": 1, "pageSize": size, "totalRecords": 0, "records": []}
            return {"page": page, "pageSize": size, "totalRecords": 450,
                    "records": records[(page - 1) * size: page * size]}

        with patch.object(poller, "api_get", fake), \
                patch.object(Database, "enqueue_scans_and_advance",
                             side_effect=sqlite3.OperationalError("database is locked")), \
                self.assertLogs(poller.log, level="INFO") as ctx, \
                self.assertRaises(sqlite3.OperationalError):
            poller.poll_sonarr(self.db)
        overflow = [m for m in ctx.output if "POLL-OVERFLOW" in m]
        self.assertEqual(len(overflow), 1)
        self.assertIn("200 new events fetched, 200 watched and attempted, 0 committed as queue rows",
                      overflow[0])
        self.assertIn("history older than that id may be missing from this cycle", overflow[0])
        self.assertEqual(self.db.scan_queue_depth(), 0)
        # Committed case: the same line reports 200 committed.
        with patch.object(poller, "api_get", fake), self.assertLogs(poller.log, level="INFO") as ctx:
            poller.poll_sonarr(self.db)
        overflow = [m for m in ctx.output if "POLL-OVERFLOW" in m]
        self.assertIn("200 committed as queue rows", overflow[0])

    def test_outer_config_failure_in_tick_emits_a_summary_per_service(self):
        state = poller.new_state()
        with patch.object(poller, "Config", side_effect=ValueError("config.json is not JSON")), \
                self.assertLogs(poller.log, level="INFO") as ctx:
            poller.tick(state)
        self.assertEqual(len(self.summary(ctx.output, "sonarr")), 1)
        self.assertEqual(len(self.summary(ctx.output, "radarr")), 1)
        self.assertIn("outcome=config_error", self.summary(ctx.output, "sonarr")[0])
        self.assertIn("outcome=config_error", self.summary(ctx.output, "radarr")[0])
        self.assertIsNone(state["db"])


if __name__ == "__main__":
    unittest.main()
