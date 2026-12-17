"""tests/test_v1012_round5b_fixes.py — v1.0.12 follow-up round 5b.

The round-5 report named four items from docs/v1.0.12-round4-fixes.md that
lay outside the parent's five decisions; they are implemented here:

  item 1  rename carry (_carry_renamed_verdict) decides under BOTH
          per-path locks — the new path's (held by process_one) and the old
          path's, taken non-blocking in that fixed order — re-verifying the
          old path's absence, the candidate set and the new path's analyzed
          fingerprint inside them; a reappeared old path or a conflicting
          candidate carries nothing; the sheet moves under the old lock
  item 2  the restore-timeout pause (poller_pause_until) is written only
          under an admission claim (a SHARED probe that also tells another
          restore's exclusive claim apart from scanners), and the refusal
          and the dispatcher log name what actually defers
  item 3  (UI, tests/js/missing_list_vm_test.mjs) a purge confirmation is
          invalidated when the list refreshes or the row set changes
  item 4  operator requeue: scanner.py --force-requeue re-analyses an
          unchanged row with a user verdict (the verdict is kept for the
          same bytes); /api/sheets/requeue passes it and keeps the row, so
          a refused or failed launch leaves the record intact
"""

import contextlib
import errno
import io
import os
import shutil
import sys
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from test_v1012_round4_fixes import (   # noqa: F401  (shared fixtures/helpers)
    _BASE, REPO, Database, ScannerFixture, WebCase, config_module,
    database_module, fileops, fresh_db, poller, scanner, write_config,
)
from mountfake import fake_mounts   # shared fake mount topology (round 7)
from fileops import file_lock_name
from pathutil import sheet_filename


# ── item 1: the rename carry decides under both per-path locks ─────────
class CarryUnderBothLocksTests(WebCase):

    def setUp(self):
        super().setUp()
        self.fx = ScannerFixture(_BASE, db=fresh_db("r5b-carry.db")[0])

    def tearDown(self):
        self.fx.close()
        super().tearDown()

    def _carry_case(self, statuses):
        """Old rows carrying a user verdict for exactly the new file's
        fingerprint (size, mtime, scan_hash); the old paths are ENOENT,
        the first old row owns a sheet."""
        fx = self.fx
        new = fx.watch / "renamed.mkv"
        new.write_bytes(fx.content)
        st = new.stat()
        target = scanner.partial_content_hash(new)
        olds = []
        for i, status in enumerate(statuses):
            old = fx.watch / f"old-{i}.mkv"
            fx.db.upsert_file(str(old.resolve()), old.name, st.st_size, st.st_mtime,
                              status="ok", review_state="pending", scan_hash=target)
            fx.db.set_review_state(str(old.resolve()), "approved", source="user")
            if status == "missing":
                fx.db._con.execute("UPDATE files SET status='missing', "
                                   "missing_since='2026-01-01T00:00:00+00:00' WHERE path=?",
                                   (str(old.resolve()),))
                fx.db._con.commit()
            olds.append(old)
        vcs = Path(config_module.Config().OUTPUT_DIR)
        vcs.mkdir(parents=True, exist_ok=True)
        new_sheet = vcs / sheet_filename(str(new.resolve()))
        sheet = vcs / sheet_filename(str(olds[0].resolve()))
        for stale in (new_sheet, sheet):
            stale.unlink(missing_ok=True)
        sheet.write_bytes(b"jpg")
        return new, olds, sheet, new_sheet

    def _run(self, new):
        with patch.object(scanner, "generate_vcs", return_value=True), \
                patch.object(scanner, "analyse_video_file",
                             return_value={"flagged": False, "labels": [], "max_conf": 0.0}) as a, \
                patch.object(scanner, "_send_webhook"), \
                self.assertLogs(scanner.log, level="INFO") as ctx:
            ans = scanner.process_one(new, self.fx.db, "radarr", force=True)
        return ans, a.call_count, ctx.output

    def test_carry_holds_new_then_old_lock_through_the_sheet_move(self):
        new, olds, sheet, new_sheet = self._carry_case(["ok"])
        held, at_move = [], {}
        real_lock, real_rename = scanner._scan_lock, Path.rename

        @contextlib.contextmanager
        def tracking(name, cfg):
            with real_lock(name, cfg) as ok:
                if ok:
                    held.append(name)
                try:
                    yield ok
                finally:
                    if ok:
                        held.pop()

        def rename(self, target):
            if self == sheet:
                at_move["held"] = list(held)
            return real_rename(self, target)

        with patch.object(scanner, "_scan_lock", tracking), patch.object(Path, "rename", rename):
            ans, analysed, _ = self._run(new)
        self.assertEqual((ans, analysed), ("skipped", 0), "carried: the verdict stands")
        self.assertTrue(new_sheet.exists(), "the owned sheet moved along")
        self.assertEqual(at_move["held"], [file_lock_name(str(new.resolve())),
                                           file_lock_name(str(olds[0].resolve()))],
                         "both per-path locks, new then old, held through the sheet move")

    def test_old_path_reappearing_before_the_lock_is_taken_is_not_carried(self):
        new, olds, sheet, new_sheet = self._carry_case(["missing"])
        real, calls = scanner._carry_pick, []

        def pick(*a, **k):
            got = real(*a, **k)
            calls.append(1)
            if len(calls) == 1:              # decided, old lock not yet taken
                olds[0].write_bytes(self.fx.content)
            return got

        with patch.object(scanner, "_carry_pick", pick):
            ans, analysed, logs = self._run(new)
        self.assertEqual((ans, analysed), ("processed", 1), "two live files: no carry")
        old = dict(self.fx.db.get_file(str(olds[0].resolve())))
        self.assertEqual((old["status"], old["review_state"]), ("ok", "approved"),
                         "the reappeared row keeps its verdict, label lifted under the lock")
        self.assertTrue(olds[0].exists())
        self.assertTrue(sheet.exists(), "its sheet stays with the live row")
        self.assertFalse(new_sheet.exists())
        self.assertTrue(any("changed before the old path was locked" in m for m in logs), logs)

    def test_conflicting_candidate_appearing_before_the_lock_is_not_carried(self):
        new, olds, sheet, new_sheet = self._carry_case(["ok"])
        st, target = new.stat(), scanner.partial_content_hash(new)
        twin = self.fx.watch / "twin.mkv"      # same bytes, same fingerprint, path ENOENT
        real, calls = scanner._carry_pick, []

        def pick(*a, **k):
            got = real(*a, **k)
            calls.append(1)
            if len(calls) == 1:
                self.fx.db.upsert_file(str(twin.resolve()), twin.name, st.st_size, st.st_mtime,
                                       status="ok", review_state="pending", scan_hash=target)
                self.fx.db.set_review_state(str(twin.resolve()), "rejected", source="user")
            return got

        with patch.object(scanner, "_carry_pick", pick):
            ans, analysed, logs = self._run(new)
        self.assertEqual((ans, analysed), ("processed", 1), "ambiguous under the lock: no carry")
        for old in (olds[0], twin):
            self.assertIsNotNone(self.fx.db.get_file(str(old.resolve())), "nothing retired")
        self.assertTrue(sheet.exists())
        self.assertFalse(new_sheet.exists())
        self.assertTrue(any("2 old rows" in m and "equal standing" in m for m in logs), logs)

    def test_new_path_replaced_before_the_lock_is_taken_is_not_carried(self):
        new, olds, sheet, new_sheet = self._carry_case(["ok"])
        real, calls = scanner._carry_pick, []

        def pick(*a, **k):
            got = real(*a, **k)
            calls.append(1)
            if len(calls) == 1:
                new.write_bytes(b"REPLACEMENT" + os.urandom(64))
            return got

        with patch.object(scanner, "_carry_pick", pick):
            ans, analysed, logs = self._run(new)
        self.assertEqual(analysed, 1)
        self.assertIsNotNone(self.fx.db.get_file(str(olds[0].resolve())),
                             "the verdict is not bound to bytes nobody analysed")
        self.assertTrue(sheet.exists())
        self.assertTrue(any("no longer names the analyzed bytes" in m for m in logs), logs)


# ── item 2: the restore-timeout pause is written under a claim ────────
class RestoreRefusalTests(WebCase):

    def _post(self, payload=b"SQLite format 3\x00"):
        return self.client.post("/api/backup/restore/db",
                                data={"file": (io.BytesIO(payload), "x.db")},
                                headers=self.hdr, content_type="multipart/form-data")

    def test_pause_hint_is_written_only_under_a_claim_and_names_what_defers(self):
        self.s.RESTORE_ADMISSION_WAIT_SECONDS, saved = 0.0, self.s.RESTORE_ADMISSION_WAIT_SECONDS
        # A scanner mid-work holds the SHARED claim; the pause write must
        # happen while the refusal's own shared probe claim is held.
        real_probe, probe_state = self.s.admission_shared, {"inside": False, "calls": 0}
        writes = []

        @contextlib.contextmanager
        def probe(base_dir):
            probe_state["calls"] += 1
            with real_probe(base_dir) as held:
                probe_state["inside"] = bool(held)
                try:
                    yield held
                finally:
                    probe_state["inside"] = False

        real_set = Database.set_poller_state

        def recording(db, key, value):
            writes.append((key, probe_state["inside"]))
            return real_set(db, key, value)

        try:
            with fileops.admission_shared(_BASE) as shared:
                self.assertTrue(shared)
                with patch.object(self.s, "admission_shared", probe), \
                        patch.object(Database, "set_poller_state", recording), \
                        patch.object(poller, "scanner_processes", return_value=[], create=True):
                    r = self._post()
        finally:
            self.s.RESTORE_ADMISSION_WAIT_SECONDS = saved
        self.assertEqual(r.status_code, 409, r.get_data(as_text=True))
        msg = r.get_json()["message"]
        self.assertIn("Scanners hold the admission barrier", msg)
        self.assertIn("advisory", msg)
        self.assertIn("exclusive claim", msg)
        self.assertNotIn("visible in /proc", msg, "no scanner visible: no such diagnostic")
        self.assertEqual(probe_state["calls"], 1, "one shared probe for the refusal")
        self.assertEqual(writes, [("poller_pause_until", True)],
                         "the pause is written, and only while a claim is held")
        with self.s.db_lease() as db:
            until = db.get_poller_state("poller_pause_until")
            self.assertIsNone(db.get_poller_state("restore_in_progress"))
        self.assertGreater(datetime.fromisoformat(until), datetime.now(timezone.utc))

    def test_visible_scanners_are_named_as_a_diagnostic(self):
        self.s.RESTORE_ADMISSION_WAIT_SECONDS, saved = 0.0, self.s.RESTORE_ADMISSION_WAIT_SECONDS
        try:
            with fileops.admission_shared(_BASE) as shared, \
                    patch.object(poller, "scanner_processes", return_value=[4242], create=True):
                self.assertTrue(shared)
                r = self._post()
        finally:
            self.s.RESTORE_ADMISSION_WAIT_SECONDS = saved
        self.assertEqual(r.status_code, 409, r.get_data(as_text=True))
        self.assertIn("1 scanner.py process(es) visible in /proc", r.get_json()["message"])

    def test_another_restore_holding_the_exclusive_claim_is_named_and_not_paused(self):
        # The exclusive owner is another restore, not scanners: the shared
        # probe is refused, the refusal says so, and nothing is written
        # beside the barrier.
        self.s.RESTORE_ADMISSION_WAIT_SECONDS, saved = 0.0, self.s.RESTORE_ADMISSION_WAIT_SECONDS
        with patch.object(Database, "set_poller_state") as set_state, \
                patch.object(poller, "scanner_processes", return_value=[4242], create=True) as procs:
            try:
                with fileops.admission_exclusive(_BASE, 0) as excl:
                    self.assertTrue(excl, "the test plays another restore")
                    r = self._post()
            finally:
                self.s.RESTORE_ADMISSION_WAIT_SECONDS = saved
        self.assertEqual(r.status_code, 409, r.get_data(as_text=True))
        msg = r.get_json()["message"]
        self.assertIn("Another database restore holds the admission barrier", msg)
        self.assertNotIn("Scanners hold", msg)
        self.assertNotIn("paused", msg)
        self.assertFalse(set_state.called, "nothing written while another restore holds the barrier")
        self.assertFalse(procs.called, "the /proc sample is not even taken for a restore owner")
        with self.s.db_lease() as db:
            self.assertIsNone(db.get_poller_state("poller_pause_until"))

    def test_broken_lock_storage_in_the_refusal_probe_is_a_503(self):
        self.s.RESTORE_ADMISSION_WAIT_SECONDS, saved = 0.0, self.s.RESTORE_ADMISSION_WAIT_SECONDS
        try:
            with fileops.admission_shared(_BASE) as shared, \
                    patch.object(self.s, "admission_shared",
                                 side_effect=OSError(errno.EIO, "injected flock failure")):
                self.assertTrue(shared)
                r = self._post()
        finally:
            self.s.RESTORE_ADMISSION_WAIT_SECONDS = saved
        self.assertEqual(r.status_code, 503, r.get_data(as_text=True))
        self.assertIn("EIO", r.get_json()["message"])


# ── item 4: an operator's requeue re-analyses and keeps the verdict ────
class RequeueTests(WebCase):

    def setUp(self):
        super().setUp()
        self.server_db = self.s.get_db()
        self.fx = ScannerFixture(_BASE, db=self.server_db)
        # _BASE (and with it the quarantine dir) is shared by every test of
        # the module: a sibling's quarantined clip.mkv must not count here.
        shutil.rmtree(self.fx.q, ignore_errors=True)
        self.s.OPERATOR_LOCK_WAIT_SECONDS = 10.0

    def tearDown(self):
        self.fx.close()
        self.s.OPERATOR_LOCK_WAIT_SECONDS = 5.0
        self.s.release_db(self.server_db)
        super().tearDown()

    def _approved_by_user(self):
        path = str(self.fx.video.resolve())
        self.assertTrue(self.fx.db.set_review_state(path, "approved", source="user"))
        return dict(self.fx.db.get_file(path))

    def _stubs(self, score=0.7):
        """Stubbed sheet generation and analysis (recording calls) and the
        suppressed webhook for the duration of the returned ExitStack.
        Returns (stack, webhook_mock)."""
        self.analysed = []
        stack = contextlib.ExitStack()
        stack.enter_context(patch.object(scanner, "generate_vcs", return_value=True))
        stack.enter_context(patch.object(scanner, "analyse_video_file",
                                         lambda *a, **k: self.analysed.append(1) or
                                         {"flagged": score >= 0.5,
                                          "labels": [{"label": "x"}] if score >= 0.5 else [],
                                          "max_conf": score, "error": None}))
        hook = stack.enter_context(patch.object(scanner, "_send_webhook"))
        return stack, hook

    def test_force_requeue_reanalyses_an_unchanged_user_verdict_and_keeps_it(self):
        before = self._approved_by_user()
        stack, hook = self._stubs()
        with stack, self.assertLogs(scanner.log, level="INFO") as ctx:
            plain = scanner.process_one(self.fx.video, self.fx.db, "requeue", force=True)
            self.assertEqual(plain, "skipped", "without the flag the surviving row is a no-op")
            self.assertEqual(self.analysed, [])
            status = scanner.process_one(self.fx.video, self.fx.db, "requeue", force_requeue=True)
        self.assertEqual(status, "processed")
        self.assertEqual(len(self.analysed), 1, "the analysis ran")
        row = self.fx.row()
        self.assertEqual((row["review_state"], row["state_source"]), ("approved", "user"),
                         "the operator's verdict stands")
        self.assertEqual((row["verdict_hash"], row["scan_hash"]),
                         (before["verdict_hash"], before["scan_hash"]))
        self.assertEqual(row["nsfw_confidence"], 0.7, "the fresh analysis is recorded")
        self.assertTrue(row["flagged"] and row["flag_reason"] == "x", "honestly flagged")
        self.assertGreater(row["revision"], before["revision"])
        self.assertTrue(self.fx.video.exists(), "nothing moved")
        self.assertEqual(self.fx.video.read_bytes(), self.fx.content)
        self.assertFalse(self.fx.q.exists() and list(self.fx.q.iterdir()))
        self.assertFalse(hook.called, "no webhook for a verdict the operator already gave")
        self.assertTrue(any("REQUEUE re-analysing the bytes the operator's approved verdict" in m
                            for m in ctx.output), ctx.output)
        self.assertTrue(any("requeue kept the operator's approved verdict" in m for m in ctx.output),
                        ctx.output)

    def test_force_requeue_without_a_verdict_hash_keeps_the_heuristic_binding_honest(self):
        path = str(self.fx.video.resolve())
        self._approved_by_user()
        # A row labelled by an older build: the verdict predates verdict_hash.
        self.fx.db._con.execute("UPDATE files SET verdict_hash=NULL WHERE path=?", (path,))
        self.fx.db._con.commit()
        self.assertIsNone(self.fx.db.get_file(path)["verdict_hash"])
        stack, _ = self._stubs()
        with stack:
            status = scanner.process_one(self.fx.video, self.fx.db, "requeue", force_requeue=True)
        self.assertEqual(status, "processed")
        row = self.fx.row()
        self.assertEqual((row["review_state"], row["state_source"]), ("approved", "user"))
        self.assertIsNone(row["verdict_hash"], "no hash proof was claimed, none recorded")
        self.assertEqual(row["nsfw_confidence"], 0.7)

    def test_force_requeue_of_different_bytes_is_new_media_through_the_zones(self):
        self._approved_by_user()
        time.sleep(0.01)
        data = bytearray(self.fx.content)
        data[0] ^= 0xFF
        self.fx.video.write_bytes(bytes(data))
        stack, _ = self._stubs(score=0.95)
        with stack:
            status = scanner.process_one(self.fx.video, self.fx.db, "requeue", force_requeue=True)
        self.assertEqual(status, "processed")
        row = self.fx.row()
        self.assertEqual((row["review_state"], row["state_source"]), ("quarantined", "auto"),
                         "the verdict was for other bytes")
        self.assertIsNone(row["verdict_hash"])
        self.assertFalse(self.fx.video.exists())
        self.assertTrue((self.fx.q / self.fx.video.name).exists())

    def test_force_requeue_of_an_unchanged_auto_row_reanalyses(self):
        stack, _ = self._stubs(score=0.0)
        with stack:
            self.assertEqual(scanner.process_one(self.fx.video, self.fx.db, "requeue"), "skipped",
                             "unchanged pending row: the shortcut")
            status = scanner.process_one(self.fx.video, self.fx.db, "requeue", force_requeue=True)
        self.assertEqual(status, "processed")
        self.assertEqual(len(self.analysed), 1)
        self.assertEqual(self.fx.row()["review_state"], "approved")

    def test_cli_flag_reanalyses_the_row_through_main(self):
        before = self._approved_by_user()
        stack, _ = self._stubs()
        with patch.object(sys, "argv", ["scanner.py", "--file", str(self.fx.video),
                                        "--source", "requeue", "--force-requeue"]), \
                stack, self.assertRaises(SystemExit) as cm:
            scanner.main()
        self.assertEqual(cm.exception.code, 0)
        self.assertEqual(len(self.analysed), 1, "--force-requeue reached process_one")
        row = self.fx.row()
        self.assertEqual((row["review_state"], row["state_source"]), ("approved", "user"))
        self.assertEqual(row["nsfw_confidence"], 0.7)
        self.assertEqual(row["verdict_hash"], before["verdict_hash"])

    def test_endpoint_keeps_the_row_and_passes_the_flag(self):
        before = self._approved_by_user()
        with patch.object(poller, "spawn_scanner",
                          return_value=SimpleNamespace(pid=12345)) as spawn:
            r = self.client.post("/api/sheets/requeue", json={"stem": self.fx.video.stem},
                                 headers=self.hdr)
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertEqual(r.get_json(), {"status": "ok"})
        cmd = spawn.call_args.args[0]
        self.assertEqual(cmd[cmd.index("--file") + 1], str(self.fx.video))
        self.assertIn("--force-requeue", cmd)
        self.assertEqual(cmd[cmd.index("--source") + 1], "requeue")
        row = self.fx.row()
        self.assertEqual((row["review_state"], row["state_source"], row["revision"]),
                         ("approved", "user", before["revision"]), "the row is untouched")

    def test_endpoint_keeps_the_row_when_the_launch_is_refused_or_fails(self):
        before = self._approved_by_user()
        with patch.object(poller, "spawn_scanner", return_value=None):
            r = self.client.post("/api/sheets/requeue", json={"stem": self.fx.video.stem},
                                 headers=self.hdr)
        self.assertEqual(r.status_code, 503, r.get_data(as_text=True))
        self.assertIn("shutdown in progress", r.get_json()["message"])
        self.assertEqual(self.fx.row()["revision"], before["revision"], "row kept on a refused launch")
        with patch.object(poller, "spawn_scanner", side_effect=OSError(errno.EAGAIN, "oom")), \
                self.assertLogs("web.server", level="ERROR") as ctx:
            r = self.client.post("/api/sheets/requeue", json={"stem": self.fx.video.stem},
                                 headers=self.hdr)
        self.assertEqual(r.status_code, 500, r.get_data(as_text=True))
        self.assertEqual(self.fx.row()["revision"], before["revision"], "row kept on a failed launch")
        self.assertTrue(any("row kept" in m for m in ctx.output), ctx.output)

    def test_endpoint_requeue_child_really_reanalyses_the_kept_row(self):
        # End to end through the real CLI entry point on the row the
        # endpoint leaves in place: the analysis runs and the verdict stays.
        self._approved_by_user()
        with patch.object(poller, "spawn_scanner", return_value=SimpleNamespace(pid=1)):
            r = self.client.post("/api/sheets/requeue", json={"stem": self.fx.video.stem},
                                 headers=self.hdr)
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        stack, _ = self._stubs()
        with patch.object(sys, "argv", ["scanner.py", "--file", str(self.fx.video),
                                        "--source", "requeue", "--force-requeue"]), \
                stack, self.assertRaises(SystemExit) as cm:
            scanner.main()
        self.assertEqual(cm.exception.code, 0)
        self.assertEqual(len(self.analysed), 1)
        self.assertEqual(self.fx.row()["review_state"], "approved")
