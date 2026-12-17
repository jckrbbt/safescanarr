"""tests/test_v1012_round7_fixes.py — v1.0.12 round 7 (docs/v1.0.12-round7-request.md).

  item 1  the owned-aside removal: a cross-device move captures the source
          name before anything else; a replacement captured (arrived before
          the capture) is put back and nothing is published; a replacement
          that lands during the copy leaves both files; a same-filesystem
          rename of a replacement is put back under an arrived-during-move
          name when the original is occupied; a failure after capture puts
          the captured file back (reported); _put_back never overwrites;
          Approve of a source-retained copy needs the in-place file verified
          as the analyzed version (the same-size replacement case)
  item 2  pre-move revision mismatches go through delivery; the completion
          is conditional on the recorded decision/revision; the quarantine
          location is committed with the outcome; the stale auto-reject
          honors an approval recorded during the deletion and never calls
          *arr without a proven move; *arr authorization is exact (path, size,
          the history event's file id) with no basename matching anywhere
  item 3  the mount of a path is the visible mount of the opened object;
          same-device nested mount with the parent's sentinel authorizes
          nothing; evidence is carried, never replaced by absence
  item 4  a late _drop never closes a job the shutdown detached
  item 5  PID clears are conditional on the observed value; a launch marker
          is not proof of a running scan
  item 6  the purge confirmation is bound to (path, revision, incarnation)
"""

import errno
import json
import os
import shutil
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from test_v1012_round4_fixes import (   # noqa: F401  (shared fixtures/helpers)
    _BASE, REPO, Database, ScannerFixture, WebCase, config_module,
    database_module, fileops, fresh_db, poller, scanner, write_config,
)
from mountfake import fake_mounts
import arr


# ── item 1: owned-aside removal ──────────────────────────────────────────
class OwnedAsideTests(unittest.TestCase):

    def setUp(self):
        self.fx = ScannerFixture(_BASE, "clip.mkv", content=b"ANALYZED" + b"y" * 4096)
        write_config(zone_quarantine=0.5)
        self.replacement = b"NEW ARRIVAL" + os.urandom(100)

    def tearDown(self):
        self.fx.close()
        shutil.rmtree(self.fx.watch, ignore_errors=True)
        shutil.rmtree(self.fx.q, ignore_errors=True)

    def _stubs(self, score=0.7):
        return self.fx.stubs(score=score)

    def exdev_leaving_watch(self):
        """EXDEV for the publication of the source OUT of the watch folder
        only; the capture renames within the folder and goes through. Since
        round 8 the publication is the no-replace step (``_move_noreplace``),
        so that is where the kernel's cross-device answer is simulated."""
        real = fileops._move_noreplace
        video = self.fx.video

        def seam(a, b, *args, **kwargs):
            if os.fspath(a) == str(video) and Path(os.fspath(b)).parent != video.parent:
                raise OSError(errno.EXDEV, "cross-device link")
            return real(a, b, *args, **kwargs)
        return seam

    def asides(self):
        return [p for p in self.fx.watch.iterdir() if p.name.startswith(fileops.ASIDE_PREFIX)]

    def test_a_replacement_captured_before_the_copy_is_put_back_and_nothing_is_published(self):
        # A replacement lands at the name AFTER the pre-check and BEFORE the
        # capture: the capture takes the replacement, the capture check
        # fails, the replacement is put back in place, nothing is published.
        video = self.fx.video
        real_rename = os.rename          # bound BEFORE the patch (fileops.os IS os)

        def capture_seam(a, b, *args, **kwargs):
            # The capture (a plain rename within the folder): the replacement
            # takes the name right before it.
            if os.fspath(a) == str(video) and Path(os.fspath(b)).parent == video.parent:
                cand = self.fx.watch / "incoming"
                cand.write_bytes(self.replacement)
                cand.replace(video)        # the replacement takes the name first
            return real_rename(a, b, *args, **kwargs)

        with patch.object(fileops, "_move_noreplace", side_effect=self.exdev_leaving_watch()), \
                patch.object(fileops.os, "rename", capture_seam), \
                self._stubs()[0], self._stubs()[1], self._stubs()[2], \
                self.assertLogs(scanner.log, level="ERROR"):
            status = scanner.process_one(self.fx.video, self.fx.db, "sonarr", force=True)
        self.assertEqual(status, "error")
        self.assertEqual(self.fx.video.read_bytes(), self.replacement, "the replacement is back in place")
        self.assertEqual(self.asides(), [], "no aside is left")
        self.assertFalse(self.fx.q.exists() and list(self.fx.q.iterdir()), "nothing was published")
        row = self.fx.row()
        self.assertEqual((row["status"], row["review_state"]), ("error", "pending"))
        errs = [e[0] for e in self.fx.db._con.execute(
            "SELECT message FROM errors WHERE path = ?", (str(self.fx.video.resolve()),)).fetchall()]
        self.assertTrue(any("captured" in e and "put back" in e for e in errs), errs)

    def test_a_replacement_during_the_copy_leaves_both_files_and_no_aside(self):
        real_copy = fileops._copy_from_fd

        def swap_in(fd, size, staging, st):
            real_copy(fd, size, staging, st)
            cand = self.fx.watch / "incoming"
            cand.write_bytes(self.replacement)
            cand.replace(self.fx.video)    # the name is free: the analyzed file sits in the aside

        with patch.object(fileops, "_move_noreplace", side_effect=self.exdev_leaving_watch()), \
                patch.object(fileops, "_copy_from_fd", swap_in), \
                self._stubs()[0], self._stubs()[1], self._stubs()[2], \
                self.assertLogs(scanner.log, level="ERROR"):
            status = scanner.process_one(self.fx.video, self.fx.db, "sonarr", force=True)
        self.assertEqual(status, "error")
        self.assertEqual(self.fx.video.read_bytes(), self.replacement, "the replacement stays")
        copies = list(self.fx.q.iterdir())
        self.assertEqual([c.read_bytes() for c in copies], [self.fx.content], "the verified copy stays")
        self.assertEqual(self.asides(), [], "the aside (the analyzed file) was removed")

    def test_same_filesystem_rename_of_a_replacement_is_put_back_under_an_arrived_name(self):
        # Same device: the rename moves whatever the name held — a
        # replacement — onto the reserved destination; the moved file is
        # verified, found not to be the analyzed one, and put back; the
        # original name was taken by a NEWER arrival meanwhile, so the
        # replacement is left as ``name (arrived-during-move).ext``.
        newer = b"EVEN NEWER" + os.urandom(32)
        real = fileops._move_noreplace
        video = self.fx.video

        def seam(a, b, *args, **kwargs):
            if os.fspath(a) == str(video):
                cand = self.fx.watch / "incoming"
                cand.write_bytes(self.replacement)
                cand.replace(video)        # the replacement takes the name before the publication
                result = real(a, b, *args, **kwargs)   # the replacement is published to quarantine
                video.write_bytes(newer)   # a newer arrival takes the original name
                return result
            return real(a, b, *args, **kwargs)

        with patch.object(fileops, "_move_noreplace", seam), \
                self._stubs()[0], self._stubs()[1], self._stubs()[2], \
                self.assertLogs(scanner.log, level="ERROR") as ctx:
            status = scanner.process_one(self.fx.video, self.fx.db, "sonarr", force=True)
        self.assertEqual(status, "error")
        self.assertTrue(any("ACTION-ROLLBACK" in m for m in ctx.output), ctx.output)
        self.assertEqual(self.fx.video.read_bytes(), newer, "the newer arrival is untouched")
        arrived = self.fx.watch / "clip (arrived-during-move).mkv"
        self.assertEqual(arrived.read_bytes(), self.replacement, "the captured replacement is kept, named")
        self.assertFalse(self.fx.q.exists() and list(self.fx.q.iterdir()), "nothing stays in quarantine")
        self.assertEqual(self.fx.row()["status"], "error")

    def test_a_failure_after_the_capture_preserves_the_aside_and_the_error_names_it(self):
        # Round-8 fix 1 (round 7 put the captured file back): on a failure
        # after the capture the analyzed bytes are PRESERVED under their
        # owned recovery name — never consumed by a put-back that could
        # collide, never unlinked — and the error and the notices say where.
        def enospc_after_arrival(fd, size, staging, st):
            (self.fx.watch / "incoming").write_bytes(self.replacement)
            (self.fx.watch / "incoming").replace(self.fx.video)   # the name is taken meanwhile
            raise OSError(errno.ENOSPC, "no space left")

        notices, captured = [], []
        with patch.object(fileops, "_move_noreplace", side_effect=self.exdev_leaving_watch()), \
                patch.object(fileops, "_copy_from_fd", enospc_after_arrival), \
                self.assertLogs(fileops.log, level="ERROR"):
            with self.assertRaises(OSError) as ctx:
                fileops.relocate(self.fx.video, self.fx.q / "clip.mkv", notices=notices,
                                 on_capture=captured.append)
        self.assertEqual(ctx.exception.errno, errno.ENOSPC)
        aside = captured[0]
        self.assertTrue(aside.exists(), "the analyzed file is PRESERVED under its recovery name")
        self.assertEqual(aside.read_bytes(), self.fx.content)
        self.assertIn(str(aside), str(ctx.exception), "the error names the recovery name")
        self.assertTrue(notices and str(aside) in notices[0], notices)
        self.assertEqual(self.asides(), [aside], "exactly the owned recovery name is left")
        self.assertEqual(self.fx.video.read_bytes(), self.replacement, "the arrival at the name is untouched")
        self.assertFalse(self.fx.q.exists() and list(self.fx.q.iterdir()), "no staging, nothing published")

    def test_put_back_never_overwrites_an_arrival(self):
        aside = self.fx.watch / "some-aside"
        aside.write_bytes(b"displaced")
        self.fx.video.write_bytes(b"arrival")        # the original name is taken
        back = fileops._put_back(aside, self.fx.video)
        self.assertEqual(back, self.fx.watch / "clip (restored).mkv")
        self.assertEqual(back.read_bytes(), b"displaced")
        self.assertEqual(self.fx.video.read_bytes(), b"arrival", "never overwritten")
        self.assertFalse(aside.exists())

    def test_a_same_filesystem_replacement_whose_put_back_fails_is_kept_and_named(self):
        # The rollback itself fails with a FALLBACK errno (EACCES here): it
        # must not be mistaken for "fall through to the copy path" — the
        # displaced file stays where the rename put it and the error names it.
        real = fileops._move_noreplace
        video = self.fx.video
        dst = self.fx.q / "clip.mkv"

        def seam(a, b, *args, **kwargs):
            if os.fspath(a) == str(video):
                cand = self.fx.watch / "incoming"
                cand.write_bytes(self.replacement)
                cand.replace(video)
            return real(a, b, *args, **kwargs)

        def no_put_back(*a, **k):
            raise PermissionError(errno.EACCES, "fixture: source directory read-only")

        with patch.object(fileops, "_move_noreplace", seam), patch.object(fileops, "_put_back", no_put_back):
            with self.assertRaises(fileops.SourceChanged) as ctx:
                fileops.relocate(video, dst)
        self.assertIn("could not be put back", str(ctx.exception))
        self.assertIn(str(dst), str(ctx.exception), "the error names where the displaced file is kept")
        self.assertEqual(dst.read_bytes(), self.replacement, "the displaced replacement is kept, not removed")
        self.assertFalse(video.exists())
        self.assertEqual(self.asides(), [])

    def test_approve_of_a_source_retained_copy_after_a_same_size_replacement_keeps_the_copy(self):
        fx = ScannerFixture(_BASE, name="retained.mkv", db=_fresh_server_db())
        try:
            fx.q.mkdir(exist_ok=True)
            copy = fx.q / fx.video.name
            copy.write_bytes(fx.content)
            path = str(fx.video.resolve())
            fx.db.upsert_file(path, "retained.mkv", len(fx.content), fx.video.stat().st_mtime,
                              status="ok", review_state="pending",
                              scan_hash=scanner.partial_content_hash(fx.video))
            fx.db.set_review_state(path, "quarantined", quarantine_path=str(copy),
                                   source="auto", source_retained=True)
            fx.video.write_bytes(b"X" * len(fx.content))      # a same-size replacement
            cfg = config_module.Config()
            res = scanner.apply_operator_decision(fx.db, cfg, path, "approved")
            self.assertFalse(res["ok"], res)
            self.assertIn("not the analyzed version", res["message"])
            self.assertTrue(copy.exists(), "the only remaining copy of the analyzed version is kept")
            self.assertEqual(fx.video.read_bytes(), b"X" * len(fx.content))
            # The file in place is the analyzed version again (round 8):
            # approve NEVER deletes the copy — it is marked REDUNDANT and
            # kept, the row says so, and only the explicit removal action
            # takes it (verifying the media in place once more).
            fx.video.write_bytes(fx.content)
            res = scanner.apply_operator_decision(fx.db, cfg, path, "approved")
            self.assertTrue(res["ok"], res)
            self.assertTrue(res["completed"], res)
            self.assertTrue(copy.exists(), "approve never deletes a quarantine copy")
            row = dict(fx.db.get_file(path))
            self.assertEqual((row["review_state"], row["redundant_copy"], row["source_retained"]),
                             ("approved", str(copy), 0))
            self.assertEqual(res["redundant_copy"], str(copy))
            # The media in place is replaced again: the copy is kept.
            fx.video.write_bytes(b"X" * len(fx.content))
            kept = scanner.remove_redundant_copy(fx.db, path)
            self.assertFalse(kept["ok"], kept)
            self.assertTrue(copy.exists())
            self.assertEqual(dict(fx.db.get_file(path))["redundant_copy"], str(copy))
            # Verified again, through one descriptor held through the
            # removal: the copy goes, nothing else.
            fx.video.write_bytes(fx.content)
            removed = scanner.remove_redundant_copy(fx.db, path)
            self.assertTrue(removed["ok"] and removed["removed"], removed)
            self.assertFalse(copy.exists())
            self.assertTrue(fx.video.exists())
            self.assertEqual([p for p in fx.q.iterdir() if p.name.startswith(fileops.ASIDE_PREFIX)], [])
            self.assertIsNone(dict(fx.db.get_file(path))["redundant_copy"])
        finally:
            fx.close()
            shutil.rmtree(fx.watch, ignore_errors=True)
            shutil.rmtree(fx.q, ignore_errors=True)


def _fresh_server_db():
    db, _ = fresh_db("r7-copy.db")
    return db


# ── item 2: decisions delivered, completion conditional, exact *arr ──────
class DeliveryTests(unittest.TestCase):

    def setUp(self):
        os.environ["BASE_DIR"] = _BASE
        self.db, _ = fresh_db("r7-deliver.db")
        self.fx = ScannerFixture(_BASE, db=self.db)
        write_config(zone_quarantine=0.5)

    def tearDown(self):
        self.fx.close()
        shutil.rmtree(self.fx.watch, ignore_errors=True)
        shutil.rmtree(self.fx.q, ignore_errors=True)

    def test_a_decision_recorded_before_the_move_is_delivered_not_dropped(self):
        # The reviewer's probe (round 6 recorded the dropped outcome): for
        # approve and for a quarantine decision, the revision moves while
        # the analysis runs — before the scan's action. Round 7: the scan
        # delivers the recorded decision through the delivery path.
        for decision, expected_state in (("approved", "approved"), ("quarantined", "quarantined")):
            with self.subTest(decision=decision):
                fx = ScannerFixture(_BASE, name=f"{decision}.mkv", db=self.db)
                path = str(fx.video.resolve())
                revision = fx.row()["revision"]

                def analyse(*args):
                    fx.db.set_review_state(path, decision, source="user")
                    self.assertGreater(fx.db.row_revision(path), revision)
                    return dict(max_conf=0.7, labels=[])

                stubs = fx.stubs(analysis=analyse)
                with stubs[0], stubs[1], stubs[2]:
                    status = scanner.process_one(fx.video, fx.db, "fixture", force=True)
                self.assertEqual(status, "skipped")
                row = fx.row()
                self.assertEqual((row["review_state"], row["state_source"]), (expected_state, "user"))
                if decision == "approved":
                    self.assertTrue(fx.video.exists())
                    self.assertIsNone(row["quarantine_path"])
                else:
                    self.assertFalse(fx.video.exists(), "the quarantine decision was carried out")
                    self.assertTrue(Path(row["quarantine_path"]).exists())
                shutil.rmtree(fx.watch, ignore_errors=True)
                shutil.rmtree(fx.q, ignore_errors=True)

    def test_the_completion_is_conditional_on_the_recorded_revision(self):
        self.fx.q.mkdir(parents=True, exist_ok=True)
        q = self.fx.q / "clip.mkv"
        q.write_bytes(self.fx.content)
        path = str(self.fx.video.resolve())
        self.fx.video.unlink()
        self.fx.db.upsert_file(path, "clip.mkv", len(self.fx.content), q.stat().st_mtime,
                               status="ok", review_state="pending",
                               scan_hash=scanner.partial_content_hash(q))
        self.fx.db.set_review_state(path, "quarantined", quarantine_path=str(q), source="auto")
        self.fx.db.set_review_state(path, "approved", quarantine_path=str(q), source="user")
        rev = self.fx.db.row_revision(path)
        real = fileops.relocate

        def a_newer_decision_lands(*a, **k):
            result = real(*a, **k)
            self.fx.db.set_review_state(path, "rejected", quarantine_path=str(q), source="user")
            return result

        cfg = config_module.Config()
        with patch.object(scanner, "relocate", a_newer_decision_lands):
            res = scanner.apply_operator_decision(self.fx.db, cfg, path, "approved", expected_revision=rev)
        self.assertTrue(res["ok"], res)
        self.assertFalse(res["completed"], "the completion did not overwrite the newer decision")
        self.assertTrue(res["warnings"])
        row = dict(self.fx.db.get_file(path))
        self.assertEqual((row["review_state"], row["state_source"]), ("rejected", "user"))
        self.assertTrue(self.fx.video.exists(), "the media was restored before the row moved on")
        errs = [e[0] for e in self.fx.db._con.execute(
            "SELECT message FROM errors WHERE path = ?", (path,)).fetchall()]
        self.assertTrue(any("completion was not recorded" in e for e in errs), errs)
        # Without a revision the write is unconditional (legacy callers).
        res = scanner.apply_operator_decision(self.fx.db, cfg, path, "rejected")
        self.assertTrue(res["completed"])

    def test_the_scan_commits_the_quarantine_location_with_the_outcome(self):
        calls = []
        real = Database.set_review_state

        def spy(db, path, state, *a, **k):
            calls.append((path, state))
            return real(db, path, state, *a, **k)

        with patch.object(Database, "set_review_state", spy), \
                self.fx.stubs()[0], self.fx.stubs()[1], self.fx.stubs()[2]:
            status = scanner.process_one(self.fx.video, self.fx.db, "sonarr", force=True)
        self.assertEqual(status, "processed")
        row = self.fx.row()
        self.assertEqual(row["review_state"], "quarantined")
        self.assertTrue(Path(row["quarantine_path"]).exists())
        self.assertEqual(calls, [], "one write carried outcome AND location; no second CAS")

    def test_stale_auto_reject_honors_an_approval_recorded_during_the_deletion(self):
        write_config(delete_on_reject=True, arr_blocklist_on_reject=True,
                     quarantine_auto_reject_days=30)
        src = self.fx.watch / "stale.mkv"
        q_file = self.fx.q / "stale.mkv"
        self.fx.q.mkdir(parents=True, exist_ok=True)
        q_file.write_bytes(b"QUARANTINED" + b"z" * 32)
        st = q_file.stat()
        path = str(src.resolve())
        self.fx.db.upsert_file(path, "stale.mkv", st.st_size, st.st_mtime, status="ok",
                               review_state="pending", scan_hash=scanner.partial_content_hash(q_file))
        self.fx.db.set_review_state(path, "quarantined", quarantine_path=str(q_file), source="auto")
        self.fx.db._con.execute("UPDATE files SET state_updated_at = ? WHERE path = ?",
                                ((datetime.now(timezone.utc) - timedelta(days=40)).isoformat(), path))
        self.fx.db._con.commit()
        cfg = config_module.Config()
        row = self.fx.db.get_file(path)
        real_delete = scanner.delete_verified

        def approve_during_deletion(p, *a, **k):
            verdict = real_delete(p, *a, **k)
            self.fx.db.set_review_state(path, "approved", source="user")   # the route records during the action
            return verdict

        with patch.object(scanner, "delete_verified", approve_during_deletion), \
                patch.object(scanner.arr, "reject_in_arr", return_value=[]) as arr_call, \
                self.fx.stubs()[2], \
                self.assertLogs(scanner.log, level="ERROR"):
            result = scanner._auto_reject_stale(self.fx.db, cfg, row)
        self.assertEqual(result, "skipped")
        self.assertFalse(arr_call.called, "no arr flow once the operator acted during the deletion")
        final = dict(self.fx.db.get_file(path))
        self.assertEqual((final["review_state"], final["state_source"]), ("approved", "user"),
                         "the approval recorded during the deletion is honored, not overwritten")
        self.assertFalse(q_file.exists(), "the deletion itself had already happened")
        errs = [e[0] for e in self.fx.db._con.execute(
            "SELECT message FROM errors WHERE path = ?", (path,)).fetchall()]
        self.assertTrue(any("removed but the row changed" in e for e in errs), errs)

    def test_stale_auto_reject_issues_no_arr_flow_for_a_copy_it_did_not_remove(self):
        write_config(delete_on_reject=True, arr_blocklist_on_reject=True,
                     quarantine_auto_reject_days=30)
        path = str((self.fx.watch / "gone.mkv").resolve())
        st = self.fx.video.stat()
        self.fx.db.upsert_file(path, "gone.mkv", 10, 1.0, status="ok", review_state="pending",
                               scan_hash="hash")
        self.fx.db.set_review_state(path, "quarantined", quarantine_path=str(self.fx.q / "gone.mkv"),
                                    source="auto")
        cfg = config_module.Config()
        row = self.fx.db.get_file(path)
        with patch.object(scanner.arr, "reject_in_arr", return_value=[]) as arr_call, \
                self.assertLogs(scanner.log, level="INFO") as ctx:
            result = scanner._auto_reject_stale(self.fx.db, cfg, row)
        self.assertEqual(result, "rejected")
        self.assertFalse(arr_call.called, "the copy was merely absent: no proven move")
        self.assertTrue(any("not removed by" in m and "arr reject flow was not attempted" in m
                            for m in ctx.output), ctx.output)


class ArrIdentityTests(unittest.TestCase):

    # Round 8: a destructive arr call needs version-bound move provenance.
    PROVENANCE = {"moved_at": "2025-01-01T00:00:00+00:00", "scan_hash": "hash-of-42",
                  "size": 42, "destination": "/q/clip.mkv", "deleted": False}

    def _run(self, service, files, history, expected_delete, expected_reason=None):
        methods = []

        def request(base, url, key, method="GET", **kw):
            methods.append((method, url))
            if url in ("/api/v3/series", "/api/v3/movie"):
                return 200, [{"id": 1, "path": "/media"}], None
            if "file?" in url:
                return 200, files, None
            if "history/" in url and "eventType=3" in url:
                return 200, {"records": history}, None
            if "history/failed" in url or url == "/api/v3/command":
                return 200, {}, None
            return 200, [], None

        cfg = SimpleNamespace(ARR_BLOCKLIST_ON_REJECT=True, ARR_SEARCH_AFTER_REJECT=False)
        with patch.object(arr, "_request", request):
            report = arr._reject_in_service(service, "http://fixture.invalid", "fixture",
                                            "/media/new/clip.mkv", cfg,
                                            delete_file_in_arr=True, expected_size=42,
                                            provenance=self.PROVENANCE)
        deleted = any(m == "DELETE" for m, _ in methods)
        self.assertEqual(deleted, expected_delete, (report, methods))
        if expected_reason:
            self.assertIn(expected_reason, report["reason"])
        return report

    def test_exact_path_and_size_delete_basename_matches_do_not(self):
        # The reviewer's fake arr, inverted: a basename-and-size match at
        # another path never issues DELETE (round 7).
        for service in ("sonarr", "radarr"):
            with self.subTest(service=service):
                self._run(service, [{"id": 12, "path": "/media/old/clip.mkv", "size": 42}], [],
                          expected_delete=False,
                          expected_reason="no episode file found" if service == "sonarr"
                          else "no movie file found")
                self._run(service, [{"id": 12, "path": "/media/new/clip.mkv", "size": 43}], [],
                          expected_delete=False, expected_reason="does not match the analyzed size")
                self._run(service, [{"id": 12, "path": "/media/new/clip.mkv", "size": 42}], [],
                          expected_delete=True)

    def test_the_history_events_file_id_must_be_the_resolved_one(self):
        files = [{"id": 12, "path": "/media/new/clip.mkv", "size": 42}]
        other = [{"id": 33, "eventType": 3, "downloadId": "d1", "date": "2024-01-01T00:00:00Z",
                  "data": {"fileId": "99", "importedPath": "/media/new/clip.mkv"}}]
        self._run("sonarr", files, other, expected_delete=False,
                  expected_reason="names fileId 99, not the arr file record's 12")
        same = [dict(other[0], data={"fileId": "12", "importedPath": "/media/new/clip.mkv"})]
        self._run("sonarr", files, same, expected_delete=True)
        # No file id on the event (older arr): the exact imported path stands.
        no_id = [dict(other[0], data={"importedPath": "/media/new/clip.mkv"})]
        self._run("sonarr", files, no_id, expected_delete=True)
        # Round 8: the service-specific id fields are checked the same way.
        specific = [dict(other[0], episodeFileId="99", data={"episodeFileId": "99",
                                                             "importedPath": "/media/new/clip.mkv"})]
        self._run("sonarr", files, specific, expected_delete=False,
                  expected_reason="names episodeFileId 99, not the arr file record's 12")
        self._run("radarr", files, [dict(specific[0], movieFileId="99")], expected_delete=False,
                  expected_reason="names movieFileId 99, not the arr file record's 12")
        # A release that merely shares the basename is not a candidate.
        basename_only = [{"id": 33, "eventType": 3, "downloadId": "d1", "date": "2024-01-01T00:00:00Z",
                          "data": {"importedPath": "/media/other/clip.mkv"},
                          "sourceTitle": "clip.mkv"}]
        self.assertEqual(arr._newest_import_record(basename_only, 12, "/media/new/clip.mkv", "sonarr"),
                         (None, None))


# ── item 3: visible mount identity + carried evidence ────────────────────
class MountIdentityTests(unittest.TestCase):

    def setUp(self):
        self.base = Path(os.path.realpath(tempfile.mkdtemp(prefix="safescanarr-r7-mnt-")))
        self.media = self.base / "media"
        self.nested = self.media / "nested"
        self.nested.mkdir(parents=True)
        self.sentinel = Path(self.media, Database.ROOT_SENTINEL)
        self.sentinel.write_bytes(b"ok\n")
        self.db, _ = fresh_db("r7-mount.db")
        self.missing = str(self.nested / "gone.mkv")
        write_config(watch_folders=[str(self.media)], scan_schedule_enabled=False)

    def tearDown(self):
        self.db.close()
        shutil.rmtree(self.base, ignore_errors=True)

    def table(self, nested_dev="0:12", nested_id=12):
        return [("/", "0:10", 10), (str(self.media), "0:11", 11),
                (str(self.nested), nested_dev, nested_id)]

    def seed_present(self, table):
        Path(self.missing).write_bytes(b"present")
        st = Path(self.missing).stat()
        with fake_mounts(table):
            self.db.upsert_file(self.missing, "gone.mkv", st.st_size, st.st_mtime, status="ok",
                                review_state="approved", state_source="user")

    def trust_and_label(self, table):
        Path(self.missing).unlink()
        with fake_mounts(table):
            for _ in range(Database.ROOT_IDENTITY_CONFIRM_SWEEPS + 1):
                self.db.mark_missing_files([str(self.media)], "2025-01-01T00:00:00+00:00")
            self.db._con.execute("UPDATE files SET missing_since = '2025-01-01T00:00:00+00:00'")
            self.db._con.commit()

    def test_the_mount_of_a_path_is_the_mount_of_the_opened_object_not_the_deepest_entry(self):
        # Real fdinfo: the object's kernel mount id decides which table
        # entry is its mount — a deeper fake entry on the path is ignored.
        real = Database._mount_identity(str(self.nested), Database._mount_table())
        self.assertIsNotNone(real)
        shadowing = [("/", "0:10", 10), (real[1], real[0], real[2]),
                     (str(self.nested), "0:99", 999)]        # deeper, but not what the object resolves to
        with patch.object(Database, "_mount_table", staticmethod(lambda: shadowing)):
            self.assertEqual(Database._mount_identity(self.missing, shadowing), real)
            # An absent path resolves through its nearest existing ancestor.
            self.assertEqual(Database._object_mount_id(self.missing), real[2])
        with fake_mounts(self.table()):
            self.assertEqual(Database._mount_identity(self.missing, self.table()),
                             ["0:12", str(self.nested), 12])

    def test_same_device_nested_mount_with_the_parents_sentinel_authorizes_nothing(self):
        # The reviewer's probe: the nested mount shares the parent's DEVICE
        # (a bind mount); the device-only compare used to let it through
        # with the parent's sentinel alone.
        self.seed_present(self.table(nested_dev="0:11"))
        self.trust_and_label(self.table(nested_dev="0:11"))
        row = self.db.get_file(self.missing)
        self.assertEqual(row["status"], "missing")
        with fake_mounts(self.table(nested_dev="0:11")):
            purge = self.db.purge_missing_files([str(self.media)], now_iso="2025-01-10T00:00:00+00:00")
            clean = self.db.clean_missing_files([str(self.media)], now_iso="2025-01-10T00:00:00+00:00")
        self.assertEqual((len(purge["removed"]), clean["records"]), (0, 0))
        self.assertTrue(any("nested mount" in r and "id 11" in r and "id 12" in r for _, r in purge["refused"]),
                        purge["refused"])
        self.assertIsNotNone(self.db.get_file(self.missing))

    def test_outage_before_the_first_label_authorizes_nothing(self):
        self.db.upsert_file(self.missing, "gone.mkv", 10, 1.0, status="ok",
                            review_state="approved", state_source="user")
        # Never seen present by this build: no evidence from while the media
        # was there (an earlier build would have left no value).
        self.db._con.execute("UPDATE files SET missing_mount = NULL")
        self.db._con.commit()
        self.assertIsNone(self.db.get_file(self.missing)["missing_mount"])
        with fake_mounts(self.table()[:2]):
            for _ in range(5):
                self.db.mark_missing_files([str(self.media)], "2025-01-01T00:00:00+00:00")
            purge = self.db.purge_missing_files([str(self.media)], now_iso="2025-01-10T00:00:00+00:00")
            clean = self.db.clean_missing_files([str(self.media)], now_iso="2025-01-10T00:00:00+00:00")
        self.assertEqual(self.db.get_file(self.missing)["status"], "ok", "never labelled")
        self.assertEqual((purge["removed"], clean["records"]), ([], 0))

    def test_evidence_is_carried_across_observations_never_replaced_by_absence(self):
        self.seed_present(self.table())
        evidence = self.db.get_file(self.missing)["missing_mount"]
        self.assertEqual(json.loads(evidence), ["0:12", str(self.nested), 12])
        # A sweep whose mount table is unreadable, or whose identity of the
        # present file is indeterminate, keeps the last-good evidence.
        with patch.object(Database, "_mount_table", staticmethod(lambda: None)):
            self.db.mark_missing_files([str(self.media)], "2025-01-01T00:00:00+00:00")
        self.assertEqual(self.db.get_file(self.missing)["missing_mount"], evidence)
        with fake_mounts(self.table()), \
                patch.object(Database, "_object_mount_id", staticmethod(lambda p: None)):
            self.db.mark_missing_files([str(self.media)], "2025-01-01T00:00:00+00:00")
            self.db.upsert_file(self.missing, "gone.mkv", 8, 3.0, status="ok", review_state="approved")
        self.assertEqual(self.db.get_file(self.missing)["missing_mount"], evidence)
        # A root remount voids a label recorded on the root's own mount
        # INERT: the date is cleared, the evidence kept, nothing re-derived
        # from the current topology — refused at cleanup until the file is
        # seen present again.
        root_file = self.media / "rootfile.mkv"
        root_file.write_bytes(b"present")
        st = root_file.stat()
        with fake_mounts(self.table()):
            self.db.upsert_file(str(root_file), "rootfile.mkv", st.st_size, st.st_mtime,
                                status="ok", review_state="approved", state_source="user")
            root_file.unlink()
            for _ in range(Database.ROOT_IDENTITY_CONFIRM_SWEEPS + 1):
                self.db.mark_missing_files([str(self.media)], "2025-01-01T00:00:00+00:00")
        row = self.db.get_file(str(root_file))
        self.assertEqual((row["status"], json.loads(row["missing_mount"])),
                         ("missing", ["0:11", str(self.media), 11]))
        remounted = [("/", "0:10", 10), (str(self.media), "0:11", 11),
                     (str(self.nested), "0:12", 12), (str(self.media), "0:11", 77)]
        with fake_mounts(remounted):
            # The new identity needs its own three-observation streak; the
            # void happens in the pass that first trusts it.
            swept = None
            for _ in range(Database.ROOT_IDENTITY_CONFIRM_SWEEPS):
                swept = self.db.mark_missing_files([str(self.media)], "2025-01-02T00:00:00+00:00")
            self.assertEqual((swept["voided"], swept["unhealthy_roots"]), (1, []))
            row = self.db.get_file(str(root_file))
            self.assertEqual((row["status"], row["missing_since"]), ("missing", None))
            self.assertEqual(json.loads(row["missing_mount"]), ["0:11", str(self.media), 11],
                             "evidence kept, nothing re-derived from the new mount")
            for _ in range(3):
                self.db.mark_missing_files([str(self.media)], "2025-01-02T00:00:00+00:00")
            self.assertIsNone(self.db.get_file(str(root_file))["missing_since"], "inert: never re-labelled")
            purge = self.db.purge_missing_files([str(self.media)], now_iso="2025-01-10T00:00:00+00:00")
            reasons = dict(purge["refused"])
            self.assertEqual(purge["removed"], [])
            self.assertIn("missing since unknown", reasons[str(root_file)])

    def test_the_sentinels_actual_mount_is_verified(self):
        real_id = Database._object_mount_id(str(self.media))
        with patch.object(Database, "_mount_table", staticmethod(lambda: self.table()[:2])), \
                patch.object(Database, "_object_mount_id",
                             staticmethod(lambda p: 999 if os.fspath(p).endswith(Database.ROOT_SENTINEL) else real_id)):
            ok, reason = self.db._sentinel_on_own_mount(str(self.media))
        self.assertFalse(ok)
        self.assertIn("different mount instance", reason)




# ── item 4: lifecycle ownership ──────────────────────────────────────────
class LifecycleOwnershipTests(unittest.TestCase):

    def setUp(self):
        os.environ["BASE_DIR"] = _BASE
        poller._running.clear()
        poller._others.clear()
        poller.open_admission()

    def tearDown(self):
        poller._running.clear()
        poller._others.clear()
        poller.open_admission()

    def test_a_late_drop_after_shutdown_never_calls_close(self):
        proc = SimpleNamespace(pid=10000, poll=lambda: 0)
        job = poller._Job(proc, "/fixture/clip.mkv", 0.0, 1, 1, None)
        fd = os.open(os.devnull, os.O_RDONLY)
        job.pidfd = fd
        poller._running["/fixture/clip.mkv"] = job
        poller.shutdown_dispatcher(stop_sweep=False)        # detaches and closes the job
        with patch.object(poller._Job, "close", autospec=True) as close:
            poller._drop("/fixture/clip.mkv", job)           # the late removal
        self.assertEqual(close.call_count, 0, "not ours any more: nothing is closed")
        self.assertNotIn("/fixture/clip.mkv", poller._running)

    def test_drop_closes_only_the_job_it_unregisters(self):
        proc = SimpleNamespace(pid=10001, poll=lambda: 0)
        job = poller._Job(proc, "/fixture/other.mkv", 0.0, 1, 1, None)
        other = poller._Job(proc, "/fixture/other.mkv", 0.0, 1, 1, None)
        poller._running["/fixture/other.mkv"] = job
        seen = {}
        real_close = poller._Job.close

        def close(j):
            seen["locked"] = poller._lifecycle_lock.locked()
            return real_close(j)

        with patch.object(poller._Job, "close", close):
            poller._drop("/fixture/other.mkv", other)        # a different job: nothing happens
            self.assertEqual(seen, {})
            self.assertIn("/fixture/other.mkv", poller._running)
            poller._drop("/fixture/other.mkv", job)
        self.assertEqual(seen, {"locked": True})
        self.assertNotIn("/fixture/other.mkv", poller._running)


# ── item 5: PID updates conditional; launch marker not proof ─────────────
class PidUpdateTests(WebCase):

    # Round 8 (fix 5): status and Stop key on the ACTIVE scan's own
    # registration (pid + token), never on the launch marker; the clears
    # stay conditional on the value actually observed.
    def test_status_clears_only_the_observed_registration(self):
        # A newer registration published between the observation and the
        # clear survives.
        self.with_db(lambda db: db.register_scan_active(71))

        def during_probe(pid):
            self.assertEqual(pid, 71)
            self.with_db(lambda db: db.register_scan_active(72))
            return False

        with patch.object(self.s, "_pid_is_scanner", during_probe):
            reply = self.client.get("/api/scan/status")
        self.assertEqual(reply.json, {"running": False})
        self.assertEqual(self.with_db(lambda db: db.scan_active()[0]), 72,
                         "the newer registration survives")

    def test_stop_clears_only_the_observed_registration(self):
        self.with_db(lambda db: db.register_scan_active(71))
        real = Database.clear_scan_active

        def swap(db, token=None):
            db.register_scan_active(72)         # a newer registration published between read and clear
            return real(db, token)

        with patch.object(self.s, "_pid_is_scanner", return_value=True), \
                patch.object(Database, "clear_scan_active", swap):
            reply = self.client.post("/api/scan/stop", headers=self.hdr)
        self.assertEqual(reply.json["status"], "not_running")
        self.assertEqual(self.with_db(lambda db: db.scan_active()[0]), 72,
                         "the newer registration survives")

    def test_a_launch_marker_is_not_an_active_scan(self):
        # The reviewer's probe, inverted: a launch marker alone never reads
        # as running, Stop does not act on it, and a newer marker never
        # revives the scan a Stop just asked to stop.
        self.with_db(lambda db: db.set_scan_pid(71))           # a LAUNCH marker, nothing active
        with patch.object(self.s, "_pid_is_scanner", return_value=True):
            self.assertEqual(self.client.get("/api/scan/status").json, {"running": False})
            self.assertEqual(self.client.post("/api/scan/stop", headers=self.hdr).json["status"],
                             "not_running")
        self.assertEqual(self.with_db(lambda db: db.get_scan_pid()), 71, "the marker is untouched")
        # The active scan keys its stop polling on its OWN token...
        token = self.with_db(lambda db: db.register_scan_active(71))
        self.assertFalse(scanner._stop_requested(self.with_db(lambda db: db), token))
        self.with_db(lambda db: db.set_scan_pid(72))          # a newer launch marker
        db = self.with_db(lambda db: db)
        self.assertFalse(scanner._stop_requested(db, token), "a new marker never revives an older scan")
        self.with_db(lambda db: db.clear_scan_active(token))  # Stop, keyed on the token
        self.assertTrue(scanner._stop_requested(db, token))
        self.assertFalse(self.with_db(lambda db: db.clear_scan_active(token)),
                         "already cleared: a second clear by the same token changes nothing")

    def test_conditional_pid_writes_in_the_database(self):
        with self.s.db_lease() as db:
            db.clear_scan_pid()
            self.assertFalse(db.set_scan_pid(5, expected=3))
            self.assertTrue(db.set_scan_pid(5, expected=None))
            self.assertFalse(db.set_scan_pid(6, expected=None), "a marker exists: not overwritten")
            self.assertTrue(db.set_scan_pid(6, expected=5))
            self.assertFalse(db.clear_scan_pid(expected=5))
            self.assertEqual(db.get_scan_pid(), 6)
            self.assertTrue(db.clear_scan_pid(expected=6))
            self.assertIsNone(db.get_scan_pid())
            self.assertFalse(db.clear_scan_pid(expected=6))

    def test_the_launch_marker_is_written_only_while_none_is_recorded(self):
        with self.s.db_lease() as db:
            db.set_scan_pid(4242)
        with patch.object(self.s, "_pid_is_scanner", return_value=False), \
                patch("poller.spawn_scanner") as spawn:
            spawn.return_value = SimpleNamespace(pid=777, poll=lambda: 0)
            reply = self.client.post("/api/scan", headers=self.hdr)
        self.assertEqual(reply.status_code, 200, reply.get_data(as_text=True))
        self.assertEqual(reply.json["status"], "spawned")
        # The stale 4242 was cleared (observed) and the new marker written.
        self.assertEqual(self.with_db(lambda db: db.get_scan_pid()), 777)


# ── item 6: the purge is bound to (path, revision, incarnation) ──────────
class IncarnationPurgeTests(WebCase):

    def setUp(self):
        super().setUp()
        self.base = Path(os.path.realpath(tempfile.mkdtemp(prefix="safescanarr-r7-purge-")))
        Path(self.base, Database.ROOT_SENTINEL).write_bytes(b"ok\n")
        write_config(watch_folders=[str(self.base)], scan_schedule_enabled=False)
        self.path = str(self.base / "same.mkv")

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)
        super().tearDown()

    def make_missing(self, content):
        p = Path(self.path)
        p.write_bytes(content)
        st = p.stat()
        self.with_db(lambda db: db.upsert_file(self.path, p.name, st.st_size, st.st_mtime))
        p.unlink()
        for _ in range(5):
            self.with_db(lambda db: db.mark_missing_files([str(self.base)]))
        return dict(self.with_db(lambda db: db.get_file(self.path)))

    def rows(self):
        # The confirmed form of a missing row: path + revision + incarnation.
        return [{"path": r["source_path"], "revision": r["revision"], "incarnation": r["incarnation"]}
                for r in self.client.get("/api/sheets?state=missing", headers=self.hdr).get_json()]

    def purge(self, rows):
        return self.client.post("/api/missing/purge", json={"rows": rows}, headers=self.hdr)

    def test_a_recreated_record_with_a_recycled_revision_is_not_purged_on_the_old_confirmation(self):
        # The reviewer's probe, inverted: the same confirmation must not
        # remove a DIFFERENT record of the same path.
        old = self.make_missing(b"first")
        self.assertEqual(old["status"], "missing")
        confirmed = self.rows()
        self.assertEqual(confirmed[0]["incarnation"], old["incarnation"])
        backdate = (datetime.now(timezone.utc) - timedelta(days=8)).isoformat()
        self.with_db(lambda db: db._con.execute(
            "UPDATE files SET missing_since = ? WHERE path = ?", (backdate, self.path)))
        self.with_db(lambda db: db._con.commit())
        reply = self.purge([confirmed[0]])
        self.assertEqual(reply.get_json()["removed"], 1, reply.get_json())
        new = self.make_missing(b"completely different media")
        self.assertEqual(new["revision"], old["revision"], "the revision recycled")
        self.assertNotEqual(new["incarnation"], old["incarnation"], "the identity never recycles")
        self.with_db(lambda db: db._con.execute(
            "UPDATE files SET missing_since = ? WHERE path = ?", (backdate, self.path)))
        self.with_db(lambda db: db._con.commit())
        reply = self.purge([confirmed[0]])
        body = reply.get_json()
        self.assertEqual(body["removed"], 0, body)
        self.assertIn("different record of this path", body["refused"][0]["reason"])
        self.assertIsNotNone(self.with_db(lambda db: db.get_file(self.path)))
        # A confirmed path that is no longer listed is reported, not ignored.
        fresh = self.rows()
        reply = self.purge([fresh[0],
                            {"path": str(self.base / "vanished.mkv"), "revision": 1, "incarnation": "x"}])
        body = reply.get_json()
        self.assertEqual(body["removed"], 1)
        self.assertTrue(any("no longer present" in r["reason"] for r in body["refused"]), body)

    def test_the_confirmation_is_validated_without_coercion(self):
        self.make_missing(b"gone")
        good = self.rows()[0]
        for bad in (dict(good, revision=str(good["revision"])), dict(good, revision=True),
                    dict(good, incarnation=None), {k: v for k, v in good.items() if k != "incarnation"},
                    dict(good, path=123), "not-an-object"):
            with self.subTest(bad=bad):
                reply = self.purge([bad])
                self.assertEqual(reply.status_code, 400, reply.get_data(as_text=True))
                self.assertIn("confirmed row", reply.get_json()["message"])
        self.assertIsNotNone(self.with_db(lambda db: db.get_file(self.path)))

    def test_every_row_has_an_incarnation_that_survives_updates_and_restores(self):
        self.make_missing(b"gone")
        row = self.with_db(lambda db: db.get_file(self.path))
        self.assertTrue(row["incarnation"])
        self.with_db(lambda db: db.set_review_state(self.path, "approved", source="user"))
        self.assertEqual(self.with_db(lambda db: db.get_file(self.path))["incarnation"],
                         row["incarnation"], "never changed by an update")
        # A legacy row without one gets a fresh identity at the next open.
        with self.s.db_lease() as db:
            db._con.execute("UPDATE files SET incarnation = NULL")
            db._con.commit()
        reopened = Database(config_module.Config().DB_FILE)
        try:
            self.assertTrue(reopened.get_file(self.path)["incarnation"])
            self.assertNotEqual(reopened.get_file(self.path)["incarnation"], row["incarnation"])
        finally:
            reopened.close()


if __name__ == "__main__":
    unittest.main()
