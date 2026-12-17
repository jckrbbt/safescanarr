"""tests/test_v1012_round8_fixes.py — v1.0.12 round 8 (docs/v1.0.12-round8-request.md).

  item 1  publication is a no-replace step (renameat2 RENAME_NOREPLACE /
          link+unlink; never a rename over a placeholder, never an
          overwrite-capable fallback); ownership is dropped the moment a
          name is vacated, so exception cleanup never touches it; a failure
          after the capture PRESERVES the aside and reports it (relocate
          and delete_verified); approve never deletes a copy — it marks it
          redundant, and the explicit removal re-verifies the media in
          place with the descriptor held through the deletion
  item 2  intent / application / location are distinct persisted facts; a
          declined completion still reconciles the actual path and the next
          delivery restores from it; routes deliver the recorded intent,
          never their own verb plus a fresh revision; unapplied work is
          surfaced, never acknowledged; an approval recorded after the
          capture and before the unlink wins (approved row WITH media);
          *arr needs version-bound move provenance and a validating arr
          record, withholds on None/malformed history, never crashes
  item 3  mount evidence comes from a present media descriptor (the scan's
          pinned fd / one open for the sweep); the ancestor lookup never
          stands in for it; indeterminate errors carry last-good evidence
  item 5  a launch marker is not an active-PID registration: Stop and the
          stop polling key on the active scan's token; a new marker never
          revives an older scan; a read during restore never reports an
          unverified marker as running
  item 6  the purge DELETE compares the incarnation: a replacement inserted
          at the same path/revision between the list read and the lock is
          not deleted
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


# ── item 1: no-replace publication, ownership, preserved aside, redundant ──
class NoReplacePublicationTests(unittest.TestCase):

    def setUp(self):
        self.base = Path(os.path.realpath(tempfile.mkdtemp(prefix="safescanarr-r8-pub-")))
        self.fx = ScannerFixture(_BASE, "clip.mkv", content=b"ANALYZED" + b"y" * 4096)

    def tearDown(self):
        self.fx.close()
        shutil.rmtree(self.base, ignore_errors=True)
        shutil.rmtree(self.fx.watch, ignore_errors=True)
        shutil.rmtree(self.fx.q, ignore_errors=True)

    def test_publication_never_uses_a_clobber_capable_rename(self):
        # Same-filesystem and cross-device publications both go through the
        # no-replace primitive; a plain os.rename anywhere in a publication
        # would be the overwrite-capable primitive the parent forbids.
        src = self.base / "a" / "clip.mkv"
        src.parent.mkdir()
        src.write_bytes(b"same-device")
        real_rename = os.rename

        def no_plain_rename(a, b, *args, **kwargs):
            raise AssertionError(f"a publication used plain os.rename: {a} -> {b}")

        with patch.object(fileops.os, "rename", no_plain_rename):
            final, outcome = fileops.relocate(src, self.base / "q" / "clip.mkv")
        self.assertEqual((outcome, final.read_bytes()), (fileops.MOVED, b"same-device"))

        # The link()+unlink() way (no renameat2 here) is no-replace too.
        src2 = self.base / "b" / "clip.mkv"
        src2.parent.mkdir()
        src2.write_bytes(b"link-way")
        with patch.object(fileops, "_rename_noreplace", return_value=None), \
                patch.object(fileops.os, "rename", no_plain_rename):
            final2, outcome2 = fileops.relocate(src2, self.base / "q" / "link.mkv")
        self.assertEqual((outcome2, final2.read_bytes()), (fileops.MOVED, b"link-way"))
        self.assertFalse(src2.exists())

    def test_no_overwrite_capable_fallback_when_no_no_replace_primitive_exists(self):
        # Neither renameat2 nor hard links: the publication FAILS and the
        # captured file is preserved — never a reserved-name rename.
        src = self.base / "c" / "clip.mkv"
        src.parent.mkdir()
        src.write_bytes(b"no primitives here")
        real_link = os.link

        def no_link(a, b, *args, **kwargs):
            raise OSError(errno.EPERM, "fixture: hard links not permitted")

        captured = []
        with patch.object(fileops, "_move_noreplace", side_effect=self._exdev(src)), \
                patch.object(fileops, "_rename_noreplace", return_value=None), \
                patch.object(fileops.os, "link", side_effect=OSError(errno.EPERM, "no links")), \
                self.assertRaises(OSError) as ctx:
            fileops.relocate(src, self.base / "q" / "c.mkv", on_capture=captured.append)
        self.assertEqual(ctx.exception.errno, errno.EPERM)
        self.assertEqual(captured[0].read_bytes(), b"no primitives here")
        self.assertFalse((self.base / "q" / "c.mkv").exists())
        self.assertEqual([p for p in (self.base / "q").iterdir() if p.suffix == ".sspart"], [])

    @staticmethod
    def _exdev(src):
        real = fileops._move_noreplace

        def seam(a, b, *args, **kwargs):
            if os.fspath(a) == str(src) and Path(os.fspath(b)).parent != src.parent:
                raise OSError(errno.EXDEV, "cross-device link")
            return real(a, b, *args, **kwargs)
        return seam

    def test_the_fallback_has_no_third_way_and_put_back_fails_closed(self):
        aside = self.base / "aside"
        aside.write_bytes(b"displaced")
        target = self.base / "target"
        target.write_bytes(b"someone else's file")
        with patch.object(fileops, "_rename_noreplace", return_value=None), \
                patch.object(fileops.os, "link", side_effect=OSError(errno.EPERM, "no links")):
            with self.assertRaises(OSError):
                fileops._move_noreplace(aside, target)
        self.assertEqual(target.read_bytes(), b"someone else's file", "never overwritten")
        self.assertEqual(aside.read_bytes(), b"displaced", "the aside stays where it is")

    def test_cleanup_never_touches_a_name_the_operation_vacated(self):
        # The reviewer's probe (round 7: the first worker's exception cleanup
        # unlinked the SECOND worker's already published file), inverted. Two
        # same-basename sources, one destination: worker A publishes a
        # replacement by name, puts it back (vacating the destination), and
        # worker B publishes there before A's cleanup runs — B's file must
        # survive A's cleanup.
        a, b, dst = self.base / "a" / "clip.mkv", self.base / "b" / "clip.mkv", self.base / "q" / "clip.mkv"
        for p in (a, b):
            p.parent.mkdir()
        a.write_bytes(b"old A")
        b.write_bytes(b"only copy of B")
        arrival = self.base / "incoming"
        arrival.write_bytes(b"incoming A")
        real_move, real_put_back = fileops._move_noreplace, fileops._put_back
        published = {}

        def before_publish(src, target):
            if Path(src) == a:
                real_move(a, self.base / "departed")   # A's analyzed file leaves the name
                real_move(arrival, a)                 # a replacement takes it
            return real_move(src, target)

        def after_put_back(aside, target, suffix=" (restored)"):
            result = real_put_back(aside, target, suffix)   # the destination is VACATED here
            final, outcome = fileops.relocate(b, dst)        # B publishes there first
            published["b"] = (final, outcome)
            return result

        with patch.object(fileops, "_move_noreplace", before_publish), \
                patch.object(fileops, "_put_back", after_put_back):
            with self.assertRaises(fileops.SourceChanged):
                fileops.relocate(a, dst)
        self.assertEqual(published["b"][1], fileops.MOVED)
        self.assertEqual(dst.read_bytes(), b"only copy of B",
                         "B's published file survives A's exception cleanup")
        self.assertFalse(b.exists())
        self.assertEqual(a.read_bytes(), b"incoming A", "the replacement is back in place")
        self.assertEqual((self.base / "departed").read_bytes(), b"old A")

    def test_delete_verified_unlink_failure_preserves_the_aside_and_names_it(self):
        # The reviewer's finding (round 7 put the verified file back on an
        # unlink failure): the verified capture is PRESERVED under its
        # recovery name, the error names it, and nothing is deleted.
        victim = self.base / "victim.mkv"
        victim.write_bytes(b"to delete")
        st = victim.stat()
        real_unlink = Path.unlink
        preserved = []

        def refuse_aside_unlink(self, *a, **k):
            if self.name.startswith(fileops.ASIDE_PREFIX):
                raise OSError(errno.EACCES, "fixture: aside not removable")
            return real_unlink(self, *a, **k)

        with patch.object(Path, "unlink", refuse_aside_unlink), \
                self.assertLogs(scanner.log, level="ERROR"):
            with self.assertRaises(OSError) as ctx:
                scanner.delete_verified(victim, st.st_size, st.st_mtime,
                                        scanner.partial_content_hash(victim), preserved=preserved)
        aside = preserved[0]
        self.assertTrue(aside.exists(), "the verified capture is preserved, not deleted")
        self.assertEqual(aside.read_bytes(), b"to delete")
        self.assertIn(str(aside), str(ctx.exception))
        self.assertFalse(victim.exists(), "the original name is free")
        self.assertEqual([p for p in self.base.iterdir()
                          if p.name.startswith(fileops.ASIDE_PREFIX)], [aside])

    def test_stale_auto_reject_records_where_the_preserved_copy_is(self):
        write_config(delete_on_reject=True, arr_blocklist_on_reject=True,
                     quarantine_auto_reject_days=30)
        q_file = self.fx.q / "stale.mkv"
        self.fx.q.mkdir(parents=True, exist_ok=True)
        q_file.write_bytes(b"QUARANTINED" + b"z" * 32)
        st = q_file.stat()
        path = str((self.fx.watch / "stale.mkv").resolve())
        self.fx.db.upsert_file(path, "stale.mkv", st.st_size, st.st_mtime, status="ok",
                               review_state="pending", scan_hash=scanner.partial_content_hash(q_file))
        self.fx.db.set_review_state(path, "quarantined", quarantine_path=str(q_file), source="auto")
        self.fx.db._con.execute("UPDATE files SET state_updated_at = ? WHERE path = ?",
                                ((datetime.now(timezone.utc) - timedelta(days=40)).isoformat(), path))
        self.fx.db._con.commit()
        cfg = config_module.Config()
        row = self.fx.db.get_file(path)
        real_unlink = Path.unlink

        def refuse_aside_unlink(self, *a, **k):
            if self.name.startswith(fileops.ASIDE_PREFIX):
                raise OSError(errno.EACCES, "fixture: aside not removable")
            return real_unlink(self, *a, **k)

        with patch.object(Path, "unlink", refuse_aside_unlink), \
                patch.object(scanner.arr, "reject_in_arr") as arr_call, \
                self.assertLogs(scanner.log, level="ERROR"):
            result = scanner._auto_reject_stale(self.fx.db, cfg, row)
        self.assertEqual(result, "error")
        self.assertFalse(arr_call.called, "no arr flow: nothing was removed")
        aside = [p for p in self.fx.q.iterdir() if p.name.startswith(fileops.ASIDE_PREFIX)]
        self.assertEqual([p.read_bytes() for p in aside], [b"QUARANTINED" + b"z" * 32])
        final = dict(self.fx.db.get_file(path))
        self.assertEqual((final["review_state"], final["media_path"]), ("quarantined", str(aside[0])))
        errs = [e[0] for e in self.fx.db._con.execute(
            "SELECT message FROM errors WHERE path = ?", (path,)).fetchall()]
        self.assertTrue(any(str(aside[0]) in e for e in errs), errs)


class RedundantCopyTests(WebCase):
    """Approve never deletes a source-retained copy; the explicit removal
    re-verifies the media in place with the descriptor held through the
    deletion (round-8 fix 1)."""

    def setUp(self):
        super().setUp()
        self.server_db = self.s.get_db()
        self.fx = ScannerFixture(_BASE, name="retained.mkv", db=self.server_db)
        self.fx.q.mkdir(exist_ok=True)
        self.copy = self.fx.q / "retained.mkv"
        self.copy.write_bytes(self.fx.content)
        self.path = str(self.fx.video.resolve())
        self.fx.db.upsert_file(self.path, "retained.mkv", len(self.fx.content),
                               self.fx.video.stat().st_mtime, status="ok", review_state="pending",
                               scan_hash=scanner.partial_content_hash(self.fx.video))
        self.fx.db.set_review_state(self.path, "quarantined", quarantine_path=str(self.copy),
                                    source="auto", source_retained=True)

    def tearDown(self):
        self.fx.close()
        shutil.rmtree(self.fx.watch, ignore_errors=True)
        shutil.rmtree(self.fx.q, ignore_errors=True)
        super().tearDown()

    def remove_copy(self):
        return self.client.post("/api/sheets/remove-redundant-copy",
                                json={"stem": "retained"}, headers=self.hdr)

    def test_approve_marks_the_copy_redundant_and_keeps_it(self):
        r = self.client.post("/api/sheets/approve", json={"stem": "retained"}, headers=self.hdr)
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        body = r.get_json()
        self.assertEqual(body["approved"], ["retained"])
        self.assertEqual(body["redundant"], [{"stem": "retained", "path": str(self.copy)}])
        self.assertTrue(self.copy.exists(), "approve never deletes a quarantine copy")
        row = dict(self.with_db(lambda db: db.get_file(self.path)))
        self.assertEqual((row["review_state"], row["redundant_copy"], row["quarantine_path"],
                          row["source_retained"], row["application"]),
                         ("approved", str(self.copy), None, 0, "applied"))
        listed = self.client.get("/api/sheets?state=approved", headers=self.hdr).get_json()
        self.assertEqual(listed[0]["redundant_copy"], str(self.copy), "the UI learns the path")

    def test_the_removal_reverifies_the_media_in_place_through_the_deletion(self):
        self.client.post("/api/sheets/approve", json={"stem": "retained"}, headers=self.hdr)
        # The media in place is another version: the copy is kept.
        self.fx.video.write_bytes(b"X" * len(self.fx.content))
        r = self.remove_copy()
        self.assertEqual(r.status_code, 409, r.get_data(as_text=True))
        self.assertTrue(self.copy.exists())
        self.assertEqual(dict(self.with_db(lambda db: db.get_file(self.path)))["redundant_copy"],
                         str(self.copy))
        # Verified in place again: removed through the owned-aside delete.
        self.fx.video.write_bytes(self.fx.content)
        r = self.remove_copy()
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertEqual(r.get_json()["removed"], [{"stem": "retained", "path": str(self.copy)}])
        self.assertFalse(self.copy.exists())
        self.assertTrue(self.fx.video.exists())
        self.assertEqual([p for p in self.fx.q.iterdir()], [], "no aside left behind")
        self.assertIsNone(self.with_db(lambda db: db.get_file(self.path))["redundant_copy"])
        # Nothing left to remove: the record is settled, not an error.
        r = self.remove_copy()
        self.assertEqual(r.status_code, 409)
        self.assertIn("no redundant copy", r.get_json()["failed"][0][1])

    def test_a_replacement_landing_during_the_removal_cancels_the_deletion(self):
        # The descriptor is held through the deletion: the media in place is
        # checked once more right before the copy's unlink (round-8 fix 1:
        # the close-then-delete gap is gone). A replacement landing after
        # the verification cancels the removal — the copy stays.
        self.client.post("/api/sheets/approve", json={"stem": "retained"}, headers=self.hdr)
        real = scanner.captured_is_pinned

        def replace_after_capture(*args):
            result = real(*args)
            self.assertIsNone(result)
            cand = self.fx.watch / "incoming"
            cand.write_bytes(b"X" * len(self.fx.content))
            cand.replace(self.fx.video)
            return result

        with patch.object(scanner, "captured_is_pinned", replace_after_capture):
            r = self.remove_copy()
        self.assertEqual(r.status_code, 409, r.get_data(as_text=True))
        self.assertTrue(self.copy.exists(), "the deletion was cancelled: the copy is kept")
        self.assertEqual(self.copy.read_bytes(), self.fx.content)
        self.assertEqual(self.fx.video.read_bytes(), b"X" * len(self.fx.content))
        self.assertEqual([p for p in self.fx.q.iterdir() if p.name.startswith(fileops.ASIDE_PREFIX)],
                         [], "the verified copy was put back, no aside left")


# ── item 2: intent, application, location; last-minute approvals; *arr ─────
class IntentTests(unittest.TestCase):

    def setUp(self):
        os.environ["BASE_DIR"] = _BASE
        self.db, _ = fresh_db("r8-intent.db")
        self.fx = ScannerFixture(_BASE, db=self.db)
        write_config(zone_quarantine=0.5)

    def tearDown(self):
        self.fx.close()
        shutil.rmtree(self.fx.watch, ignore_errors=True)
        shutil.rmtree(self.fx.q, ignore_errors=True)

    def test_recording_an_operator_decision_persists_a_pending_intent(self):
        p = str(self.fx.video.resolve())
        self.db.set_review_state(p, "approved", source="user", quarantine_path="/q/x.mkv")
        row = dict(self.db.get_file(p))
        self.assertEqual((row["review_state"], row["state_source"], row["application"],
                          row["intent_verb"], row["intent_revision"], row["intent_hash"]),
                         ("approved", "user", "pending", "approved", row["revision"],
                          row["scan_hash"]))
        # Completion is a compare-and-set on exactly that intent: a newer
        # intent recorded meanwhile is never overwritten by an older
        # completion, and the location is reconciled regardless.
        self.db.set_review_state(p, "rejected", source="user")
        newer = dict(self.db.get_file(p))
        self.assertFalse(self.db.finish_intent(p, "approved", row["intent_revision"], "approved",
                                               quarantine_path=None, media_path=p))
        self.assertEqual(dict(self.db.get_file(p))["intent_verb"], "rejected")
        self.db.reconcile_location(p, quarantine_path=None, media_path=p)
        after = dict(self.db.get_file(p))
        self.assertEqual((after["revision"], after["media_path"], after["quarantine_path"]),
                         (newer["revision"], p, None), "a location write moves no revision")
        self.assertTrue(self.db.finish_intent(p, "rejected", newer["intent_revision"], "rejected",
                                              quarantine_path=None, media_path=None))
        done = dict(self.db.get_file(p))
        self.assertEqual((done["review_state"], done["application"], done["media_path"]),
                         ("rejected", "applied", None))
        self.assertTrue(self.db.fail_intent(p, "rejected", newer["intent_revision"], "late") is False,
                        "an applied intent is not re-failed")
        self.db.set_review_state(p, "quarantined", source="user")
        cur = dict(self.db.get_file(p))
        self.assertTrue(self.db.fail_intent(p, "quarantined", cur["intent_revision"], "read-only",
                                            quarantine_path="/q/y.mkv"))
        failed = dict(self.db.get_file(p))
        self.assertEqual((failed["application"], failed["application_reason"],
                          failed["quarantine_path"]), ("failed", "read-only", "/q/y.mkv"))
        # An automatic verdict clears any intent.
        self.db.set_review_state(p, "rejected", source="auto")
        self.assertIsNone(dict(self.db.get_file(p))["intent_verb"])

    def test_declined_completion_reconciles_the_location_and_the_next_delivery_restores(self):
        # The reviewer's probe (round 7: approved/completed with the source
        # absent and the bytes untracked in quarantine), inverted.
        p = str(self.fx.video.resolve())
        self.db.upsert_file(p, self.fx.video.name, len(self.fx.content), self.fx.video.stat().st_mtime,
                            scan_hash=scanner.partial_content_hash(self.fx.video))
        self.db.set_review_state(p, "quarantined", source="user")
        cfg = config_module.Config()
        real = scanner.relocate

        def move_then_approve(*a, **k):
            result = real(*a, **k)
            self.db.set_review_state(p, "approved", source="user")   # recorded during the move
            return result

        with patch.object(scanner, "relocate", side_effect=move_then_approve):
            out = scanner._deliver_recorded_decision(self.db, cfg, "fixture", p)
        self.assertEqual(out["decision"], "approved", "the newer approval was delivered next")
        self.assertTrue(out["ok"] and out["completed"], out)
        row = dict(self.db.get_file(p))
        self.assertEqual((row["review_state"], row["application"]), ("approved", "applied"))
        self.assertIsNone(row["quarantine_path"])
        self.assertTrue(self.fx.video.exists(), "approved row WITH media present")
        self.assertEqual(self.fx.video.read_bytes(), self.fx.content)
        self.assertFalse(self.fx.q.exists() and list(self.fx.q.iterdir()))
        # The intermediate (declined) quarantine completion still recorded
        # WHERE the copy was, so the approval could restore from it.
        errs = [e[0] for e in self.db._con.execute(
            "SELECT message FROM errors WHERE path = ?", (p,)).fetchall()]
        self.assertTrue(any("completion was not recorded" in e and "location was" in e for e in errs), errs)

    def test_the_intent_is_bound_to_its_version_and_revision(self):
        p = str(self.fx.video.resolve())
        self.db.upsert_file(p, self.fx.video.name, len(self.fx.content), self.fx.video.stat().st_mtime,
                            scan_hash="version-A")
        self.db.set_review_state(p, "rejected", source="user")
        row = dict(self.db.get_file(p))
        # The row now describes another version: the intent is stale.
        self.db._con.execute("UPDATE files SET scan_hash = 'version-B' WHERE path = ?", (p,))
        self.db._con.commit()
        cfg = config_module.Config()
        res = scanner.apply_operator_decision(self.db, cfg, p, "rejected",
                                              expected_revision=row["intent_revision"])
        self.assertFalse(res["ok"])
        self.assertIn("another version", res["message"])
        after = dict(self.db.get_file(p))
        self.assertEqual((after["application"], after["review_state"]), ("failed", "rejected"))
        self.assertTrue(self.fx.video.exists(), "nothing was applied to bytes nobody judged")


class RouteIntentTests(WebCase):

    def setUp(self):
        super().setUp()
        self.server_db = self.s.get_db()
        self.fx = ScannerFixture(_BASE, db=self.server_db)

    def tearDown(self):
        self.fx.close()
        shutil.rmtree(self.fx.watch, ignore_errors=True)
        shutil.rmtree(self.fx.q, ignore_errors=True)
        super().tearDown()

    def test_the_route_delivers_the_recorded_intent_never_its_own_stale_verb(self):
        # The reviewer's finding: the routes delivered their own verb plus a
        # freshly re-read revision. Round 8: whatever intent is PENDING on
        # the row — here a quarantine recorded by a second request between
        # the approve's record and its lock — is what gets delivered, and
        # the approve reports the supersession instead of pretending.
        path = str(self.fx.video.resolve())
        real_lock = self.s._decision_lock

        def newer_intent_then_lock(cfg, p):
            self.with_db(lambda db: db.set_review_state(p, "quarantined", source="user"))
            return real_lock(cfg, p)

        with patch.object(self.s, "_decision_lock", newer_intent_then_lock):
            r = self.client.post("/api/sheets/approve", json={"stem": self.fx.video.stem},
                                 headers=self.hdr)
        self.assertEqual(r.status_code, 409, r.get_data(as_text=True))
        body = r.get_json()
        self.assertEqual(body["approved"], [])
        self.assertIn("superseded by a newer quarantined decision", body["failed"][0][1])
        row = dict(self.with_db(lambda db: db.get_file(path)))
        self.assertEqual((row["review_state"], row["application"]), ("quarantined", "applied"))
        self.assertFalse(self.fx.video.exists(), "the PENDING (newer) decision was carried out")
        self.assertTrue(Path(row["quarantine_path"]).exists())
        self.assertEqual(json.loads(row["move_provenance"])["scan_hash"], row["scan_hash"],
                         "a completed, verified move wrote version-bound provenance")

    def test_unapplied_work_is_surfaced_and_the_location_reconciled(self):
        # Every delivery here is overtaken by a newer decision recorded while
        # it ran (the routes record before they take the lock): the bounded
        # delivery loop ends with work carried out but NOT recorded as
        # completed. That is surfaced under ``unapplied`` — never
        # acknowledged as approved — and the row still knows where the
        # media is (the location is reconciled even when the completion
        # CAS declines).
        path = str(self.fx.video.resolve())
        q = self.fx.q / self.fx.video.name
        self.fx.q.mkdir(parents=True, exist_ok=True)
        shutil.copy2(self.fx.video, q)
        self.fx.video.unlink()
        self.with_db(lambda db: db.set_review_state(path, "quarantined", quarantine_path=str(q),
                                                    source="auto"))
        real = scanner.relocate
        newer = []

        def move_then_record_a_newer_decision(*a, **k):
            result = real(*a, **k)
            verb = "rejected" if len(newer) % 2 == 0 else "approved"
            newer.append(verb)
            self.with_db(lambda db: db.set_review_state(path, verb, source="user",
                                                        quarantine_path=str(q)))
            return result

        with patch.object(scanner, "relocate", side_effect=move_then_record_a_newer_decision), \
                patch.object(scanner, "_send_webhook"):
            r = self.client.post("/api/sheets/approve", json={"stem": self.fx.video.stem},
                                 headers=self.hdr)
        self.assertEqual(r.status_code, 409, r.get_data(as_text=True))
        body = r.get_json()
        self.assertGreaterEqual(len(newer), 3, "every delivery was overtaken")
        self.assertEqual(body["approved"], [], "not acknowledged as approved")
        self.assertEqual(body["unapplied"][0][0], self.fx.video.stem)
        self.assertTrue(body["unapplied"][0][1])
        self.assertFalse(body["applied"])
        row = dict(self.with_db(lambda db: db.get_file(path)))
        self.assertEqual(row["application"], "pending", "the newest intent is still pending")
        self.assertTrue(row["intent_verb"] in ("approved", "rejected"))
        # Wherever the media ended up, the row says so.
        media = Path(row["media_path"])
        self.assertTrue(media.exists(), row["media_path"])
        self.assertEqual(media.read_bytes(), self.fx.content)
        if row["quarantine_path"]:
            self.assertEqual(row["quarantine_path"], str(media))
        # A failed application is persisted with its reason and surfaced: a
        # source-retained approval whose media in place is gone fails.
        self.fx.video.unlink()
        (self.fx.q / self.fx.video.name).write_bytes(b"some copy")
        self.with_db(lambda db: db.set_review_state(path, "approved", source="user",
                                                    source_retained=True,
                                                    quarantine_path=str(self.fx.q / self.fx.video.name)))
        r = self.client.post("/api/sheets/approve", json={"stem": self.fx.video.stem},
                             headers=self.hdr)
        self.assertEqual(r.status_code, 409, r.get_data(as_text=True))
        row = dict(self.with_db(lambda db: db.get_file(path)))
        self.assertEqual(row["application"], "failed")
        self.assertTrue(row["application_reason"])
        self.assertEqual(r.get_json()["failed"][0][1], row["application_reason"])
        listed = self.client.get("/api/sheets?state=approved", headers=self.hdr).get_json()
        self.assertEqual(listed[0]["application"], "failed")
        self.assertEqual(listed[0]["application_reason"], row["application_reason"])


class LastMinuteApprovalTests(unittest.TestCase):

    def setUp(self):
        os.environ["BASE_DIR"] = _BASE
        self.db, _ = fresh_db("r8-lastminute.db")

    def tearDown(self):
        self.db.close()

    def _stale_row(self, base):
        src, q = base / "clip.mkv", base / "q.mkv"
        q.write_bytes(b"analyzed fixture")
        st = q.stat()
        p = str(src.resolve())
        self.db.upsert_file(p, "clip.mkv", st.st_size, st.st_mtime,
                            scan_hash=scanner.partial_content_hash(q))
        self.db.set_review_state(p, "quarantined", quarantine_path=str(q), source="auto")
        cfg = SimpleNamespace(BASE_DIR=base, OUTPUT_DIR=base, ARR_BLOCKLIST_ON_REJECT=False,
                              ARR_SEARCH_AFTER_REJECT=False)
        return p, q, cfg

    def test_an_approval_recorded_after_the_capture_and_before_the_unlink_wins(self):
        # The reviewer's probe (round 7: approved row with NO media), inverted.
        base = Path(tempfile.mkdtemp(prefix="safescanarr-r8-last-"))
        self.addCleanup(shutil.rmtree, base, ignore_errors=True)
        p, q, cfg = self._stale_row(base)
        original = scanner.captured_is_pinned

        def approve_after_capture(*args):
            result = original(*args)
            self.assertIsNone(result)                 # the capture verified...
            self.db.set_review_state(p, "approved", quarantine_path=str(q))   # ...then the approval
            return result

        with patch.object(scanner, "captured_is_pinned", approve_after_capture), \
                patch.object(scanner.arr, "reject_in_arr") as arr_call, \
                self.assertLogs(scanner.log, level="INFO"):
            result = scanner._auto_reject_stale(self.db, cfg, self.db.get_file(p))
        self.assertEqual(result, "skipped")
        self.assertFalse(arr_call.called)
        row = dict(self.db.get_file(p))
        self.assertEqual((row["review_state"], row["state_source"], row["application"]),
                         ("approved", "user", "applied"))
        self.assertTrue(Path(p).exists(), "approved row WITH media present")
        self.assertEqual(Path(p).read_bytes(), b"analyzed fixture")
        self.assertFalse(q.exists())
        self.assertEqual([x for x in base.iterdir() if x.name.startswith(fileops.ASIDE_PREFIX)], [])

    def test_an_operator_reject_yields_to_an_approval_recorded_during_its_deletion(self):
        base = Path(tempfile.mkdtemp(prefix="safescanarr-r8-last2-"))
        self.addCleanup(shutil.rmtree, base, ignore_errors=True)
        src = base / "clip.mkv"
        src.write_bytes(b"analyzed fixture")
        p = str(src.resolve())
        st = src.stat()
        self.db.upsert_file(p, "clip.mkv", st.st_size, st.st_mtime,
                            scan_hash=scanner.partial_content_hash(src))
        self.db.set_review_state(p, "rejected", source="user")
        write_config(delete_on_reject=True, arr_blocklist_on_reject=False,
                     arr_search_after_reject=False, quarantine_dir=str(base / "q"))
        cfg = config_module.Config()
        original = scanner.captured_is_pinned

        def approve_after_capture(*args):
            result = original(*args)
            self.db.set_review_state(p, "approved", source="user")   # another request, mid-delete
            return result

        with patch.object(scanner, "captured_is_pinned", approve_after_capture), \
                patch.object(scanner.arr, "reject_in_arr") as arr_call, \
                self.assertLogs(scanner.log, level="INFO"):
            res = scanner._deliver_recorded_decision(self.db, cfg, "fixture", p)
        self.assertEqual(res["decision"], "approved", "the approval was delivered next")
        self.assertTrue(res["ok"] and res["completed"], res)
        self.assertFalse(arr_call.called, "no destructive arr call")
        self.assertTrue(src.exists() and src.read_bytes() == b"analyzed fixture")
        self.assertEqual(dict(self.db.get_file(p))["review_state"], "approved")


class ArrProvenanceTests(unittest.TestCase):

    PROV = {"moved_at": "2025-01-01T00:00:00+00:00", "scan_hash": "h42", "size": 42,
            "destination": "/q/clip.mkv", "deleted": False}
    FILES = [{"id": 12, "path": "/media/new/clip.mkv", "size": 42}]
    IMPORT = [{"id": 33, "eventType": 3, "downloadId": "d1", "date": "2024-01-01T00:00:00Z",
               "data": {"fileId": "12", "importedPath": "/media/new/clip.mkv"}}]

    def _run(self, service="sonarr", files=None, history=None, status=200, **kw):
        methods = []

        def request(base, url, key, method="GET", **k):
            methods.append((method, url))
            if url in ("/api/v3/series", "/api/v3/movie"):
                return 200, [{"id": 1, "path": "/media"}], None
            if "file?" in url:
                return 200, self.FILES if files is None else files, None
            if "history/" in url and "eventType=3" in url:
                return status, history, None
            if "history?downloadId" in url:
                return 200, {"records": [{"id": 77, "eventType": 1, "downloadId": "d1",
                                          "sourceTitle": "t", "date": "2023-12-31T00:00:00Z"}]}, None
            if "history/failed" in url or url == "/api/v3/command":
                return 200, {}, None
            if "blocklist" in url:
                return 200, {"records": [{"id": 5, "sourceTitle": "t"}]}, None
            if "config/downloadclient" in url:
                return 200, {"autoRedownloadFailed": False}, None
            return 200, [], None

        cfg = SimpleNamespace(ARR_BLOCKLIST_ON_REJECT=True, ARR_SEARCH_AFTER_REJECT=False)
        with patch.object(arr, "_request", request):
            report = arr._reject_in_service(service, "http://fixture.invalid", "fixture",
                                            "/media/new/clip.mkv", cfg,
                                            delete_file_in_arr=True, expected_size=42, **kw)
        return report, any(m == "DELETE" for m, _ in methods)

    def test_unavailable_none_or_malformed_history_withholds_and_never_crashes(self):
        # The reviewer's probe (round 7 raised TypeError on a 503), inverted.
        for history, status in ((None, 503), (None, 200), ("garbage", 200), ({"records": None}, 200),
                                ({"records": ["not an object"]}, 200), ([1, 2], 200)):
            with self.subTest(history=history, status=status):
                report, deleted = self._run(history=history, status=status, provenance=self.PROV)
                self.assertFalse(deleted, (history, report))
                self.assertFalse(report["file_deleted_in_arr"])
                self.assertFalse(report["blocklisted"])
                self.assertTrue(report["reason"], report)
        for service, key in (("sonarr", "episodeFileId"), ("radarr", "movieFileId")):
            with self.subTest(service=service):
                rec = {"id": 33, "eventType": 3, "downloadId": "d1", "date": "2024-01-01T00:00:00Z",
                       key: 99, "data": {key: "99", "importedPath": "/media/new/clip.mkv"}}
                report, deleted = self._run(service, history={"records": [rec]}, provenance=self.PROV)
                self.assertFalse(deleted, "a conflicting service-specific id withholds everything")
                self.assertIn(f"names {key} 99", report["reason"])

    def test_delete_needs_provenance_and_a_known_matching_size(self):
        base = {"history": {"records": self.IMPORT}}
        report, deleted = self._run(provenance=self.PROV, **base)
        self.assertTrue(deleted and report["file_deleted_in_arr"], report)
        for prov in (None, {}, dict(self.PROV, size=43), dict(self.PROV, scan_hash=""),
                     dict(self.PROV, size=True), dict(self.PROV, moved_at=""),
                     dict(self.PROV, destination=7)):
            with self.subTest(prov=prov):
                report, deleted = self._run(provenance=prov, **base)
                self.assertFalse(deleted, report)
                self.assertTrue(report["delete_withheld"], report)
                # The metadata-only flow is the acceptable fallback.
                self.assertTrue(report["blocklisted"], report)
        report, deleted = self._run(provenance=self.PROV, history={"records": self.IMPORT},
                                    files=[{"id": 12, "path": "/media/new/clip.mkv"}])
        self.assertFalse(deleted, "an arr record without a known size is indeterminate")
        self.assertTrue("not known" in (report.get("delete_withheld") or "")
                        or "does not match the analyzed size" in (report.get("reason") or ""), report)

    def test_provenance_is_written_only_by_a_completed_verified_move(self):
        fx = ScannerFixture(_BASE, "prov.mkv", db=fresh_db("r8-prov.db")[0])
        self.addCleanup(fx.close)
        self.addCleanup(shutil.rmtree, fx.watch, ignore_errors=True)
        self.addCleanup(shutil.rmtree, fx.q, ignore_errors=True)
        with fx.stubs()[0], fx.stubs()[1], fx.stubs()[2]:
            self.assertEqual(scanner.process_one(fx.video, fx.db, "scan", force=True), "processed")
        row = fx.row()
        prov = Database.move_provenance(row)
        self.assertEqual((prov["scan_hash"], prov["size"], prov["destination"]),
                         (row["scan_hash"], len(fx.content), row["quarantine_path"]))
        self.assertEqual(row["media_path"], row["quarantine_path"])
        self.assertTrue(scanner._provenance_covers(Database.move_provenance(row), row["size"],
                                                   row["scan_hash"], Path(row["quarantine_path"])))
        # A copy-only (source-retained) move wrote none: never proof.
        retained = dict(row, source_retained=1, move_provenance=None)
        self.assertFalse(scanner._provenance_covers(Database.move_provenance(retained), 1, "h", Path("/q")))
        self.assertIsNone(Database.move_provenance({"path": "x", "move_provenance": "{bad json"}))
        self.assertIsNone(Database.move_provenance({"path": "x", "move_provenance":
                                                    json.dumps({"moved_at": "t", "scan_hash": "h",
                                                                "size": True})}))

    def test_an_operator_quarantine_of_a_replacement_writes_no_provenance(self):
        # The record claims only what was verified: a replacement that sat at
        # the path when the operator's quarantine moved it is moved (round-7
        # behaviour, reversible) but is not the row's analyzed version — no
        # proof is written for it.
        fx = ScannerFixture(_BASE, name="repl.mkv", db=fresh_db("r8-repl.db")[0])
        self.addCleanup(fx.close)
        self.addCleanup(shutil.rmtree, fx.watch, ignore_errors=True)
        self.addCleanup(shutil.rmtree, fx.q, ignore_errors=True)
        write_config(delete_on_reject=False, arr_blocklist_on_reject=False, arr_search_after_reject=False)
        path = str(fx.video.resolve())
        fx.video.write_bytes(b"REPLACEMENT BYTES")     # not the analyzed version
        fx.db.set_review_state(path, "quarantined", source="user")
        res = scanner._deliver_recorded_decision(fx.db, config_module.Config(), "t", path)
        self.assertTrue(res["ok"] and res["completed"], res)
        row = dict(fx.db.get_file(path))
        self.assertEqual(Path(row["quarantine_path"]).read_bytes(), b"REPLACEMENT BYTES")
        self.assertIsNone(row["move_provenance"], "no proof for bytes nobody analyzed")
        self.assertFalse(fx.video.exists())
        # The analyzed version itself: moved and proven.
        fx.video.write_bytes(fx.content)
        fx.db.upsert_file(path, "repl.mkv", len(fx.content), fx.video.stat().st_mtime,
                          scan_hash=scanner.partial_content_hash(fx.video))
        fx.db.set_review_state(path, "quarantined", source="user")
        res = scanner._deliver_recorded_decision(fx.db, config_module.Config(), "t", path)
        row = dict(fx.db.get_file(path))
        prov = Database.move_provenance(row)
        self.assertEqual((prov["scan_hash"], prov["size"]), (row["scan_hash"], len(fx.content)))

    def test_a_decision_delivered_on_the_scans_own_move_carries_that_moves_fingerprint(self):
        # A reject queued while a scan moved the file is delivered on the
        # scan's own verified move: the provenance persisted is bound to the
        # bytes the scan moved — not to the row's older description (which
        # was never updated because the scan's result was discarded).
        fx = ScannerFixture(_BASE, name="during.mkv", db=fresh_db("r8-during.db")[0])
        self.addCleanup(fx.close)
        self.addCleanup(shutil.rmtree, fx.watch, ignore_errors=True)
        self.addCleanup(shutil.rmtree, fx.q, ignore_errors=True)
        write_config(delete_on_reject=False, arr_blocklist_on_reject=False, arr_search_after_reject=False)
        path = str(fx.video.resolve())

        def analyse(*args):
            fx.db.set_review_state(path, "rejected", source="user")   # recorded during the analysis
            return dict(max_conf=0.7, labels=[])

        stubs = fx.stubs(analysis=analyse)
        with stubs[0], stubs[1], stubs[2]:
            status = scanner.process_one(fx.video, fx.db, "fixture", force=True)
        self.assertEqual(status, "skipped")
        row = dict(fx.db.get_file(path))
        self.assertEqual((row["review_state"], row["application"]), ("rejected", "applied"))
        prov = Database.move_provenance(row)
        self.assertEqual((prov["scan_hash"], prov["size"], prov["destination"]),
                         (scanner.partial_content_hash(Path(row["quarantine_path"])),
                          len(fx.content), row["quarantine_path"]))
        self.assertTrue(scanner._provenance_covers(prov, prov["size"], prov["scan_hash"],
                                                   Path(row["quarantine_path"])))

    def test_a_source_retained_copy_never_authorizes_a_destructive_arr_call(self):
        # The reviewer's probe (round 7: the original stayed in place and the
        # fake arr was authorized for a destructive call), inverted.
        base = Path(tempfile.mkdtemp(prefix="safescanarr-r8-retained-"))
        self.addCleanup(shutil.rmtree, base, ignore_errors=True)
        src, q = base / "clip.mkv", base / "q.mkv"
        src.write_bytes(b"analyzed fixture")
        q.write_bytes(src.read_bytes())
        db = Database(str(base / "x.db"))
        self.addCleanup(db.close)
        db.upsert_file(str(src), src.name, q.stat().st_size, q.stat().st_mtime,
                       scan_hash=scanner.partial_content_hash(q))
        db.set_review_state(str(src), "quarantined", source="auto", quarantine_path=str(q),
                            source_retained=True)
        cfg = SimpleNamespace(BASE_DIR=base, OUTPUT_DIR=base, ARR_BLOCKLIST_ON_REJECT=True,
                              ARR_SEARCH_AFTER_REJECT=False)
        with patch.object(scanner.arr, "reject_in_arr", return_value=[]) as a:
            result = scanner._auto_reject_stale(db, cfg, db.get_file(str(src)))
        self.assertEqual(result, "skipped")
        self.assertFalse(a.called)
        self.assertTrue(q.exists() and src.exists(), "nothing removed")
        # A reject decision acting on a source-retained COPY: the copy is
        # the analyzed bytes and goes, the original stays — and the arr flow
        # gets no provenance (a copy removed from quarantine proves nothing
        # about the library file): the arr DELETE is withheld inside arr.
        db.set_review_state(str(src), "rejected", source="user", quarantine_path=str(q),
                            source_retained=True)
        write_config(delete_on_reject=True, arr_blocklist_on_reject=True, arr_search_after_reject=False,
                     quarantine_dir=str(base / "qdir"))
        with patch.object(scanner.arr, "reject_in_arr", return_value=[]) as a, \
                patch.object(scanner, "_send_webhook"), \
                self.assertLogs(scanner.log, level="WARNING"):
            res = scanner._deliver_recorded_decision(db, config_module.Config(), "t", str(src))
        self.assertTrue(res["ok"], res)
        self.assertFalse(q.exists(), "the verified copy was removed by the reject")
        self.assertTrue(src.exists(), "the source-retained original is untouched")
        self.assertTrue(a.called, "the metadata-only flow is issued")
        self.assertIsNone(a.call_args.kwargs["provenance"],
                          "no proven move: the arr DELETE is withheld inside arr.reject_in_arr")


# ── item 3: mount evidence from a present media descriptor ───────────────
class PresentDescriptorEvidenceTests(unittest.TestCase):

    def setUp(self):
        self.base = Path(os.path.realpath(tempfile.mkdtemp(prefix="safescanarr-r8-mnt-")))
        self.root = self.base / "library"
        self.nested = self.root / "nested"
        self.nested.mkdir(parents=True)
        (self.root / Database.ROOT_SENTINEL).touch()
        self.db, _ = fresh_db("r8-mount.db")
        self.src = self.nested / "clip.mkv"
        self.src.write_bytes(b"fixture")
        st = self.src.stat()
        self.fp = (st.st_size, st.st_mtime)
        self.path = str(self.src)
        write_config(watch_folders=[str(self.root)], scan_schedule_enabled=False)
        self.parent = [("/", "0:10", 10), (str(self.root), "0:11", 11)]

    def tearDown(self):
        self.db.close()
        shutil.rmtree(self.base, ignore_errors=True)

    def test_scan_evidence_never_comes_from_the_ancestor_of_a_vanished_path(self):
        # The reviewer's probe (round 7: the parent mount replaced the nested
        # last-good evidence at the scan-result upsert, and the purge then
        # removed the record), inverted.
        with fake_mounts(self.parent + [(str(self.nested), "0:11", 12)]):
            self.db.upsert_file(self.path, "clip.mkv", *self.fp, status="ok", review_state="approved")
        nested_ev = self.db.get_file(self.path)["missing_mount"]
        self.assertEqual(json.loads(nested_ev), ["0:11", str(self.nested), 12])
        # The nested mount goes away BEFORE the scan result is committed
        # (and before any later sweep): the ancestor must not stand in.
        self.nested.rename(self.base / "offline")
        with fake_mounts(self.parent):
            self.db.upsert_file(self.path, "clip.mkv", *self.fp, status="ok", review_state="approved")
            self.assertEqual(self.db.get_file(self.path)["missing_mount"], nested_ev,
                             "last-good evidence carried, never replaced by the ancestor")
            for _ in range(5):
                self.db.mark_missing_files([str(self.root)], "2025-01-01T00:00:00+00:00")
            row = self.db.get_file(self.path)
            self.assertEqual(row["status"], "missing")
            self.assertEqual(json.loads(row["missing_mount"])[2], 12)
            self.db._con.execute("UPDATE files SET missing_since = '2025-01-01T00:00:00+00:00'")
            self.db._con.commit()
            result = self.db.purge_missing_files([str(self.root)],
                                                 now_iso="2025-01-10T00:00:00+00:00")
        self.assertEqual(result["removed"], [], result)
        self.assertTrue(any("nested mount" in r for _, r in result["refused"]), result["refused"])
        self.assertIsNotNone(self.db.get_file(self.path))
        self.assertTrue((self.base / "offline" / "clip.mkv").exists())

    def test_the_scan_takes_evidence_from_its_pinned_descriptor(self):
        # The descriptor the scan pinned is the one asked — not a fresh
        # lookup of the path (which a vanished name would answer differently,
        # through the ancestor fallback).
        fd = os.open(self.path, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        seen = []
        with fake_mounts(self.parent + [(str(self.nested), "0:11", 12)]):
            real = Database._fd_mount_id        # the fake: the real one reads /proc

            def spy(f):
                seen.append(f)
                return real(f)

            with patch.object(Database, "_fd_mount_id", staticmethod(spy)), \
                    patch.object(Database, "_object_mount_id",
                                 staticmethod(lambda p: self.fail("ancestor lookup used as evidence"))):
                identity = Database._present_identity(self.path, fd)
        self.assertEqual(seen, [fd])
        self.assertEqual(identity, ["0:11", str(self.nested), 12])

    def test_an_indeterminate_open_carries_last_good_evidence(self):
        with fake_mounts(self.parent + [(str(self.nested), "0:11", 12)]):
            self.db.upsert_file(self.path, "clip.mkv", *self.fp, status="ok", review_state="approved")
            ev = self.db.get_file(self.path)["missing_mount"]
            real_open = os.open

            def eacces(path, *a, **k):
                if os.fspath(path) == self.path:
                    raise OSError(errno.EACCES, "fixture: unreadable")
                return real_open(path, *a, **k)

            with patch.object(database_module.os, "open", eacces):
                swept = self.db.mark_missing_files([str(self.root)], "2025-01-01T00:00:00+00:00")
                self.db.upsert_file(self.path, "clip.mkv", *self.fp, status="ok", review_state="approved")
        self.assertEqual((swept["missing"], swept["errors"]), (0, 1), "indeterminate: never labelled")
        self.assertEqual(self.db.get_file(self.path)["missing_mount"], ev)
        # A directory where the media was is not the media object either.
        self.src.unlink()
        self.src.mkdir()
        with fake_mounts(self.parent + [(str(self.nested), "0:11", 12)]):
            swept = self.db.mark_missing_files([str(self.root)], "2025-01-01T00:00:00+00:00")
            self.assertIsNone(Database._present_identity(self.path))
        self.assertEqual(swept["errors"], 1)
        self.assertEqual(self.db.get_file(self.path)["missing_mount"], ev)


# ── item 5: launched vs active scan ───────────────────────────────────────
class ActiveScanRegistrationTests(WebCase):

    def test_a_new_launch_marker_never_revives_the_scan_a_stop_just_stopped(self):
        # The reviewer's probe (round 7: the spawn marker reported running
        # and defeated the preceding Stop), inverted.
        db = self.with_db(lambda d: d)
        token = db.register_scan_active(71)
        with patch.object(self.s, "_pid_is_scanner", return_value=True):
            self.assertEqual(self.client.post("/api/scan/stop", headers=self.hdr).json["status"],
                             "stopping")
            self.assertTrue(scanner._stop_requested(db, token), "the active scan stops")
            with patch("poller.spawn_scanner") as spawn:
                spawn.return_value = SimpleNamespace(pid=72, poll=lambda: 0)
                r = self.client.post("/api/scan", headers=self.hdr)
            self.assertEqual(r.json["status"], "spawned")
            self.assertEqual(db.get_scan_pid(), 72, "a LAUNCH marker was written")
            self.assertFalse(self.client.get("/api/scan/status").json["running"],
                             "a marker is not an active scan")
        self.assertTrue(scanner._stop_requested(db, token), "the older scan still stops")
        # The launched child really starts and registers itself: now running.
        with patch.object(self.s, "_pid_is_scanner", return_value=True):
            self.with_db(lambda d: d.register_scan_active(72))
            self.assertTrue(self.client.get("/api/scan/status").json["running"])
            # A launch while an active scan runs is refused as already running.
            with patch("poller.spawn_scanner") as spawn:
                r = self.client.post("/api/scan", headers=self.hdr)
            self.assertEqual(r.json["status"], "already_running")
            self.assertFalse(spawn.called)
        # The scan exits: only its own token clears its registration.
        self.assertFalse(self.with_db(lambda d: d.clear_scan_active(token)))
        self.assertTrue(self.with_db(lambda d: d.clear_scan_active(
            self.with_db(lambda d: d.scan_active()[1]))))
        self.assertIsNone(self.with_db(lambda d: d.scan_active()))

    def test_a_read_during_a_restore_never_reports_an_unverified_marker_as_running(self):
        self.with_db(lambda d: d.set_scan_pid(99999))            # a stale launch marker
        self.with_db(lambda d: d.register_scan_active(99999))    # a stale registration
        with fileops.admission_exclusive(_BASE, 0) as excl:
            self.assertTrue(excl)
            r = self.client.get("/api/scan/status")
        self.assertEqual(r.json, {"running": False})
        self.assertIsNotNone(self.with_db(lambda d: d.scan_active()), "not cleared during the restore")
        self.assertEqual(self.client.get("/api/scan/status").json, {"running": False})
        self.assertIsNone(self.with_db(lambda d: d.scan_active()), "cleared once admitted")
        self.assertEqual(self.with_db(lambda d: d.get_scan_pid()), 99999,
                         "the launch marker is not status's to clear")


# ── item 6: incarnation in the purge DELETE predicate ─────────────────────
class IncarnationDeletePredicateTests(WebCase):

    def setUp(self):
        super().setUp()
        self.base = Path(os.path.realpath(tempfile.mkdtemp(prefix="safescanarr-r8-purge-")))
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
        backdate = (datetime.now(timezone.utc) - timedelta(days=8)).isoformat()
        self.with_db(lambda db: db._con.execute(
            "UPDATE files SET missing_since = ? WHERE path = ?", (backdate, self.path)))
        self.with_db(lambda db: db._con.commit())
        return dict(self.with_db(lambda db: db.get_file(self.path)))

    def test_a_replacement_inserted_before_the_lock_is_not_deleted_on_the_old_selection(self):
        # The ordering the parent asked for: old row selected → replacement
        # inserted at the same path AND revision before the lock → the purge
        # must not delete the replacement.
        old = self.make_missing(b"first")
        selected = self.with_db(lambda db: db.list_missing_files())[0]
        self.assertEqual((selected["revision"], selected["incarnation"]),
                         (old["revision"], old["incarnation"]))
        real_lock = database_module.scan_lock
        replaced = {}

        def replace_then_lock(base, name, *a, **k):
            if not replaced:
                with self.s.db_lease() as db:
                    db._con.execute("DELETE FROM files WHERE path = ?", (self.path,))
                    db._con.execute(
                        "INSERT INTO files (path, name, size, mtime, status, review_state, flagged, "
                        "source_retained, updated_at, missing_since, missing_mount, revision, "
                        "incarnation) VALUES (?, 'same.mkv', 9, 2.0, 'missing', 'approved', 0, 0, "
                        "'now', ?, ?, ?, 'fresh-identity')",
                        (self.path, old["missing_since"], old["missing_mount"], old["revision"]))
                    db._con.commit()
                replaced["row"] = dict(self.with_db(lambda db: db.get_file(self.path)))
            return real_lock(base, name, *a, **k)

        with patch.object(database_module, "scan_lock", replace_then_lock):
            result = self.with_db(lambda db: db.purge_missing_files(
                [str(self.base)],
                confirmed={self.path: (old["revision"], old["incarnation"])}))
        self.assertEqual(result["removed"], [], result)
        self.assertEqual(dict(result["refused"])[self.path], "row changed during cleanup")
        survivor = dict(self.with_db(lambda db: db.get_file(self.path)))
        self.assertEqual(survivor["incarnation"], "fresh-identity",
                         "the replacement at the same path/revision survives")
        # Without the interposition the selected row is purged as before.
        confirmed = {self.path: (survivor["revision"], survivor["incarnation"])}
        result = self.with_db(lambda db: db.purge_missing_files(
            [str(self.base)], confirmed=confirmed))
        self.assertEqual(len(result["removed"]), 1, result)
        self.assertIsNone(self.with_db(lambda db: db.get_file(self.path)))


if __name__ == "__main__":
    unittest.main()
