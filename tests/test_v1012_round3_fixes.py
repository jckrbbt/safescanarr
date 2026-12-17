"""tests/test_v1012_round3_fixes.py — v1.0.12 round 3 (fixes 5-8 + rename carry).

  fix 5   supervision: group kill before reap / no bare killpg after a reap,
          nonblocking reaping with a bounded separate wait, stale jobs keep
          their slot while the child lives, lock storage failure ≠ contention
          (exit 7, per-item backoff, restore 503 with errno), shutdown stops
          admission then every tracked child + the sweep thread, signals
          deferred across spawn+register, dedicated dispatch thread, tick
          budget, serialized sweep passes, naive poller_pause_until ignored
  fix 6   truthful summaries (committed values), db_open_failed/config_error
          outcomes, per-service due clocks, handle retired+reopened between
          services, completion helpers roll back, restore drops root identity
  fix 7   R10 migration in one BEGIN IMMEDIATE (injected failure at each
          step), R11 scheduler: failed launch keeps the slot, 8-slot history
  fix 8   (UI) see tests/js/missing_list_vm_test.mjs
  carry   an 'ok' row with a user verdict and a fresh ENOENT path is carried
"""

import contextlib
import errno
import fcntl
import io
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
_BASE = tempfile.mkdtemp(prefix="safescanarr-v1012-r3-")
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
import poller
import scanner

WATCH = "/tv"
TV = "/tv/ep{:03d}.mkv"


def write_config(**kw):
    config_lock.mutate(lambda v: v.update(kw) or v)


def item(path, hid=1, reason="imported", source="sonarr"):
    return {"path": path, "source": source, "reason": reason, "history_id": hid}


def queue_rows(db):
    return {r["path"]: dict(r) for r in db.list_ready_scans(1000, "9999-01-01T00:00:00+00:00")}


def rec(rid, path=None, key="importedPath", event_type=3):
    data = {key: path} if path is not None else {}
    return {"id": rid, "eventType": event_type, "date": "2026-12-16T00:00:00Z", "data": data}


def fresh_db(name="r3.db"):
    path = os.path.join(_BASE, name)
    for suffix in ("", "-wal", "-shm", "-journal"):
        try:
            os.unlink(path + suffix)
        except FileNotFoundError:
            pass
    return Database(path), path


class FakeProc:
    def __init__(self, rc, pid):
        self._rc, self.pid, self.killed, self.waits = rc, pid, False, []

    def poll(self):
        return self._rc

    def kill(self):
        self.killed = True
        self._rc = -9

    def wait(self, timeout=None):
        self.waits.append(timeout)
        return self._rc


class _Clock:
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


def _proc_state(pid):
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
    except OSError:
        return "gone"


def _wait_gone(pid, seconds=3.0):
    deadline = time.time() + seconds
    st = _proc_state(pid)
    while time.time() < deadline and st in ("S", "R"):
        time.sleep(0.02)
        st = _proc_state(pid)
    return st


# ── fix 5: supervision ───────────────────────────────────────────────
class SupervisionTests(unittest.TestCase):

    def setUp(self):
        os.environ["BASE_DIR"] = _BASE
        poller._running.clear()
        poller._others.clear()
        poller.open_admission()
        self.db, self.db_path = fresh_db()
        self.cfg = SimpleNamespace(MAX_CONCURRENT_SCANS=2, VCSI_TIMEOUT_SECONDS=300,
                                   LOG_FILE=os.path.join(_BASE, "dispatch.log"),
                                   WATCH_FOLDERS=[WATCH], DB_FILE=self.db_path,
                                   BASE_DIR=_BASE)
        self.clock = _Clock()
        self.popens = []

    def tearDown(self):
        for job in list(poller._running.values()) + list(poller._others):
            if isinstance(job.proc, subprocess.Popen) and job.proc.poll() is None:
                job.kill_group()
                job.proc.wait(timeout=5)
            job.close()
        poller._running.clear()
        poller._others.clear()
        self.db.close()

    def popen(self, cmd, **kw):
        p = FakeProc(None, pid=1000 + len(self.popens))
        self.popens.append(p)
        return p

    def dispatch(self, db=None, cfg=None, **kw):
        with patch.object(poller.subprocess, "Popen", self.popen):
            poller.dispatch_queue(db or self.db, cfg or self.cfg, **kw)

    def enqueue(self, *paths):
        self.db.enqueue_scans_and_advance([item(p) for p in paths], {"sonarr_last_id": "1"})

    # (i) group first, leader unreaped
    def test_timeout_kills_the_group_while_the_leader_is_still_unreaped(self):
        helper_dir = tempfile.mkdtemp(prefix="safescanarr-r3-grp-")
        helper = os.path.join(helper_dir, "fake_scanner.py")
        pidfile = os.path.join(helper_dir, "pid.txt")
        Path(helper).write_text(
            "import subprocess, sys, time\n"
            "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
            f"open({pidfile!r}, 'w').write(str(p.pid))\n"
            "time.sleep(60)\n")
        self.enqueue("/tv/a.mkv")
        seen = {}
        real_killpg = os.killpg
        real_send = poller.signal.pidfd_send_signal

        def leader_alive(pgid) -> bool:
            return pgid is not None and os.path.exists(f"/proc/{pgid}")

        # The group signal goes through the pidfd (round-4 fix 4) or, where
        # that is unavailable, through os.killpg: record the FIRST group
        # signal of either path and whether the leader was still alive then.
        def recording_killpg(pgid, sig):
            seen.setdefault("group", []).append(leader_alive(pgid))
            return real_killpg(pgid, sig)

        def recording_send(fd, sig, info, flags):
            try:                                   # /proc/self/fd/N is anon_inode:[pidfd]
                with open(f"/proc/self/fdinfo/{fd}") as fh:
                    target = int(next(l for l in fh if l.startswith("Pid:")).split()[1])
            except (OSError, ValueError, IndexError, StopIteration):
                target = None
            seen.setdefault("group", []).append(leader_alive(target))
            return real_send(fd, sig, info, flags)

        try:
            with patch.object(poller, "SCANNER", helper), \
                 patch.object(poller, "scan_timeout_seconds", return_value=0), \
                 patch.object(poller.os, "killpg", recording_killpg), \
                 patch.object(poller.signal, "pidfd_send_signal", recording_send):
                poller.dispatch_queue(self.db, self.cfg)         # start
                job = poller._running["/tv/a.mkv"]
                pidfd = job.pidfd
                for _ in range(250):
                    if os.path.exists(pidfile) and os.path.getsize(pidfile):
                        break
                    time.sleep(0.02)
                grandchild = int(Path(pidfile).read_text())
                time.sleep(0.05)
                poller.dispatch_queue(self.db, self.cfg)         # timeout
            self.assertIsNotNone(pidfd, "a pidfd is opened at spawn on 3.11+")
            self.assertIsNone(job.pidfd, "and released once the job is dropped")
            self.assertTrue(seen["group"] and seen["group"][0],
                            "the first group signal ran while the leader was unreaped")
            self.assertEqual(job.proc.returncode, -signal.SIGKILL)
            self.assertEqual(_proc_state(job.proc.pid), "gone", "leader reaped afterwards")
            self.assertNotIn(_wait_gone(grandchild), ("S", "R"))
            self.assertEqual(queue_rows(self.db)["/tv/a.mkv"]["last_rc"], -9)
        finally:
            poller.shutdown_dispatcher(stop_sweep=False)
            poller.open_admission()
            shutil.rmtree(helper_dir, ignore_errors=True)

    def test_group_signals_go_through_the_pidfd_and_a_numeric_pgid_only_before_a_reap(self):
        # Round-4 fix 4: the group is signalled THROUGH the pidfd with
        # PIDFD_SIGNAL_PROCESS_GROUP where the kernel has it — safe before
        # AND after a reap (the kernel resolves the group from the pinned
        # struct pid). Without that, the numeric pgid is used only while the
        # leader is unreaped; after a reap nothing is signalled — a pidfd
        # alone does not pin the pid NUMBER (kernel/pid.c: the IDR entry
        # goes away with the last task link, not with the fd).
        real = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"],
                                start_new_session=True)
        killpg_calls, pidfd_calls = [], []
        real_send = poller.signal.pidfd_send_signal
        try:
            def send(fd, sig, info, flags):
                pidfd_calls.append((sig, flags))
                return real_send(fd, sig, info, flags)

            with patch.object(poller.os, "killpg", lambda pgid, sig: killpg_calls.append(pgid)), \
                 patch.object(poller.signal, "pidfd_send_signal", send), \
                 patch.object(poller, "_pidfd_group_supported", None):
                job = poller._Job(real, "/tv/x.mkv", 0.0, 1, 1, self.db, pidfd=None)
                job.kill_group()
                self.assertEqual((killpg_calls, pidfd_calls), ([real.pid], []),
                                 "no pidfd, unreaped: the numeric pgid is safe")
                killpg_calls.clear()
                job.reaped = True
                job.kill_group()
                self.assertEqual((killpg_calls, pidfd_calls), ([], []),
                                 "reaped + no pidfd: nothing is signalled")
                job.pidfd = os.pidfd_open(real.pid)
                job.kill_group()
                self.assertEqual(killpg_calls, [], "reaped with a pidfd: never a numeric pgid")
                self.assertEqual(pidfd_calls, [(signal.SIGKILL, poller._PIDFD_SIGNAL_PROCESS_GROUP)],
                                 "the group is signalled through the pidfd")
                # Before a reap the pidfd is the preferred path as well.
                pidfd_calls.clear()
                job.reaped = False
                job.kill_group()
                self.assertEqual((killpg_calls, pidfd_calls),
                                 ([], [(signal.SIGKILL, poller._PIDFD_SIGNAL_PROCESS_GROUP)]))
                self.assertTrue(poller._pidfd_group_supported)
                # A kernel without the flag (EINVAL): pre-reap numeric pgid
                # only, and nothing at all after a reap.
                job.reaped = False
                killpg_calls.clear()
            with patch.object(poller.signal, "pidfd_send_signal",
                              side_effect=OSError(errno.EINVAL, "unknown flag")), \
                 patch.object(poller.os, "killpg", lambda pgid, sig: killpg_calls.append(pgid)), \
                 self.assertLogs(poller.log, level="INFO") as ctx, \
                 patch.object(poller, "_pidfd_group_supported", None):
                job.kill_group()
                self.assertEqual(killpg_calls, [real.pid], "unsupported flag: numeric pgid while unreaped")
                self.assertFalse(poller._pidfd_group_supported)
                self.assertTrue(any("pidfd group signalling unavailable" in m for m in ctx.output))
                killpg_calls.clear()
                job.reaped = True
                job.kill_group()
                self.assertEqual(killpg_calls, [], "unsupported flag + reaped: nothing is signalled")
        finally:
            poller._pidfd_group_supported = None
            try:
                job.close()
            except UnboundLocalError:
                pass
            real.kill()
            real.wait(timeout=5)

    # (ii) nonblocking reaping
    def test_dispatch_never_blocks_in_wait_and_bounds_the_separate_reap_step(self):
        self.enqueue("/tv/a.mkv")
        with self.clock.patches[0], self.clock.patches[1]:
            self.dispatch()                                    # start
            self.dispatch()                                    # running: no wait at all
            self.assertEqual(self.popens[0].waits, [], "poll() only while the child runs")
            self.clock.advance(poller.scan_timeout_seconds(self.cfg) + 1)
            self.dispatch()                                    # timeout
        self.assertEqual(len(self.popens[0].waits), 1, "one bounded wait for a killed child")
        self.assertGreater(self.popens[0].waits[0], 0)
        self.assertLessEqual(self.popens[0].waits[0], poller.REAP_WAIT_SECONDS)
        self.assertNotIn("/tv/a.mkv", poller._running)
        self.assertEqual(queue_rows(self.db)["/tv/a.mkv"]["last_rc"], -9)

    def test_d_state_child_keeps_its_slot_across_ticks_without_blocking_longer_than_the_budget(self):
        self.enqueue("/tv/a.mkv", "/tv/b.mkv")
        self.cfg = SimpleNamespace(**{**vars(self.cfg), "MAX_CONCURRENT_SCANS": 1})
        stuck = SimpleNamespace(pid=4321, killed=False)
        stuck.wait = lambda timeout=None: None                # D state: never exits
        stuck.poll = lambda: None
        stuck.kill = lambda: setattr(stuck, "killed", True)
        with self.clock.patches[0], self.clock.patches[1], \
             patch.object(poller, "REAP_WAIT_SECONDS", 0.2), \
             patch.object(poller.subprocess, "Popen", lambda *a, **k: stuck):
            poller.dispatch_queue(self.db, self.cfg)
            self.clock.advance(poller.scan_timeout_seconds(self.cfg) + 1)
            started = time.monotonic()
            for _ in range(3):
                poller.dispatch_queue(self.db, self.cfg)
            elapsed = time.monotonic() - started
        self.assertLess(elapsed, 2.0, "three ticks of an unkillable child stay bounded")
        self.assertIn("/tv/a.mkv", poller._running, "slot stays reserved")
        self.assertEqual(self.db.scan_queue_depth(), 2, "no outcome applied yet")
        self.assertEqual(len(poller._running), 1, "no second child in the single slot")

    # (iv) handle change: a live direct child is never popped
    def test_stale_job_with_a_live_child_keeps_its_slot_and_applies_nothing(self):
        p = "/tv/same.mkv"
        self.enqueue(p)
        self.dispatch()                                        # child on the old handle
        other_path = self.db_path + ".restored"
        for suffix in ("", "-wal", "-shm"):
            try:
                os.unlink(other_path + suffix)
            except FileNotFoundError:
                pass
        new_db = Database(other_path)
        new_db.enqueue_scans_and_advance([item(p, 3)], {"sonarr_last_id": "3"})
        new_db._con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        new_db.close()
        self.db._con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        os.replace(other_path, self.db_path)                  # published: new inode
        restored = Database(self.db_path)
        stuck = poller._running[p]
        self.assertIs(stuck.proc, self.popens[0])
        stuck.proc.wait = lambda timeout=None: None           # will not exit yet
        stuck.proc.poll = lambda: None
        try:
            with self.clock.patches[0], self.clock.patches[1], \
                 patch.object(poller.subprocess, "Popen", self.popen):
                with self.assertLogs(poller.log, level="INFO") as ctx:
                    poller.dispatch_queue(restored, self.cfg)
                self.assertIs(poller._running[p], stuck, "live child: job not popped")
                self.assertTrue(stuck.stale and stuck.kill_sent)
                self.assertTrue(stuck.proc.killed, "its group was signalled")
                self.assertTrue(any("slot stays reserved until it has exited" in m for m in ctx.output))
                # A second tick: still alive, still registered, still nothing applied.
                poller.dispatch_queue(restored, self.cfg)
                self.assertIs(poller._running[p], stuck)
                self.assertEqual(restored.scan_queue_depth(), 1)
                self.assertEqual(restored._con.execute("SELECT COUNT(*) FROM errors").fetchone()[0], 0)
                row = restored._con.execute("SELECT attempts, last_rc FROM scan_queue").fetchone()
                self.assertEqual(tuple(row), (0, None), "no retry/miss written for the stale job")
                # Now it exits: dropped without touching the restored database's row.
                stuck.proc.poll = lambda: -9
                stuck.proc.wait = lambda timeout=None: -9
                with self.assertLogs(poller.log, level="INFO") as ctx2:
                    poller.dispatch_queue(restored, self.cfg)
                self.assertTrue(any("discarded worker for /tv/same.mkv has exited" in m for m in ctx2.output))
                self.assertIsNot(poller._running[p], stuck, "the stale job is gone")
                self.assertEqual(restored.scan_queue_depth(), 1, "newer work survives, untouched")
                row = restored._con.execute("SELECT attempts, last_rc FROM scan_queue").fetchone()
                self.assertEqual(tuple(row), (0, None))
                # … and the restored row is dispatched afresh on the restored handle.
                self.assertEqual(len(self.popens), 2)
                self.assertIs(poller._running[p].db, restored)
                self.assertEqual(poller._running[p].generation, 1)
        finally:
            poller._running.clear()
            for job in poller._running.values():
                job.close()
            restored.close()

    # (v) lock storage failure is not contention
    def test_lock_storage_failure_is_logged_with_errno_and_backs_off_per_item(self):
        root = tempfile.mkdtemp(prefix="safescanarr-r3-lock-")
        try:
            write_config(watch_folders=[root], scan_schedule_enabled=False)
            video = Path(root) / "clip.mp4"
            video.write_bytes(b"MOVIEFILE" + os.urandom(64))
            enolck = OSError(errno.ENOLCK, "flock not supported on NFS")
            with patch.object(fcntl, "flock", side_effect=enolck), \
                 self.assertLogs(scanner.log, level="ERROR") as ctx:
                status = scanner.process_one(video, self.db, "sonarr", force=True)
            self.assertEqual(status, "lock_error")
            self.assertTrue(any("errno ENOLCK/37" in m and "NFS is not supported" in m for m in ctx.output),
                            ctx.output)
            # Contention is still just "busy".
            with patch.object(fcntl, "flock", side_effect=OSError(errno.EWOULDBLOCK, "")), \
                 self.assertLogs(scanner.log, level="INFO"):
                self.assertEqual(scanner.process_one(video, self.db, "sonarr", force=True), "busy")
            # Exit code 7, and the poller retries that item with backoff (an attempt).
            with patch.object(sys, "argv", ["scanner.py", "--file", str(video), "--source", "sonarr", "--force"]), \
                 patch.object(fcntl, "flock", side_effect=enolck), \
                 self.assertLogs(scanner.log, level="ERROR"):
                with self.assertRaises(SystemExit) as cm:
                    scanner.main()
            self.assertEqual(cm.exception.code, 7)
            self.enqueue("/tv/a.mkv")
            with self.clock.patches[0], self.clock.patches[1], \
                 self.assertLogs(poller.log, level="WARNING") as pctx:
                self.dispatch()                                # start
                self.popens[0]._rc = 7
                self.dispatch()                                # reap rc=7 → retry
            row = queue_rows(self.db)["/tv/a.mkv"]
            self.assertEqual((row["attempts"], row["last_rc"]), (1, 7))
            self.assertEqual(row["next_attempt_at"], (self.clock.wall[0] + timedelta(seconds=60)).isoformat())
            self.assertTrue(any("SCAN-RETRY rc=7 attempt=1/3" in m for m in pctx.output), pctx.output)
            # The whole-library scan reports it too (exit 7), nothing scanned unprotected.
            with patch.object(fcntl, "flock", side_effect=enolck), \
                 self.assertLogs(scanner.log, level="ERROR"):
                self.assertEqual(scanner.run_scan(self.db), "lock_error")
        finally:
            shutil.rmtree(root, ignore_errors=True)

    def test_tick_budget_stops_launches_once_spent(self):
        self.enqueue("/tv/a.mkv", "/tv/b.mkv")
        with patch.object(poller.subprocess, "Popen", self.popen):
            poller.dispatch_queue(self.db, self.cfg, deadline=poller._monotonic() - 1)
        self.assertEqual(self.popens, [], "no launch after the tick's deadline")
        self.assertEqual(self.db.scan_queue_depth(), 2)

    # (iii) dedicated dispatch thread
    def test_tick_does_no_inline_dispatch_while_the_dispatch_thread_is_alive(self):
        state = poller.new_state()
        fake_thread = SimpleNamespace(is_alive=lambda: True)
        with patch.object(poller, "_dispatch_thread", fake_thread), \
             patch.object(poller, "dispatch_queue", side_effect=AssertionError("inline dispatch")), \
             patch.object(poller, "poll_sonarr", lambda db: None), \
             patch.object(poller, "poll_radarr", lambda db: None):
            poller.tick(state)
        self.assertIsNotNone(state["db"])
        # … and the dispatch loop runs the same step on its own state/handle.
        calls = []
        with patch.object(poller, "Config", lambda: self.cfg), \
             patch.object(poller, "dispatch_queue", lambda db, cfg, deadline=None: calls.append(db)):
            poller.dispatch_tick(state)
        self.assertEqual(len(calls), 1)
        self.assertIs(calls[0], state["db"])

    def test_spawn_registers_the_child_before_releasing_the_lock_with_signals_deferred(self):
        seen = {}

        def spy_spawn(cmd, log_file):
            seen["blocked"] = signal.pthread_sigmask(signal.SIG_BLOCK, [])
            seen["registered_during_spawn"] = "/tv/a.mkv" in poller._running
            seen["proc"] = FakeProc(None, 4321)
            return seen["proc"]

        self.enqueue("/tv/a.mkv")
        with patch.object(poller, "_spawn", spy_spawn):
            poller.dispatch_queue(self.db, self.cfg)
        self.assertIn(signal.SIGTERM, seen["blocked"], "SIGTERM deferred across spawn+register")
        self.assertIn(signal.SIGINT, seen["blocked"])
        self.assertNotIn(signal.SIGTERM, signal.pthread_sigmask(signal.SIG_BLOCK, []),
                         "mask restored afterwards")
        self.assertEqual(seen["registered_during_spawn"], False)
        self.assertIn("/tv/a.mkv", poller._running)
        self.assertIs(poller._running["/tv/a.mkv"].proc, seen["proc"])

    # (vi) shutdown
    def test_shutdown_closes_admission_then_terminates_queue_and_other_launchers_children(self):
        self.enqueue("/tv/a.mkv")
        self.dispatch()
        queue_child = poller._running["/tv/a.mkv"].proc
        with patch.object(poller.subprocess, "Popen", self.popen):
            other = poller.spawn_scanner([sys.executable, "scanner.py", "--scan"], self.cfg.LOG_FILE,
                                         "manual full scan")
        self.assertIsNotNone(other)
        self.assertEqual(len(poller._others), 1)
        with self.assertLogs(poller.log, level="INFO") as ctx:
            poller.shutdown_dispatcher(stop_sweep=False)
        self.assertTrue(queue_child.killed and other.killed)
        self.assertEqual((poller._running, poller._others), ({}, []))
        self.assertFalse(poller.admitting())
        self.assertTrue(any("stopped scanner for /tv/a.mkv" in m for m in ctx.output))
        self.assertTrue(any("stopped scanner for manual full scan" in m for m in ctx.output))
        # Admission closed: the queue launches nothing and reports it; a
        # launcher gets None instead of an untracked child.
        self.enqueue("/tv/b.mkv")
        self.assertEqual(len(self.popens), 2, "queue child + the tracked other launcher's child")
        with self.assertLogs(poller.log, level="INFO") as ctx2:
            self.dispatch()
        self.assertEqual(len(self.popens), 2, "no launch while admission is closed")
        self.assertTrue(any("launches stopped: shutdown in progress" in m for m in ctx2.output))
        self.assertIsNone(poller.spawn_scanner([sys.executable, "x"], self.cfg.LOG_FILE, "x"))
        self.assertEqual(self.db.scan_queue_depth(), 2, "queued work untouched")
        self.assertEqual(poller._others, [])

    def test_api_scan_and_requeue_refuse_while_launches_are_stopped(self):
        from web import auth
        import web.server as s
        TOKEN = "r3-test-token-" + "z" * 20
        s._reset_db()
        auth.configure_token(TOKEN)
        s._init_session_secret()
        s.REMEMBER_DAYS = 30
        s._throttle.clear()
        s._rate_limit.clear()
        client = s.app.test_client()
        r = client.post("/login", json={"secret": TOKEN})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        with client.session_transaction() as ss:
            csrf = ss["csrf"]
        try:
            with patch.object(poller, "_admission", threading.Event()):   # closed (never set)
                r = client.post("/api/scan", headers={"X-CSRF-Token": csrf})
                self.assertEqual(r.status_code, 503, r.get_data(as_text=True))
                self.assertIn("shutdown in progress", r.get_json()["message"])
                r = client.post("/api/sheets/requeue", json={"stem": "x"},
                                headers={"X-CSRF-Token": csrf})
                self.assertEqual(r.status_code, 503, r.get_data(as_text=True))
                self.assertEqual(poller._others, [])
        finally:
            s._reset_db()

    def test_shutdown_stops_and_joins_the_sweep_thread(self):
        with patch.object(poller, "sweep_missing_files",
                          lambda cfg: {"skipped": False, "missing": 0, "returned": 0, "candidates": 0,
                                       "errors": 0, "unhealthy_roots": []}):
            poller.start_sweep_thread()
            t = poller._sweep_thread
            self.assertTrue(t.is_alive())
            self.assertTrue(poller.stop_sweep_thread(2.0))
            self.assertFalse(t.is_alive(), "joined within the bound")
            self.assertFalse(t.is_alive())

    # (vii) serialized sweep passes
    def test_sweep_passes_never_overlap_and_an_overlapping_one_is_skipped(self):
        root = tempfile.mkdtemp(prefix="safescanarr-r3-sweep-")
        try:
            gone = os.path.join(root, "gone.mkv")
            self.db.upsert_file(gone, "gone.mkv", 1, 1.0, status="ok", review_state="approved")
            with fileops.scan_lock(_BASE, Database.SWEEP_LOCK_NAME) as held:
                self.assertTrue(held)
                for _ in range(5):
                    result = self.db.mark_missing_files([root], lock_base=_BASE)
                self.assertTrue(result["skipped"])
                self.assertEqual(result["missing"], 0)
            self.assertEqual(self.db.get_file(gone)["status"], "ok", "nothing labelled by a skipped pass")
            self.assertEqual(self.db._load_json_state("watch_root_identity"), {})
            # The full scan's pre-sweep observation honours the same lock.
            write_config(watch_folders=[root], scan_schedule_enabled=False)
            with fileops.scan_lock(_BASE, Database.SWEEP_LOCK_NAME), \
                 patch.object(scanner, "generate_vcs", lambda *a, **k: True), \
                 patch.object(scanner, "analyse_video_file",
                              lambda *a, **k: {"flagged": False, "labels": [], "max_conf": 0.0}), \
                 patch.object(scanner, "_send_webhook", lambda *a, **k: None), \
                 self.assertLogs(scanner.log, level="INFO") as ctx:
                self.assertIsNone(scanner.run_scan(self.db))
            self.assertTrue(any("Orphan check before scan skipped" in m for m in ctx.output), ctx.output)
            # Released: a pass runs and records its observation.
            result = self.db.mark_missing_files([root], lock_base=_BASE)
            self.assertFalse(result["skipped"])
            self.assertIn(root, self.db._load_json_state("watch_root_identity"))
        finally:
            shutil.rmtree(root, ignore_errors=True)

    # naive pause hint
    def test_naive_poller_pause_until_is_ignored_with_a_warning(self):
        self.enqueue("/tv/a.mkv")
        self.db.set_poller_state("poller_pause_until", "2999-01-01T00:00:00")   # no timezone
        with self.assertLogs(poller.log, level="WARNING") as ctx:
            self.dispatch()
        self.assertEqual(len(self.popens), 1, "not paused by a naive timestamp")
        self.assertTrue(any("has no timezone" in m for m in ctx.output))


# ── fix 6: truthful summaries and failure domains ────────────────────
class SummaryTests(unittest.TestCase):

    def setUp(self):
        os.environ["BASE_DIR"] = _BASE
        poller._running.clear()
        poller._others.clear()
        poller.open_admission()
        self.db, self.db_path = fresh_db("summary.db")
        write_config(sonarr_api_key="k", radarr_api_key="k", watch_folders=[WATCH],
                     poll_max_pages=20, poll_interval_seconds=600)
        self.clock = _Clock()

    def tearDown(self):
        poller._running.clear()
        poller._others.clear()
        self.db.close()

    def fake_arr(self, n=130, start=1):
        records = [rec(i, TV.format(i)) for i in range(start, start + n)]

        def fake(url, key):
            from urllib.parse import parse_qs, urlsplit
            q = parse_qs(urlsplit(url).query)
            page, size = int(q["page"][0]), int(q["pageSize"][0])
            if int(q["eventType"][0]) != 3:
                return {"page": 1, "pageSize": size, "totalRecords": 0, "records": []}
            return {"page": page, "pageSize": size, "totalRecords": len(records),
                    "records": records[(page - 1) * size: page * size]}
        return fake

    def summary(self, lines, service):
        return [m for m in lines if f"[{service}] history poll:" in m]

    def test_summary_reports_the_committed_cursor_and_queued_count(self):
        self.db.set_poller_state("sonarr_last_id", "10")
        with patch.object(poller, "api_get", self.fake_arr()), \
             self.assertLogs(poller.log, level="INFO") as ctx:
            poller.poll_sonarr(self.db)
        s = self.summary(ctx.output, "sonarr")[0]
        self.assertIn("outcome=ok", s)
        self.assertIn("cursor[3]=10→130", s)        # committed, from the transaction's return value
        self.assertIn("queued=120", s)
        self.assertNotIn("attempted=", s)
        self.assertEqual(self.db.get_poller_state("sonarr_last_id"), "130")

    def test_rolled_back_commit_reports_previous_cursors_and_zero_queued(self):
        self.db.set_poller_state("sonarr_last_id", "10")
        with patch.object(Database, "enqueue_scans_and_advance",
                          side_effect=sqlite3.OperationalError("database is locked")), \
             patch.object(poller, "api_get", self.fake_arr()), \
             self.assertLogs(poller.log, level="INFO") as ctx, \
             self.assertRaises(sqlite3.OperationalError):
            poller.poll_sonarr(self.db)
        s = self.summary(ctx.output, "sonarr")[0]
        self.assertIn("outcome=db_error", s)
        self.assertIn("cursor[3]=10→10", s)         # NOT the attempted →130
        self.assertIn("cursor[6]=None→None", s)     # rename stream: nothing attempted either
        self.assertIn("queued=0 attempted=120", s)
        self.assertNotIn("→130", s)
        self.assertEqual(self.db.get_poller_state("sonarr_last_id"), "10")
        self.assertEqual(self.db.scan_queue_depth(), 0)

    def test_db_open_failure_emits_a_summary_per_service_and_keeps_their_due_clocks(self):
        state = poller.new_state()
        calls = []
        with patch.object(poller, "_db_handle", side_effect=sqlite3.OperationalError("disk I/O error")), \
             patch.object(poller, "poll_sonarr", lambda db: calls.append("sonarr")), \
             patch.object(poller, "poll_radarr", lambda db: calls.append("radarr")), \
             self.assertLogs(poller.log, level="INFO") as ctx:
            poller.tick(state)
        self.assertEqual(calls, [])
        self.assertEqual(len(self.summary(ctx.output, "sonarr")), 1)
        self.assertEqual(len(self.summary(ctx.output, "radarr")), 1)
        self.assertIn("outcome=db_open_failed", self.summary(ctx.output, "sonarr")[0])
        self.assertIn("outcome=db_open_failed", self.summary(ctx.output, "radarr")[0])
        self.assertIsNone(state["db"])
        # Next tick, same interval: both are attempted as soon as a handle opens.
        with patch.object(poller, "poll_sonarr", lambda db: calls.append("sonarr")), \
             patch.object(poller, "poll_radarr", lambda db: calls.append("radarr")), \
             patch.object(poller.subprocess, "Popen", lambda *a, **k: self.fail("no children")):
            poller.tick(state)
        self.assertEqual(calls, ["sonarr", "radarr"], "their clocks were not consumed")

    def test_config_failure_is_an_explicit_outcome_with_its_summary(self):
        with patch.object(poller, "Config", side_effect=ValueError("config.json is not JSON")), \
             self.assertLogs(poller.log, level="INFO") as ctx:
            poller.poll_sonarr(self.db)
            poller.poll_radarr(self.db)
        self.assertEqual(len(self.summary(ctx.output, "sonarr")), 1)
        self.assertIn("outcome=config_error", self.summary(ctx.output, "sonarr")[0])
        self.assertIn("outcome=config_error", self.summary(ctx.output, "radarr")[0])

    def test_a_service_whose_handle_reopen_failed_retries_next_tick_while_the_other_waits(self):
        calls = []
        state = poller.new_state()
        real_handle = poller._db_handle
        opens = []

        def flaky_handle(st, cfg, **kw):
            opens.append(1)
            if len(opens) == 2:                       # Radarr's reopen after Sonarr's error
                raise sqlite3.OperationalError("disk I/O error")
            return real_handle(st, cfg, **kw)

        def sonarr(db):
            calls.append("sonarr")
            raise sqlite3.OperationalError("database is locked")

        with self.clock.patches[0], self.clock.patches[1], \
             patch.object(poller, "_db_handle", flaky_handle), \
             patch.object(poller, "poll_sonarr", sonarr), \
             patch.object(poller, "poll_radarr", lambda db: calls.append("radarr")), \
             patch.object(poller.subprocess, "Popen", lambda *a, **k: self.fail("no children")), \
             self.assertLogs(poller.log, level="INFO") as ctx:
            poller.tick(state)                        # sonarr attempted; radarr: db_open_failed
            self.assertEqual(calls, ["sonarr"])
            self.assertIn("outcome=db_open_failed", self.summary(ctx.output, "radarr")[0])
            poller.tick(state)                        # 0 s later: radarr was NOT attempted yet
            self.assertEqual(calls, ["sonarr", "radarr"])
            poller.tick(state)                        # now its clock is consumed too
            self.assertEqual(calls, ["sonarr", "radarr"])
            self.clock.advance(600)
            poller.tick(state)
            self.assertEqual(calls, ["sonarr", "radarr", "sonarr", "radarr"])

    def test_completion_helpers_roll_back_on_a_failed_commit(self):
        path = os.path.join(_BASE, "commit-fail.db")
        for suffix in ("", "-wal", "-shm", "-journal"):
            try:
                os.unlink(path + suffix)
            except FileNotFoundError:
                pass
        real_connect = sqlite3.connect
        rollbacks = []
        armed = [False]          # construction commits normally; failures start once armed

        class Proxy:
            """A connection whose commit() fails once armed, like a disk I/O
            error at commit time; rollback() is recorded."""

            def __init__(self, con):
                object.__setattr__(self, "_con", con)

            def commit(self):
                if armed[0]:
                    raise sqlite3.OperationalError("disk I/O error")
                self._con.commit()

            def rollback(self):
                rollbacks.append(1)
                self._con.rollback()

            def __getattr__(self, name):
                return getattr(self._con, name)

            def __setattr__(self, name, value):
                setattr(self._con, name, value)

        with patch.object(database_module.sqlite3, "connect",
                          lambda *a, **k: Proxy(real_connect(*a, **k))):
            db = Database(path)
            db.enqueue_scans_and_advance([item("/tv/a.mkv")], {"sonarr_last_id": "1"})
            row = db._con.execute("SELECT attempts FROM scan_queue").fetchone()
            self.assertEqual(row[0], 0)
            armed[0] = True
            for fn in (lambda: db.mark_scan_retry("/tv/a.mkv", 1, 3, "2999-01-01T00:00:00+00:00"),
                       lambda: db.defer_scan("/tv/a.mkv", 1, "2999-01-01T00:00:00+00:00"),
                       lambda: db.delete_scan("/tv/a.mkv", 1)):
                with self.assertRaises(sqlite3.OperationalError):
                    fn()
        self.assertEqual(rollbacks, [1, 1, 1], "each failed commit rolls back")
        self.assertFalse(db._con.in_transaction, "no transaction left open")
        row = db._con.execute("SELECT attempts, next_attempt_at FROM scan_queue").fetchone()
        self.assertEqual(tuple(row), (0, None), "nothing half-written")
        db.close()
        db = Database(path)
        self.assertEqual(db.scan_queue_depth(), 1, "the row survived")
        db.close()

    def test_restore_drops_the_host_root_identity_observations(self):
        from web import auth
        import web.server as s
        TOKEN = "r3-test-token-" + "y" * 20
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
        backup = os.path.join(_BASE, "identity-backup.db")
        for suffix in ("", "-wal", "-shm"):
            try:
                os.unlink(backup + suffix)
            except FileNotFoundError:
                pass
        src = Database(backup)
        src.upsert_file("/tv/x.mkv", "x.mkv", 1, 1.0, status="ok", review_state="approved")
        src.set_poller_state("watch_root_identity", '{"./": {"identity": ["8:1", "/"], "count": 3}}')
        src.set_poller_state("watch_root_mismatch", '{"./": "changed"}')
        src.set_poller_state("missing_candidates", '{"/tv/x.mkv": "2026-01-01T00:00:00+00:00"}')
        src.set_poller_state("sonarr_last_id", "42")
        src.close()
        try:
            with patch.object(poller, "scanner_processes", return_value=[]):
                r = client.post("/api/backup/restore/db",
                                data={"file": (io.BytesIO(open(backup, "rb").read()), "b.db")},
                                headers={"X-CSRF-Token": csrf}, content_type="multipart/form-data")
            self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
            with s.db_lease() as db:
                for key in ("watch_root_identity", "watch_root_mismatch", "missing_candidates"):
                    self.assertIsNone(db.get_poller_state(key), key)
                self.assertEqual(db.get_poller_state("sonarr_last_id"), "42", "cursors still import")
                self.assertEqual(db._load_json_state("watch_root_identity"), {})
        finally:
            s._reset_db()


# ── fix 7: R10 one-transaction migration ─────────────────────────────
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


class MigrationTransactionTests(unittest.TestCase):

    def legacy_db(self, name):
        path = os.path.join(_BASE, name)
        for suffix in ("", "-wal", "-shm", "-journal"):
            try:
                os.unlink(path + suffix)
            except FileNotFoundError:
                pass
        con = sqlite3.connect(path)
        con.executescript(LEGACY_DDL)
        con.execute("INSERT INTO files (path,name,size,mtime,status,flagged,flag_reason,updated_at) "
                    "VALUES (?,?,?,?,?,?,?,?)",
                    ("/tv/old-ok.mkv", "old-ok.mkv", 1, 1.0, "ok", 0, None, "2025-01-01T00:00:00+00:00"))
        con.commit()
        con.close()
        return path

    def raw_state(self, path):
        con = sqlite3.connect(path)
        try:
            cols = {r[1] for r in con.execute("PRAGMA table_info(files)")}
            marker = con.execute("SELECT value FROM state WHERE key='migrated_ok_to_approved'").fetchone()
            return cols, marker
        finally:
            con.close()

    def assert_untouched(self, path):
        cols, marker = self.raw_state(path)
        self.assertNotIn("review_state", cols, "DDL rolled back too")
        self.assertNotIn("scan_hash", cols)
        self.assertIsNone(marker, "no marker without the upgrade")

    @staticmethod
    def failing_on(needle):
        """Patch Database's connect() with a proxy whose execute() raises on
        the first statement containing *needle* — an injected failure at
        exactly one migration step, after the earlier steps ran."""
        real_connect = sqlite3.connect

        class Proxy:
            def __init__(self, con):
                object.__setattr__(self, "_con", con)

            def execute(self, sql, *a):
                if needle in sql:
                    raise sqlite3.OperationalError(f"injected failure at: {sql[:40]}")
                return self._con.execute(sql, *a)

            def __getattr__(self, name):
                return getattr(self._con, name)

            def __setattr__(self, name, value):
                setattr(self._con, name, value)

        return patch.object(database_module.sqlite3, "connect",
                            lambda *a, **k: Proxy(real_connect(*a, **k)))

    def test_failure_at_the_ddl_step_rolls_back_everything_and_the_reopen_reruns_cleanly(self):
        path = self.legacy_db("r3-ddl.db")
        with self.failing_on("ALTER TABLE files ADD COLUMN review_state"), \
             self.assertRaises(sqlite3.OperationalError):
            Database(path)
        self.assert_untouched(path)
        db = Database(path)
        self.assertEqual(db.get_file("/tv/old-ok.mkv")["review_state"], "approved")
        self.assertEqual(db.get_poller_state(Database.LEGACY_MIGRATION_MARKER), "1")
        db.close()

    def test_failure_at_the_data_update_rolls_back_the_column_and_the_reopen_reruns_cleanly(self):
        path = self.legacy_db("r3-update.db")
        with self.failing_on("UPDATE files SET review_state = 'approved'"), \
             self.assertRaises(sqlite3.OperationalError):
            Database(path)
        self.assert_untouched(path)                 # the column is NOT left behind
        db = Database(path)
        self.assertEqual(db.get_file("/tv/old-ok.mkv")["review_state"], "approved",
                         "the one-time upgrade ran on the clean re-run")
        self.assertEqual(db.get_poller_state(Database.LEGACY_MIGRATION_MARKER), "1")
        db.close()
        # Marker present → the modern database never re-approves anything.
        db = Database(path)
        db.upsert_file("/tv/new.mkv", "new.mkv", 1, 1.0, status="ok", review_state="pending")
        db.close()
        db = Database(path)
        self.assertEqual(db.get_file("/tv/new.mkv")["review_state"], "pending")
        db.close()

    def test_failure_at_the_marker_step_rolls_back_the_data_update(self):
        path = self.legacy_db("r3-marker.db")
        with self.failing_on("INSERT OR IGNORE INTO state"), \
             self.assertRaises(sqlite3.OperationalError):
            Database(path)
        self.assert_untouched(path)
        con = sqlite3.connect(path)
        self.assertEqual(con.execute("SELECT COUNT(*) FROM files").fetchone()[0], 1)
        con.close()
        db = Database(path)
        self.assertEqual(db.get_file("/tv/old-ok.mkv")["review_state"], "approved")
        db.close()

    def test_modern_database_opens_unchanged_inside_the_transaction(self):
        db, path = fresh_db("r3-modern.db")
        db.upsert_file("/tv/pending.mkv", "pending.mkv", 1, 1.0, status="ok", review_state="pending")
        db.close()
        db = Database(path)
        self.assertEqual(db.get_file("/tv/pending.mkv")["review_state"], "pending")
        self.assertIsNone(db.get_poller_state(Database.LEGACY_MIGRATION_MARKER))
        self.assertFalse(db._con.in_transaction)
        db.close()


# ── fix 7: R11 scheduler contract ────────────────────────────────────
class _StopLoop(BaseException):
    pass


class SchedulerContractTests(unittest.TestCase):

    def run_scheduler(self, times, launch=None):
        import entrypoint
        clock = [times[0]]
        it = iter(times[1:])
        started = []
        attempts = []

        class FakeDatetime:
            now = staticmethod(lambda: clock[0])

        class Proc:
            pid = 4321

            def poll(self):
                return 0

        def fake_sleep(seconds):
            try:
                clock[0] = next(it)
            except StopIteration:
                raise _StopLoop()

        cfg = SimpleNamespace(SCAN_SCHEDULE_ENABLED=True, SCAN_SCHEDULE="daily",
                              LOG_FILE=os.path.join(_BASE, "sched-r3.log"))
        entrypoint._scan_proc = None
        poller.open_admission()
        poller._others.clear()

        def popen(cmd, **kw):
            attempts.append(clock[0])
            if launch and launch(len(attempts)):
                raise OSError(errno.EAGAIN, "Resource temporarily unavailable")
            return Proc()

        try:
            with patch.object(entrypoint, "datetime", FakeDatetime), \
                 patch.object(entrypoint, "time") as tmod, \
                 patch.object(entrypoint, "Config", lambda: cfg), \
                 patch.object(entrypoint, "_other_scan_running", lambda: False), \
                 patch.object(poller.subprocess, "Popen", popen), \
                 patch.object(entrypoint.log, "info"), patch.object(entrypoint.log, "error"):
                tmod.sleep.side_effect = fake_sleep
                with self.assertRaises(_StopLoop):
                    entrypoint.run_midnight_scheduler()
        finally:
            entrypoint._scan_proc = None
            for job in poller._others:
                job.close()
            poller._others.clear()
        return [h.strftime("%Y-%m-%d %H:%M") for h in started], attempts

    def test_failed_launch_does_not_consume_the_slot_and_is_retried_next_minute(self):
        start = datetime(2026, 12, 17, 0, 1)
        times = [start, start + timedelta(minutes=1), start + timedelta(minutes=2),
                 start + timedelta(minutes=3)]
        started, attempts = self.run_scheduler(times, launch=lambda n: n <= 2)
        self.assertEqual(len(attempts), 3, "retried every minute until the launch succeeded")
        self.assertEqual([t.strftime("%Y-%m-%d %H:%M") for t in attempts],
                         ["2026-12-17 00:01", "2026-12-17 00:02", "2026-12-17 00:03"])
        # Failing for the whole hour: retried within the hour, never carried over.
        start = datetime(2026, 12, 17, 0, 58)
        times = [start, start + timedelta(minutes=1), start + timedelta(minutes=2),
                 start + timedelta(minutes=1)]
        started, attempts = self.run_scheduler(times, launch=lambda n: True)
        self.assertEqual([t.strftime("%H:%M") for t in attempts], ["00:58", "00:59", "00:59"])

    def test_slot_history_is_bounded_to_eight_slots(self):
        import entrypoint
        self.assertEqual(entrypoint.SLOT_HISTORY, 8)
        base = datetime(2026, 12, 10, 0, 0)
        times = [base]
        for day in range(1, 10):                       # 9 more distinct slots
            times.append(base + timedelta(days=day))
        # Back to the first slot: it fell out of the 8-slot window → fires again.
        times.append(base)
        # Back to the most recent slot: remembered → does not fire again.
        times.append(base + timedelta(days=9))
        started, attempts = self.run_scheduler(times)
        self.assertEqual(len(attempts), 11, "9 slots + the forgotten first one again")
        self.assertEqual(attempts[-1].strftime("%Y-%m-%d"), "2026-12-10",
                         "the slot that fell out of the window fires again; the newest does not")


# ── rename carry from a still-'ok' row (round-3 improvement) ─────────
class RenameCarryFromOkRowTests(unittest.TestCase):

    def setUp(self):
        os.environ["BASE_DIR"] = _BASE
        self.base = tempfile.mkdtemp(prefix="safescanarr-r3-carry-")
        self.watch = Path(self.base) / "watch"
        self.watch.mkdir()
        self.video = self.watch / "clip.mp4"
        self.video.write_bytes(b"MOVIEFILE" + os.urandom(128))
        write_config(watch_folders=[str(self.watch)],
                     quarantine_dir=os.path.join(self.base, "q"),
                     zone_auto_approve=0.4, zone_quarantine=0.5, zone_auto_reject=0.9)
        self.db_path = config_module.Config().DB_FILE
        for suffix in ("", "-wal", "-shm", "-journal"):
            try:
                os.unlink(self.db_path + suffix)
            except FileNotFoundError:
                pass
        self.db = Database(self.db_path)
        self.gen_calls = []
        self.video.write_bytes(b"MOVIEFILE" + b"y" * 8)
        self.h = scanner.partial_content_hash(self.video)
        st = self.video.stat()
        self.db.upsert_file(str(self.video.resolve()), self.video.name, st.st_size, st.st_mtime,
                            status="ok", review_state="pending", scan_hash=self.h)
        self.db.set_review_state(str(self.video.resolve()), "approved", source="user")
        self.st = st

    def tearDown(self):
        self.db.close()
        shutil.rmtree(self.base, ignore_errors=True)

    def stubs(self, score=0.7):
        return [patch.object(scanner, "generate_vcs", lambda *a, **k: self.gen_calls.append(1) or True),
                patch.object(scanner, "analyse_video_file",
                             lambda *a, **k: {"flagged": score >= 0.5, "labels": [],
                                              "max_conf": score, "error": None}),
                patch.object(scanner, "_send_webhook", lambda *a, **k: None)]

    def test_ok_row_with_a_user_verdict_and_a_fresh_enoent_path_is_carried(self):
        # The sweep has NOT run since the rename: the old row is still 'ok'.
        old_path = str(self.video.resolve())
        target = self.watch / "renamed.mkv"
        self.video.rename(target)
        self.assertEqual(self.db.get_file(old_path)["status"], "ok")
        with self.stubs()[0], self.stubs()[1], self.stubs()[2], \
             self.assertLogs(scanner.log, level="INFO") as ctx:
            status = scanner.process_one(target, self.db, "sonarr", force=True)
        self.assertEqual(status, "skipped")
        self.assertEqual(self.gen_calls, [], "not re-reviewed")
        self.assertIsNone(self.db.get_file(old_path), "old row retired")
        row = self.db.get_file(str(target.resolve()))
        self.assertEqual((row["status"], row["review_state"], row["state_source"]), ("ok", "approved", "user"))
        self.assertEqual((row["scan_hash"], row["verdict_hash"]), (self.h, self.h))
        self.assertTrue(any("renamed media keeps its operator verdict (approved" in m and
                            "old row was still 'ok'" in m for m in ctx.output), ctx.output)

    def test_ok_row_whose_file_still_exists_is_not_carried(self):
        # A hard link / duplicate with the same bytes+mtime at another path:
        # the old path is not ENOENT, so the new path is ordinary new media.
        old_path = str(self.video.resolve())
        target = self.watch / "renamed.mkv"
        os.link(self.video, target)
        with self.stubs()[0], self.stubs()[1], self.stubs()[2], \
             self.assertLogs(scanner.log, level="INFO"):
            status = scanner.process_one(target, self.db, "sonarr", force=True)
        self.assertEqual(status, "processed")
        self.assertEqual(len(self.gen_calls), 1)
        self.assertIsNotNone(self.db.get_file(old_path), "old row untouched")
        self.assertEqual(self.db.get_file(str(target.resolve()))["review_state"], "quarantined")

    def test_a_missing_row_wins_over_an_ok_candidate_and_the_ok_row_stays(self):
        old_path = str(self.video.resolve())
        target = self.watch / "renamed.mkv"
        self.video.rename(target)
        # A second, MISSING row with the same fingerprint: confirmed gone,
        # so it is the one carried; the still-'ok' row is left alone.
        self.db.upsert_file("/tv/elsewhere/clip.mp4", "clip.mp4", self.st.st_size, self.st.st_mtime,
                            status="missing", review_state="approved", state_source="user",
                            scan_hash=self.h)
        with self.stubs()[0], self.stubs()[1], self.stubs()[2], \
             self.assertLogs(scanner.log, level="INFO"):
            status = scanner.process_one(target, self.db, "sonarr", force=True)
        self.assertEqual(status, "skipped")
        self.assertIsNone(self.db.get_file("/tv/elsewhere/clip.mp4"))
        self.assertEqual(self.db.get_file(str(target.resolve()))["review_state"], "approved")
        self.assertIsNotNone(self.db.get_file(old_path), "the 'ok' row was not the source")

    def test_two_ok_candidates_are_ambiguous_and_fail_closed(self):
        old_path = str(self.video.resolve())
        dup = self.watch / "dup.mp4"
        os.link(self.video, dup)                   # same bytes, size and mtime
        self.db.upsert_file(str(dup.resolve()), "dup.mp4", self.st.st_size, self.st.st_mtime,
                            status="ok", review_state="approved", state_source="user",
                            scan_hash=self.h)
        target = self.watch / "renamed.mkv"
        self.video.rename(target)
        dup.unlink()                               # both old paths gone, both rows still 'ok'
        with self.stubs()[0], self.stubs()[1], self.stubs()[2], \
             self.assertLogs(scanner.log, level="INFO"):
            status = scanner.process_one(target, self.db, "sonarr", force=True)
        self.assertEqual(status, "processed", "ambiguous: the new path is reviewed as new media")
        self.assertEqual(len(self.gen_calls), 1)
        self.assertIsNotNone(self.db.get_file(old_path))
        self.assertIsNotNone(self.db.get_file(str(dup.resolve())))
        self.assertEqual(self.db.get_file(str(target.resolve()))["review_state"], "quarantined")


if __name__ == "__main__":
    unittest.main()
