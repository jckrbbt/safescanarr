#!/usr/bin/env python3
"""
entrypoint.py — starts poller, midnight scheduler, and web server.
"""

import logging
import os
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

# Derive the app directory from this file so the code works from any checkout
# location (and keeps working for existing /opt/safescanarr installs).
_APP_DIR = Path(__file__).resolve().parent
if str(_APP_DIR) not in sys.path:
    sys.path.insert(0, str(_APP_DIR))

from config import Config

# Configure root logger once — all modules inherit this
root_log = logging.getLogger()
if not root_log.handlers:
    root_log.setLevel(logging.INFO)
    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
    sh = logging.StreamHandler(sys.stdout)
    sh.setFormatter(fmt)
    root_log.addHandler(sh)
log = logging.getLogger(__name__)

SCANNER = str(_APP_DIR / "scanner.py")


def run_poller():
    # One loop for both deploy modes: the systemd safescanarr-poller.service
    # runs poller.py directly, Docker runs this thread.
    from poller import run_loop

    log.info("Poller thread started")
    run_loop()


# Scan hours for each schedule option
SCHEDULE_HOURS = {
    "daily":  [0],
    "twice":  [0, 12],
    "quad":   [0, 6, 12, 18],
    "hourly": list(range(24)),
}

# Guards against a scheduled scan being triggered twice concurrently.
_scan_lock: "threading.Lock" = threading.Lock()
_scan_proc = None

# "Once per local slot" (round-3 fix 7 / R11). A slot is (local date, hour).
# The last SLOT_HISTORY slots a launch SUCCEEDED in are remembered, in
# memory only, so a clock setback into a slot that already fired (01 → 02
# → 01) does not fire it again; a slot older than that window is treated
# as new. Semantics, stated plainly:
#   * a launch that FAILS (Popen raises, or launches are stopped because a
#     shutdown is in progress) does not consume the slot: it is retried
#     every minute for the rest of the hour;
#   * a busy slot (another full scan, or the previous scheduled scan still
#     running) is deferred, retried every minute, never carried over;
#   * DST: a skipped hour has no slot that day; a repeated hour (fallback)
#     is ONE (date, hour) slot — the scan runs once per repeated wall-clock
#     slot, not once per clock occurrence;
#   * the history is not persisted: a restart inside a slot that already
#     fired may run that slot again (sequentially — the scanner's
#     full-scan lock still prevents two concurrent library scans);
#   * a launch that succeeds but then loses the scanner's full-scan lock to
#     a competing scan skips that run ("another full scan is already
#     running"); the slot is consumed and not retried;
#   * a launch is not even attempted while a database restore holds the
#     admission barrier (the child would exit 6 at once): the slot stays
#     unconsumed and is retried within the hour. A restore that takes the
#     barrier in the instants between that probe and the child's own claim
#     still defers the child (exit 6); that slot is consumed.
SLOT_HISTORY = 8


def _other_scan_running() -> bool:
    """True while another whole-library scan runs (manual or CLI). The
    scheduled full scan must not compete with it for the library, so the
    slot is deferred, not consumed. Single-file queue children and requeues
    do not count: the scanner's per-file lock already serialises them."""
    try:
        from poller import any_scanner_running
        return any_scanner_running(full_scan_only=True)
    except Exception:  # pragma: no cover - defensive: never block scheduling
        return False


def _restore_holds_admission(cfg) -> bool:
    """True while a database restore holds the admission barrier (round-5
    fix 3). The scheduled child takes the same shared claim as every
    scanner and would exit 6 at once; probing the barrier first keeps the
    slot unconsumed so the scan is retried within the hour instead of
    being lost to a restore. A lock storage that cannot be used counts as
    'not held' here: the child then reports the real failure (exit 7)."""
    try:
        from fileops import admission_shared
        with admission_shared(cfg.BASE_DIR) as admitted:
            return not admitted
    except Exception:  # pragma: no cover - broken lock storage: let the child say so
        return False


def run_midnight_scheduler():
    global _scan_proc
    from collections import deque
    log.info("Scan scheduler thread started")
    # Slots a launch already happened in, as full (date, hour) keys — not
    # the numeric hour alone, which made "00:31 today" and "00:31 tomorrow"
    # the same slot after a long sleep (round-1 fix 8). Bounded history
    # (round-3 fix 7): see SLOT_HISTORY above for the exact contract.
    fired = deque(maxlen=SLOT_HISTORY)
    while True:
        try:
            cfg      = Config()
            if not cfg.SCAN_SCHEDULE_ENABLED:
                time.sleep(60)
                continue
            schedule = cfg.SCAN_SCHEDULE
            hours    = SCHEDULE_HOURS.get(schedule, [0])
            now      = datetime.now()
            slot     = (now.date(), now.hour)

            if now.hour in hours and slot not in fired:
                proc = _scan_proc
                # Round-6 fix 4: the running check goes through the poller's
                # lifecycle owner, never a raw Popen.poll() here — a scheduler
                # thread reaping a leader between the shutdown's alive-snapshot
                # and its numeric-group fallback would unpin the pid number.
                from poller import launcher_running
                if proc is not None and launcher_running(proc):
                    log.info("Scheduled scan deferred — the previous scheduled scan "
                             "is still running (pid %s)", proc.pid)
                elif _other_scan_running():
                    log.info("Scheduled scan deferred — another scan is running; "
                             "retrying within this hour")
                elif _restore_holds_admission(cfg):
                    # Round-5 fix 3: the child would only exit 6 (deferred)
                    # and the slot would be lost; keep it and retry.
                    log.info("Scheduled scan deferred — a database restore is in progress; "
                             "retrying within this hour")
                elif not _scan_lock.acquire(blocking=False):
                    log.info("Scheduled scan deferred — another trigger is already starting")
                else:
                    try:
                        # Tracked launch (round-3 fix 5): registered with the
                        # poller's shutdown, own session. Non-blocking: a long
                        # scan must not stall this loop.
                        from poller import spawn_scanner
                        new_proc = spawn_scanner(
                            [sys.executable, SCANNER, "--scan"], cfg.LOG_FILE,
                            "scheduled full scan")
                        if new_proc is None:
                            log.info("Scheduled scan not started — shutdown in progress")
                        else:
                            _scan_proc = new_proc
                            # Consume the slot ONLY after the launch succeeded
                            # (round-3 fix 7): a failed launch is retried
                            # next minute within the same hour.
                            fired.append(slot)
                            log.info("=== Scheduled scan started (schedule=%s, hour=%d, pid=%d) ===",
                                     schedule, now.hour, _scan_proc.pid)
                    except Exception as e:
                        log.error("Could not start scheduled scan: %s — retrying within this hour", e)
                    finally:
                        _scan_lock.release()

            # Find next scheduled hour for logging
            future = [h for h in hours if h > now.hour]
            next_h = future[0] if future else hours[0]
            if next_h <= now.hour:
                mins_to_next = (24 - now.hour + next_h) * 60 - now.minute
            else:
                mins_to_next = (next_h - now.hour) * 60 - now.minute
            log.debug("Next scheduled scan in ~%d minutes (hour %d)", mins_to_next, next_h)

        except Exception as e:
            log.error("Scheduler error: %s", e)

        time.sleep(60)  # check every minute


def run_web():
    from web.server import app, init_db
    init_db()   # create/migrate schema once, at startup
    cfg = Config()
    log.info("Web UI starting on %s:%d", cfg.WEB_HOST, cfg.WEB_PORT)
    app.run(host=cfg.WEB_HOST, port=cfg.WEB_PORT, threaded=True, use_reloader=False, debug=False)


if __name__ == "__main__":
    cfg = Config()
    os.makedirs(cfg.BASE_DIR,   exist_ok=True)
    os.makedirs(cfg.OUTPUT_DIR, exist_ok=True)

    # SIGTERM/SIGINT (and interpreter exit) kill and reap the poller's
    # scanner process groups instead of leaving them orphaned.
    from poller import install_signal_cleanup
    install_signal_cleanup()

    for target, name in [
        (run_poller,            "poller"),
        (run_midnight_scheduler,"scheduler"),
    ]:
        t = threading.Thread(target=target, name=name, daemon=True)
        t.start()

    run_web()
