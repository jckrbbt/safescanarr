# Safe Scanarr

Safe Scanarr is a self-hosted media monitoring tool for parents who run automated media servers and want to keep their kids' libraries free from inappropriate content.

When new media is added (or when existing media changes), Safe Scanarr automatically scans it for explicit material using local on-device detection (nothing leaves your server). Each file gets a contact sheet for visual review and is sorted into one of four states: approved, pending review, quarantined, or rejected. Confidence thresholds are configurable, allowing low-risk content to be approved automatically, high-risk content to be quarantined or removed, and anything in between to be flagged for manual review.

It is designed to assist regular review, not replace it.

---

## Disclaimer

Safe Scanarr is intended to help monitor automated media libraries for potentially inappropriate content. It is not a substitute for regular manual review by a responsible adult.

Detection may produce both false positives and false negatives. No automated detection system should be relied upon as a complete safeguard. The user is solely responsible for all content on their system and for ensuring their media library is appropriate for their intended audience.

---

## Features

- Automatic NSFW detection runs locally on your server; no data is sent anywhere
- Configurable detection profiles (Conservative, Balanced, Aggressive, Custom)
- Zone-based handling: auto-approve clean content, flag ambiguous content for review, quarantine or reject high-risk content (a scan always quarantines — a move; permanent deletion is a separate operator action, `delete_on_reject`)
- Four-tab UI: Review, Approved, Quarantine, Rejected
- Quarantine: suspicious files are moved rather than deleted immediately, giving you a chance to review before permanently removing
- Lightbox viewer with keyboard navigation and per-item actions, presented as a swipeable bottom sheet on mobile
- Mobile-friendly UI: bottom navigation with live badges, bottom-sheet modals, 44px touch targets, and keyboard shortcuts
- Webhook notifications for quarantine and reject events (Discord, Slack, Ntfy, Gotify, Home Assistant, etc.)
- Arr integration: polls for new imports and blocklists rejected releases by marking the original grab as failed (requires `delete_on_reject`)
- Scheduled scans as a safety net for anything missed
- Docker: single container, runs alongside your existing stack

---

## Quick Start

```bash
git clone https://github.com/jckrbbt/safescanarr.git
cd safescanarr
```

Edit `docker-compose.yml` to mount your media folders, then:

```bash
docker compose up -d --build
```

Open **http://yourserver:8666** and complete the first-run setup to choose a password or token.

> **Upgrade note for 1.0.5:** the default web port was changed from 8686 to 8666. If you are running bare-metal without `WEB_PORT` set, update your bookmarks.

---

## Authentication

Safe Scanarr supports two authentication methods, chosen during first-run setup:

* **Password**: recommended for browser use. The password is hashed with `pbkdf2:sha256` and stored in `data/config.json`. It cannot be recovered, only reset.
* **Security token**: recommended for scripts, API clients, and Docker. During setup the token is generated in your browser (never sent from the server) and displayed once with a copy button; it is stored exactly as shown, so what you save is what works. Use it via `X-Auth-Token` or `Authorization: Bearer` on API calls.

### Staying signed in

The login page offers a **Remember me on this device** checkbox. When checked, the session lasts 30 days from the moment you sign in (an absolute expiry — it is never extended by activity) and is backed by a server-side record, so remembered devices can be signed out remotely:

- Signing out on the device forgets it.
- Config → **Sign out other devices** signs out every other browser and device (including remembered ones) while keeping the current one signed in.
- `python3 -m web.authtool revoke-sessions` signs out everything, including the device you run it from.
- Changing the password or token, or resetting auth and running setup again, signs out all devices.
- Restoring a database backup signs out every remembered device — including devices already present in the backup — except the restoring operator's own still-live session.

The lifetime is controlled by `remember_me_days` in `data/config.json` (default 30; set it to `0` to disable the feature). It is config-file only — there is no environment override — and changes take effect after a restart. Only check "Remember me" on devices you trust, and serve Safe Scanarr over HTTPS, setting `SS_COOKIE_SECURE=1` so the session cookie is marked `Secure`.

### Environment overrides

| Variable | Description |
|---|---|
| `SS_TOKEN` | Shared token; forces token mode and overrides any stored token |
| `SS_PASSWORD_HASH` | Pre-set password hash for declarative deployments |

### Recovery

If you lose access, run as the service user:

```bash
python3 -m web.authtool status           # show current auth method and state (no secrets)
python3 -m web.authtool reset            # return to first-run setup
python3 -m web.authtool set-password     # prompts for a new password
python3 -m web.authtool set-token --show # set a new token and print it
python3 -m web.authtool revoke-sessions  # sign out all web sessions on every device
```

### Login throttling

Failed login and setup attempts are throttled per IP address: 10 failures trigger a lockout with exponential backoff (1 minute doubling, capped at 1 hour). The lockout is keyed on the connecting IP as the server sees it. If multiple users access Safe Scanarr behind the same reverse proxy or NAT gateway, they all share one IP, so one person's failed attempts can lock everyone else out. Run Safe Scanarr directly on your LAN, or give each site a dedicated proxy, if that is a concern.

Remembered ("Remember me") sessions are never throttled — the throttle only applies to login and setup attempts.

**Note:** upgrading to 1.0.5 introduces an independent `session_secret`, which invalidates existing sessions once. You will be asked to sign in again.

---

## Configuration

Only two environment variables are required in `docker-compose.yml`:

| Variable | Default | Description |
|---|---|---|
| `BASE_DIR` | `/opt/safescanarr/data` | Where config, database, logs, and contact sheets are stored. **Trust boundary:** config and database locking is only as trustworthy as this directory — it must be owned by the SafeScanarr user and not writable by any other local account. **Filesystem requirement:** it must be on a local filesystem with working `flock` (ext4, xfs, btrfs, overlayfs, …). The scan locks and the scan/restore admission barrier live in `BASE_DIR/scan-locks`; **NFS is not supported for them** — `flock` on NFS depends on client, server and export options: it may fail (`ENOLCK`/`EIO`: scans exit 7 and database restores answer 503, both with the errno) or, worse, be merely local to one client, which is **not detected** and would not exclude scanners on another host. Treat NFS as an unsupported deployment condition for this directory, not something the application can notice. Lock files are never deleted. |
| `WEB_PORT` | `8666` | Web UI port |

All other settings are managed from the Config page in the UI and saved to `./data/config.json`. Two poller tuning keys are config-file only (edit `config.json`; the poller picks them up on its next cycle, no restart needed): `max_concurrent_scans` (scanner processes the poller runs at once, default 2, 1–8) and `poll_max_pages` (default 20, 1–200). `poll_max_pages` caps the history pages of one *walk* per event type: each page is 100 records (50 on a stream's very first poll, which fetches one page only); when a walk went past page 1 it is repeated from page 1 up to two more times, each walk again capped at `poll_max_pages`, so one cycle requests at most `3 × poll_max_pages` pages per event type. An arr that caps `pageSize` lower than requested echoes the cap and the cap counts as a full page. `polling_enabled` is accepted for compatibility but not consulted: the poller runs whenever the arr API keys are set.

---

## How scans are run and supervised

- Every scanner (`scanner.py`) that Safe Scanarr itself launches runs as a child process in its own session, whichever launcher started it: the poller's queue, the scheduled full scan, the **Scan** button (`POST /api/scan`) or a UI requeue. A `scanner.py` you invoke directly from a shell is not tracked by the poller (it still takes the same per-file lock and admission claim). One lock per resolved file (and one for a whole-library scan) under `BASE_DIR/scan-locks` prevents two scans from processing the same file; only a *contended* lock is "busy" (the scan is re-scheduled without counting an attempt). Any other lock error — `ENOLCK`, `EIO`, a read-only or missing `BASE_DIR` — is a real failure: the scan exits 7, the errno is logged, and the poller retries that item with backoff like any other failure instead of deferring it silently forever.
- **Scan/restore admission barrier.** Every scanner and every writer that changes scan state (queue children, CLI, scheduled/manual/requeue launches, the poller's history commit, dispatcher outcomes and missing-file sweep, and the UI's approve/reject/quarantine/requeue/purge/clean actions) holds a *shared* claim of `BASE_DIR/scan-locks/admission.lock` for the duration of that work; a database restore takes the *exclusive* claim — waiting up to 30 s for shared claims to drain, then refusing with 409 if scanners are still mid-work (the refusal names what holds the barrier — another restore's exclusive claim, or the shared claims of scanners and scan-affecting writers; only in the latter case, and only under a shared claim of its own, it writes the *advisory* `poller_pause_until` hint asking the dispatcher to hold new launches for two minutes so they drain — what defers a scanner during a restore is the exclusive claim, never the pause) — and holds it from before its preflight through publication. A scanner that starts during a restore cannot get its shared claim and exits 6 (deferred) without touching a row or a file — and it takes that claim *before* it opens its database (the open itself creates tables and runs migrations), as do the poller's handle and the missing-file sweep. The manual **Scan** button holds the shared claim across its launch and answers `deferred` (409, "deferred: a database restore is in progress") instead of a launch — no child is launched, no PID is written, and the UI shows the message; the scheduler probes the barrier first and keeps its slot unconsumed while a restore holds it. When it does launch, the answer is `spawned`, not `started` (round 6): the claim is released with the response and the child takes its own when it runs, so a restore that takes the barrier in between defers the child (exit 6) — the launch is all the route can honestly promise, and the status endpoint says what really runs; the PID the launch writes is a launch marker, not proof of a running scan, and the button follows the status endpoint (round 7: the UI no longer switches to "Stop" on the launch alone, and a Stop refused by a restore is shown, not swallowed). The scan that really holds the full-scan lock registers ITSELF — its pid and a fresh token — as the active scan (round 8): the status endpoint and Stop key on that registration, never on the launch marker (a newer marker never revives the scan a Stop just asked to stop, and a status read during a restore never reports an unverified or stale value as running), and the scan's stop polling keys on its own token. The scan-status and scan-stop routes read, check and clear the registration in one admitted operation and clear only the token they actually observed (a newer registration published meanwhile is not erased); their PID writes take the shared claim too, and the requeue route takes it *before* any database or source lookup, so during a restore it answers an explicit `deferred` rather than a 404/409 the operator cannot tell from a missing record. A writer under the claim checks that its handle is still the live database (a restore replaces the file) and never publishes old work on a replaced one. A lock storage that cannot be used is reported as 503 with the errno. The `restore_in_progress` marker and the `/proc` sample of `scanner.py` processes are diagnostics only; two checks still refuse a restore outright — the lock probe for scanners of an older build (which take no claim) and the stored scan pid while it names a live scanner (stop the scan first).
- **Background scans never delete media.** Every scan SafeScanarr runs on its own — a queue child, the scheduled or CLI full scan, an arr-triggered `--file` scan, a UI requeue — carries a "rejected" verdict out as a quarantine *move* (reversible), even with `delete_on_reject` enabled; the log then says that the permanent deletion needs an operator action. Permanent deletion (with the arr blocklist/re-search flow) happens only from the **Reject** button and from the stale-quarantine auto-reject you configured, and only while the file is still the version that was analyzed — a file replaced since the scan, or a record without a scan hash, is quarantined instead of deleted. The arr side of a rejection is separate from the media delete (round 8): the *arr file deletion* is conditional on an actual proven move — **version-bound move provenance**, the record (`moved_at`, the moved version's sampled hash and size, the destination) that only a completed, verified move by SafeScanarr writes — plus an arr file record naming the exact normalized path with a KNOWN size equal to the analyzed one, plus a newest import history record that names that very file in every service-specific id field it carries (`episodeFileId`/`movieFileId`, and the generic `fileId`). A source-retained or copy-only quarantine, a stale quarantine path, or a merely absent file never counts, and a history that is unavailable, `None` or malformed withholds everything rather than passing as empty. Without proof, or without a known analyzed size, the flow is metadata-only (mark the grab failed / blocklist / search — acting on the download, not on the library file) and the report says the deletion was withheld. A basename match never authorizes anything — there is no basename fallback on any destructive path. This flow is version-specific: it was validated against the Sonarr/Radarr versions available during development, and other versions may name other fields.
- **Actions are bound to the analyzed version; a source is removed only through an owned aside.** A scan holds the file's per-path lock for its whole work and opens the file once; that descriptor is kept until the action is over: the fingerprint and the sampled hash are read through it, it is re-verified immediately before the move, and the moved file's hash is verified right after it. The move itself follows a strict contract: the destination name is taken with a no-replace primitive ONLY (round 8) — `renameat2(RENAME_NOREPLACE)` where the kernel and filesystem provide it, else `link()` + `unlink()` of the source name SafeScanarr owns; a filesystem that offers neither makes the publication FAIL with the captured file preserved instead of falling back to an overwrite-capable step (the round-6/7 zero-byte reservation that was renamed over is gone: a placeholder can cease to belong to the operation) — any cross-device copy is made **from the pinned descriptor** into a unique staging file (hash of the full source path plus a random suffix — never a bare basename), fsynced and hash-verified *before* publication; the source is never removed through a check-then-unlink on its live name (round 7). Instead its name is first *captured* by one atomic rename to an aside in the same directory (`.safescanarr-aside.<hash of path>.<random>`), the capture is verified to be the analyzed file (same inode as the pinned descriptor, same size/mtime, same sampled hash), the copy is made from the captured file's descriptor, published, and only then — we own it, nothing else writes to it — is the aside unlinked. A captured *replacement* (somebody else's live media that took the name before the capture, not the analyzed bytes) is put back under no-replace semantics — never over a newer arrival, as `name (arrived-during-move).ext` when the name was taken meanwhile — and nothing is published; the name it is put back from is vacated and never touched again by that operation (round 8). A same-filesystem move publishes the file the same no-replace way and verifies its inode, fingerprint and sampled hash; a mismatch is put back by the same rule (`ACTION-ROLLBACK`). A new file that takes the source name while the analyzed one sits in the aside is left in place, the verified copy is kept in quarantine, and the row is marked `error` (`replacement_arrived_during_move`) for a re-scan; a read-only source directory (no capture possible) is the copy-only path, `source retained`. **Any failure after the capture of the analyzed file — a copy error, a verification failure, a refused publication, an aside that cannot be unlinked — PRESERVES it under its recovery name** (round 8; round 7 rolled it back): nothing is published, the error, the log and the row name the path (`media_path` says where the bytes are, and an approval restores them from there), and no put-back that could collide is attempted. A deletion by Reject or the stale auto-reject uses the same capture: the name is moved to the aside, the capture is verified, only the verified aside is removed, and a replacement is put back; an aside that cannot be unlinked is preserved and named like any other. An operator approval recorded after the capture and before the unlink wins (round 8): the verified file is put back, nothing is deleted, and the approval is delivered with the media present. Approve **never deletes a quarantine copy** (round 8): a source-retained copy is, with the media in place verified to be the same analyzed version (size, mtime within 1 s, full sampled hash, and the path still naming that inode — all through one open descriptor), marked *redundant* and kept — shown as "redundant copy kept at <path>" — until the separate *Remove redundant copy* action removes it, which re-verifies the media in place under the per-path lock with the descriptor held through the deletion (a replacement landing during the removal cancels it); a media-in-place that is not the analyzed version keeps the copy and fails the approval. One honest limit, stated precisely: vcsi and the NSFW decoder are external tools that read the *mutable pathname*, not the pinned descriptor — the analysis is only guaranteed for the path's contents at the analyzed fingerprint, and the pre-move re-verification plus the post-move verification are what catch a replacement; a replacement whose first and last 1 MiB and size/mtime all equal the analyzed ones is indistinguishable from it (sampled identity, not the exact bytes). A decision recorded while a scan holds the file is recorded in the database at once as a PENDING intent (verb, revision, version fingerprint) and delivered when a scan or the route next holds the file's per-path lock — never refused, never dropped, never overwritten (rounds 7/8): the UI's approve/reject/quarantine request returns 200 with `applied:false, queued:[…]`, and the scan — seeing the row's revision move — discards its automatic result and carries the recorded intent out itself (bound to its exact verb, revision and version, never a stale verb plus a fresh revision). A delivery can still fail or end unapplied: that is persisted (`failed`/`pending` with the reason), recorded on the row (errors table, a notice on the item, the log) and reported in the response, never acknowledged as completed. The *completion* is a separate, conditional write on exactly that intent, so a newer decision recorded meanwhile is never overwritten by an older one's completion — it is kept and delivered next — and the media's actual location (`media_path`: the quarantine copy, the original path, a restored sibling or a preserved recovery name) is reconciled on the row even when the completion declines, so a moved copy cannot end up untracked. The 409s left are a database restore in progress, a refused requeue launch, and a decision that failed or was not recorded as completed (reported with its reason). An approval restores quarantined media to the *original* path, or — when a new arrival occupies it — to `name (restored).ext` with the actual path reported in the response. An approval cannot reverse a deletion. Zero successfully analyzed frames is an analysis failure (`status='error'`, exit 4), never a clean verdict.
- The poller's dispatcher (reaping finished children, enforcing timeouts, starting ready queue items) runs on its own thread, separate from the arr history walks (HTTP) and from the missing-file sweep (filesystem stats), so those never delay it. Its tick is *budgeted*, not hard-bounded: the tick's own config read and SQLite work run before supervision, and a launch's path revalidation may stat a slow mount — a hung mount delays that tick's launches *and* the next tick (the loop sleeps only after the tick returns), so reaping and timeouts of other children are delayed by up to that; a handle that cannot be opened under a restore idles the tick. The reap/timeout pass and the shutdown hold one lifecycle lock, so no child is ever reaped, signalled or closed by two threads at once — and (round 6) a job's removal from the registry transfers exclusive ownership to its remover, whose fd close also happens under that lock, so the same fd can never be closed by two owners; the scheduler's "is the previous scheduled scan still running" check goes through the same owner (`launcher_running`), never a raw `poll()` that could reap a leader in the window between the shutdown's alive-snapshot and its numeric-group fallback. Timeouts, retries and `SCAN-MISS` apply to *queue* children only; scheduled, manual and requeue children are tracked for shutdown, not supervised for runtime.
- A queue child that exceeds `2 × vcsi_timeout_seconds + 900` seconds gets its **whole process group** SIGKILLed (scanner, vcsi, ffmpeg) — through the pidfd opened at spawn with `PIDFD_SIGNAL_PROCESS_GROUP` where the kernel has it (Linux 6.9+, detected on first use), which is safe before and after the leader is reaped; where the kernel lacks that flag, by numeric group id only *before* the leader is reaped, and never after — then the leader is reaped with a short bounded wait, and its slot stays reserved until it has really exited. Descendants are **best effort**: `vcsi`/`ffmpeg` are signalled as members of the group, but a descendant that outlives its reaped leader is reparented to init, and a process stuck in uninterruptible I/O (D state) cannot die until its syscall returns — such a child keeps its slot until the kernel releases it. Safe Scanarr is not a subreaper: in Docker, orphaned descendants are reaped by PID 1 only if it is an init that reaps (`docker run --init`, Compose `init: true`, or an image with such an init); otherwise they stay as zombies until the container stops.
- On SIGTERM/SIGINT and at exit the poller first stops admitting new scans, then SIGKILLs every tracked child (queue, scheduled, manual, requeue), waits a bounded time for them, and asks the sweep thread to stop, joining it for whatever budget remains (one blocked in a filesystem call may outlive the join and exits with the process). The signal handler only *requests* the shutdown; one owner thread performs it, waiting for a launch that is mid-registration to complete so its child is in the snapshot; closing admission is final — a later startup does not reopen it. Ordinary launcher children that exit on their own are reaped on the next dispatch tick; the shutdown and the dispatch tick never operate on the same child (one lifecycle lock). Launches requested during a shutdown are refused (HTTP 503 from the UI endpoints, also from `/api/scan` when a scan is still running).

---

## Detection Zones

Three thresholds control what happens when content is detected:

```
Low risk ---- Auto-approve ---- Review ---- Quarantine ---- Auto-reject ---- High risk
```

| Zone | Behavior |
|---|---|
| Below auto-approve | Approved automatically, no review needed |
| Between auto-approve and quarantine | Goes to the Review queue for manual decision |
| Between quarantine and auto-reject | Video moved to quarantine folder |
| Above auto-reject | Video rejected → moved to quarantine (reversible); a scan never deletes — see *How scans are run and supervised* |

Four built-in profiles are available in Config under NSFW Detection. Custom mode allows free-form threshold editing.

---

## Tab Overview

- **Review:** New files awaiting your decision, with higher-risk items sorted to the top
- **Approved:** Confirmed clean files with their contact sheets. An item whose quarantine copy an approval kept as *redundant* ("Redundant copy kept at <path>") has a **Remove redundant copy** button: the media in place is verified once more right before the copy is removed; otherwise the copy is kept. **Re-queue** re-analyses a file and regenerates its sheet (`scanner.py --file … --force-requeue`): the record stays, and when the bytes are still the ones a verdict was recorded for, that verdict is kept — the fresh confidence and flag are recorded, nothing is moved; different bytes go through the zones as new media. A launch refused during shutdown or failed leaves the record untouched.
- **Quarantine:** Files pending your decision; Restore returns the video to its original location (or to `name (restored).ext` when a newer file occupies it — the actual path is reported), Reject rejects it (permanently deleted only if `delete_on_reject` is enabled, and only while the file is still the version that was scanned; otherwise quarantined). For a copy whose source could not be removed ("Copied - source still in place"), Approve verifies the media in place and marks the copy redundant — it is kept, never deleted automatically; remove it from the Approved tab when you no longer need it.
- **Rejected:** Audit log of permanently removed files, with contact sheets available for review

---

## docker-compose.yml

```yaml
services:
  safescanarr:
    build: .
    container_name: safescanarr
    restart: unless-stopped
    ports:
      - "8666:8666"
    volumes:
      - ./data:/opt/safescanarr/data
      - /your/media/path:/mnt/media
    environment:
      - BASE_DIR=/opt/safescanarr/data
      - WEB_PORT=8666
```

Media folders must not be mounted read-only for quarantine and delete features to work.

---

## Updating

```bash
git pull
docker compose up -d --build
```

The database migrates automatically on startup. No manual steps required.

---

## Limitations

- Arr blocklisting requires `delete_on_reject` to be enabled and runs on the operator's Reject and the stale-quarantine auto-reject. It marks the original grab as failed, so it needs that grabbed history record to still exist in the arr; a manually imported file has no grab to mark, and a trimmed history cannot be blocklisted. Version-specific arr behaviour was validated against the installs available during development, not every release.
- A different indexer's copy of the same content can still be returned by an arr search; Safe Scanarr only blocks the specific rejected release.
- Files added to the library without a new-download import (manual import of a file already inside the series/movie folder, "Rescan", files copied in directly) usually produce no arr history the poller can act on; only a full scan detects them — the Scan button, `scanner.py --scan`, or the scheduled scan (`scan_schedule_enabled`, off by default). The next full scan picks up such files only if that run actually completes and its walk discovers the path — a run that loses the full-scan lock, is stopped early or cannot reach the mount picks up nothing, and a launch that succeeds but then loses the lock skips that run and is not retried; it does not promise a time bound (the scheduled backstop is off until enabled) and it takes the same sampled-hash and unchanged-file shortcuts, so a same-fingerprint replacement is not among them (see below).
- **The history poller is best-effort within `poll_interval_seconds`, not a guarantee.** The cursor advances past records the poller could not queue (the page cap, or paths outside `watch_folders`). On an arr that pages history by `date` with no id tie-break (as the Sonarr v4 and Radarr versions checked do), OFFSET paging is not a snapshot and records can be **permanently** missed, not just delayed: (1) a history row the arr **deletes** while a walk is in progress shifts every later page up by one, so the walk skips a *surviving* row and the cursor still advances past it; (2) **date skew or an inversion** between pages can make a page look "already acknowledged" while newer ids sit behind it; (3) a row **inserted with an older date** below page 1 (a late-arriving import or rename) is never reached by a walk that starts at page 1 and stops at the first old page. The poller re-walks from page 1 (bounded) and dedupes by id, which *can* recover rows that move between walks of one poll, but it cannot prove a snapshot, and an overflow line's `proven`/`uncertain` classification rests on the final walk's stop page and the server's reported total — not on proof of unseen new ids. **The scheduled full scan (`scan_schedule_enabled`) is a best-effort backstop, with one limit: it cannot recover a same-fingerprint replacement.** A replacement whose size and mtime match the previous version (within 1 s) is skipped by the full scan's fingerprint shortcut; an arr import/rename event for it permits re-analysis but does not guarantee it (a verdict recorded for the same sampled content suppresses the action). Neither path is a guaranteed recovery of every surviving file. A path that is outside every watch folder at poll time is counted in the `history poll:` summary and never re-fetched.
- **The scheduled full scan makes at most one *successful spawn* per remembered local (date, hour) slot** — not a guaranteed completion, and not exactly one run: the last 8 slots are remembered in memory (a restart forgets them), a failed launch does not consume the slot (retried every minute within the hour), a busy slot (another full scan running, or a database restore holding the admission barrier) is deferred every minute and, if still busy at the end of the hour, missed rather than queued for later; a DST-skipped hour has no slot; a DST-repeated hour is one slot. The history is not persisted, so a restart inside a slot that already fired may run that slot again — sequentially, since the full-scan lock still prevents two concurrent library scans — and a spawned child can still defer (exit 6) if a restore takes the barrier after the launcher's probe.
- **"Missing files" records** are labelled only on a trusted watch root (its mount identity — the *visible* mount of the opened root directory: its mount id read from the kernel (`/proc/self/fdinfo`) and looked up by id in `/proc/self/mountinfo`, giving device, mount point AND mount id, so a remount or a same-device bind mount at the same point is a new identity; never a longest-path/highest-id guess over the table, which a later mount on an ancestor shadows — must have been seen consistent for three sweeps (round 7; needs a kernel that exposes the mount id in fdinfo, Linux 3.15+ — otherwise no root is trusted and nothing is labelled or removed); the `st_dev` heuristic applies only when mountinfo is unreadable, which is a weaker check; a changed identity starts over and also clears that root's missing candidates). A label additionally requires **backing-mount evidence recorded while the media was present** (round 6): the mount backing each path is written down by the scan that analyzed it and refreshed by every sweep observation of a present file, carried forward to the label — so an outage of a nested backing mount is judged against the mount that *verifiably backed the media when it was last seen*, never against the mount table's guess at an already-absent path. Since round 8 that evidence is read from the media's own open descriptor (the scan's pinned one, or one opened on the exact object for the sweep — open, fstat, mount lookup on that descriptor), never from the nearest existing ancestor: the ancestor lookup only decides which mount an *absent* path lies on today, an indeterminate error (EACCES/ESTALE/EIO) or a path that is gone produces no evidence, and mount options are not part of the identity (none of them changes which objects a path resolves to). Without prior evidence (a file never seen present by this build) nothing is labelled, and a label written by an earlier round of the 1.0.12 work (before the mount id was part of the identity) authorizes nothing on either cleanup route — it is never re-labelled from absence and stays until the file is seen present again or you remove it by hand. Last-good evidence is never replaced by absence (round 7): an unreadable scan-time mount table or an indeterminate identity keeps the previous value, and a library that was remounted has its missing labels *voided inert* — the date is cleared, the evidence is kept, nothing is re-derived from the current mount table — so those records are refused at cleanup ("missing since unknown") until their files return. **Removal is separate and destructive, so it is gated harder:** "Purge missing records" and "Clean Database" remove a `missing` record only when the row has been missing for 7 days, is confirmed gone again at that moment, its deepest matching watch root is still trusted (its identity read from mountinfo — the `st_dev` fallback never suffices for cleanup), **and that root contains an operator-created sentinel file named `.safescanarr-root` on the folder's own mount** — the actual visible mounts of the opened folder and the opened sentinel file are read and must be the same one, which `st_dev` alone cannot prove for same-device bind mounts (create it once by hand in each watched folder — without it nothing is ever removed, and the UI names the fix). In addition the mount backing the record's path — read the same way, from the opened object or its nearest existing ancestor when the file is absent — must still be the one recorded as evidence while the media was present, compared as a full identity, and must be the watch folder's own mount *instance* (round 7: device alone let a same-device nested mount through): a path on a nested mount inside a watch folder is kept with a reason telling you to configure that mount as its own watch folder with its own sentinel, and a nested mount that went away — every file under it gone at once while the parent keeps its sentinel — authorizes nothing, before the first label, between observations and after it. The check is repeated under the per-path lock right before the record is removed. The purge request carries the exact rows you confirmed — `{path, revision, incarnation}` from the missing list you saw, the incarnation being a row identity created when the record was inserted and never reused — and the server removes only exact matches: anything not confirmed, a row that changed since you saw it, a *different* record that later re-occupied the same path at a recycled revision (the DELETE itself compares the row identity under the removal lock, round 8 — a different record inserted at the same path and revision between the list read and the lock is never removed), or a confirmed path no longer in the list is kept and reported with its reason (types are validated as served, never coerced). The confirmation is invalidated when the list refreshes — including a refresh that merely starts while the modal is open — and no new confirmation opens while a load is in flight (round 7); purges nothing in those cases. The refusal notice stays visible outside the collapsed section and clears on the next successful load. Purging never touches media files; of a removed record only a contact sheet owned by that one record is deleted — a sheet is not required (rejected records' sheets stay as the audit trail). Everything else is kept: **Purge** lists each kept record with its reason, while **Clean Database** — a separate, explicitly invoked operation that is *not* bound to any confirmation: it acts on every eligible missing record under the same mount, age and sentinel protection — reports only a count of kept records and skips quarantined rows. A record whose library was remounted (same mount point, new device or mount id) is voided inert as described above: kept, never purgeable under the new mount until its file is seen present again. One thing *does* retire a missing record automatically: a rename whose new path has the missing row's same sampled fingerprint (size, mtime and sampled hash) carries the old verdict over (only when the match is unique and the old path is freshly absent, decided under both records' per-path locks so an old path that reappears or a second match that appears before the lock carries nothing). The old record is then retired — it is not re-labelled if the old path reappears; a later scan of that path creates a new record. The no-sentinel rule applies to the two cleanup routes only, not to this carry.

---

## Credits

NSFW detection powered by [NudeNet](https://github.com/notAI-tech/NudeNet), an open source nudity detection library.

---

## License

Safe Scanarr is licensed under the GNU General Public License v3.0 or later
(GPL-3.0). See [LICENSE](./LICENSE) for the full license text.

NSFW detection is powered by [NudeNet](https://github.com/notAI-tech/NudeNet),
which is also licensed under GPL-3.0.
