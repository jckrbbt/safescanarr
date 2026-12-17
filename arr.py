#!/usr/bin/env python3
"""
safescanarr/arr.py v1.0.10

Sonarr/Radarr reject flow:
  1. Resolve the series/movie and file IDs — the arr's file record must
     name the EXACT normalized path (round 7: a basename match never
     authorizes anything; there is no basename fallback on any
     destructive path) and, with the analyzed size passed by the caller,
     still carry that size (round 6)
  2. Walk history to find the import record for that file — by its file
     id or its exact imported path, never by basename — BEFORE anything
     destructive: when the history event names the arr's file id, it must
     be the resolved one, otherwise nothing is deleted or blocklisted
  3. Optionally delete the file from the arr library
  4. Find the grabbed history record for the import's downloadId
  5. POST /api/v3/history/failed/{grabbedHistoryId} to mark the grab as failed
  6. Verify by reading back the blocklist (Sonarr/Radarr use US English "blocklist")
  7. Trigger a manual search unless the arr already queued an auto re-download

The arr metadata workflow (blocklist/re-search) is kept separate from the
media delete in the CALLERS (scanner.action_reject): the local deletion is
bound to the analyzed version and "moved by us"; this flow is issued only
when that holds, and is itself version-bound through expected_size.

Round 8: the DESTRUCTIVE part (deleting the arr's file record) additionally
requires version-bound move PROVENANCE from the caller — the record a
completed, verified move of exactly this version wrote — plus an arr file
record whose path and KNOWN size match and whose newest import history
record names this very file in every service-specific id field it carries
(episodeFileId / movieFileId / fileId). A history that is unavailable, None
or malformed withholds everything instead of crashing; without proof the
flow is metadata-only (the report says the deletion was withheld).

No URL literal in this file contains the string "blacklist".
"""

import json
import logging
import os
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Optional

import webhook

log = logging.getLogger(__name__)


def _url_host(url: str) -> str:
    return webhook.url_host(url)


def _request(base: str, path: str, api_key: str, method: str = "GET",
             body: Optional[dict] = None, timeout: int = 10) -> tuple:
    """Make an arr API request.

    Returns (status, data, err). status is 0 for transport errors.
    Errors are logged with method, path, host and the first 300 chars of the
    response body. One retry is performed for status 0 or 5xx.
    """
    url = f"{base.rstrip('/')}/{path.lstrip('/')}"
    data = None
    headers = {
        "X-Api-Key": api_key,
        "Accept": "application/json",
    }
    if method == "POST" and body is None:
        # urllib adds a content-type if data is not None, so keep data None and
        # rely on the explicit Content-Length header for an empty body.
        headers["Content-Length"] = "0"
    elif body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
        headers["Content-Length"] = str(len(data))

    req = urllib.request.Request(url, data=data, headers=headers, method=method)

    attempts = 0
    while True:
        attempts += 1
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                raw = r.read()
                status = r.status
                data_out = json.loads(raw) if raw else {}
                return status, data_out, None
        except urllib.error.HTTPError as e:
            status = e.code
            raw = e.read()
            try:
                text = raw.decode("utf-8", errors="replace")
            except Exception:
                text = str(raw)
            if len(text) > 300:
                text = text[:300] + "…"
            host = _url_host(url)
            log.warning("Arr API request failed: method=%s path=%s host=%s status=%s body=%s",
                        method, path, host, status, text)
            if attempts == 1 and (status == 0 or 500 <= status < 600):
                continue
            return status, None, f"HTTP {status}: {text}" if text else f"HTTP {status}"
        except Exception as e:
            host = _url_host(url)
            log.warning("Arr API request failed: method=%s path=%s host=%s error=%s",
                        method, path, host, e)
            if attempts == 1:
                import time
                time.sleep(2)
                continue
            return 0, None, str(e)


def _valid_provenance(provenance, file_path: str, expected_size) -> "str | None":
    """None when *provenance* is PROOF that SafeScanarr moved the analyzed
    version of *file_path* (a completed, verified move wrote it: moved_at,
    the version's scan_hash and size, and the destination — None for a
    verified deletion), else the reason it is not (round-8 fix 2)."""
    if not isinstance(provenance, dict):
        return "no version-bound move provenance was given"
    if not isinstance(provenance.get("moved_at"), str) or not provenance["moved_at"]:
        return "the move provenance has no moved_at"
    if not isinstance(provenance.get("scan_hash"), str) or not provenance["scan_hash"]:
        return "the move provenance has no version fingerprint"
    size = provenance.get("size")
    if isinstance(size, bool) or not isinstance(size, int):
        return "the move provenance has no known size"
    if expected_size is not None and size != expected_size:
        return f"the move provenance is for size {size}, not the analyzed {expected_size}"
    dest = provenance.get("destination")
    if dest is not None and (not isinstance(dest, str) or not dest):
        return "the move provenance has a malformed destination"
    return None


def reject_in_arr(file_path: str, cfg, *, delete_file_in_arr: bool = False,
                  expected_size=None, provenance=None) -> list:
    """Run the reject flow against every configured arr service.

    *expected_size* (round-6 fix 2) is the analyzed version's size from the
    row that carried the verdict: with it, the arr's own file record is
    consulted BEFORE anything is issued — when the arr no longer holds a
    record matching the analyzed path AND size, the flow is skipped with a
    report reason (the arr has already moved on to a different file at that
    path; deleting or blocklisting THAT record would act on the wrong
    file).

    *provenance* (round-8 fix 2) is the ONLY thing that authorizes the
    destructive part: ``delete_file_in_arr`` deletes the arr's file record
    only when the caller hands over version-bound move provenance — the
    record a completed, VERIFIED move of exactly this version wrote — and
    the analyzed size is known. Without it the flow is METADATA-ONLY (mark
    the grab failed / blocklist / search, which act on the download, not
    on the library file); the report says the deletion was withheld and
    why. Withhold whenever identity or provenance is indeterminate.

    Returns a list of report dicts, one per configured service.
    """
    reports = []
    services = []
    if cfg.SONARR_API_KEY:
        services.append(("sonarr", cfg.SONARR_URL, cfg.SONARR_API_KEY))
    if cfg.RADARR_API_KEY:
        services.append(("radarr", cfg.RADARR_URL, cfg.RADARR_API_KEY))

    if not services:
        log.info("No arr services configured; skipping arr reject flow")
        return reports

    for service, base, api_key in services:
        report = _reject_in_service(service, base, api_key, file_path, cfg,
                                    delete_file_in_arr=delete_file_in_arr,
                                    expected_size=expected_size,
                                    provenance=provenance)
        reports.append(report)
    return reports


# Service-specific identity fields of an import history record: Sonarr
# names its episode file as episodeFileId, Radarr its movie file as
# movieFileId; some versions also carry a generic fileId. Every field that
# is present must name the resolved file — a conflicting id is contrary
# identity evidence and withholds everything (round-8 fix 2).
_FILE_ID_FIELDS = {"sonarr": ("episodeFileId", "fileId"),
                   "radarr": ("movieFileId", "fileId")}


def _records_of(payload, what: str):
    """The list of dicts inside an arr response, or (None, reason) when the
    payload is None or not the expected shape. Validate, log, withhold —
    never iterate something that is not a list of dicts (round-8 fix 2:
    a 503 used to surface as ``None`` and crash the flow)."""
    if isinstance(payload, dict):
        payload = payload.get("records")
    if not isinstance(payload, list):
        return None, f"{what} unavailable or malformed ({type(payload).__name__})"
    for rec in payload:
        if not isinstance(rec, dict):
            return None, f"{what} malformed (a record is not an object)"
    return payload, None


def _conflicting_file_id(record: dict, file_id, service: str) -> "str | None":
    """The service-specific field of *record* that names ANOTHER file than
    the resolved *file_id*, or None when none conflicts (absent or empty
    fields are not evidence either way)."""
    target = str(file_id)
    for field in _FILE_ID_FIELDS[service]:
        for holder in (record, record.get("data") or {}):
            if not isinstance(holder, dict):
                continue
            value = holder.get(field)
            if value in (None, ""):
                continue
            if str(value) != target:
                return f"{field} {value}"
    return None


def _reject_in_service(service: str, base: str, api_key: str, file_path: str,
                      cfg, *, delete_file_in_arr: bool, expected_size=None,
                      provenance=None) -> dict:
    base = base.rstrip("/")
    norm_path = os.path.normpath(file_path)
    basename = Path(norm_path).name
    kind = "episodefile" if service == "sonarr" else "moviefile"

    report = {
        "service": service,
        "matched": False,
        "file_deleted_in_arr": False,
        "grabbed_history_id": None,
        "blocklisted": None,
        "blocklist_id": None,
        "source_title": None,
        "search_triggered": False,
        "reason": None,
    }

    # The destructive part is authorized by version-bound move provenance
    # AND a known analyzed size (round-8 fix 2). Without either, the flow
    # degrades to the metadata-only operations — never to a DELETE.
    destructive = bool(delete_file_in_arr)
    withheld = None
    if destructive:
        withheld = _valid_provenance(provenance, norm_path, expected_size)
        if withheld is None and expected_size is None:
            withheld = "the analyzed size is not on record"
        if withheld is not None:
            destructive = False
            report["delete_withheld"] = withheld
            log.warning("%s: arr file deletion withheld (%s); metadata-only flow",
                        service.capitalize(), withheld)

    if service == "sonarr":
        series_id, series_path = _resolve_series(base, api_key, norm_path)
        if series_id is None:
            log.warning("Sonarr: no series found for %s", file_path)
            report["reason"] = "no series found"
            return report
        report["series_id"] = series_id
        file_id, file_size = _resolve_sonarr_file_id(base, api_key, series_id, norm_path)
        if file_id is None:
            log.warning("Sonarr: no episode file found for %s", file_path)
            report["reason"] = "no episode file found"
            return report
        parent_id, episode_ids = series_id, None
        history_url = f"/api/v3/history/series?seriesId={series_id}&eventType=3"
    else:
        movie_id, movie_path = _resolve_movie(base, api_key, norm_path)
        if movie_id is None:
            log.warning("Radarr: no movie found for %s", file_path)
            report["reason"] = "no movie found"
            return report
        report["movie_id"] = movie_id
        file_id, file_size = _resolve_radarr_file_id(base, api_key, movie_id, norm_path)
        if file_id is None:
            log.warning("Radarr: no movie file found for %s", file_path)
            report["reason"] = "no movie file found"
            return report
        parent_id, episode_ids = movie_id, []
        history_url = f"/api/v3/history/movie?movieId={movie_id}&eventType=3"
    report["file_id"] = file_id

    # Round-6 fix 2: with the analyzed size on record, the arr's file
    # record must still match it — otherwise the arr is describing a
    # different file at this path and neither its deletion nor the
    # blocklist of its import's grab may be attempted. Round 8: the arr
    # record's size must itself be KNOWN (an int) for anything destructive
    # — an unknown size is indeterminate identity, not a match.
    if expected_size is not None and file_size != expected_size:
        report["reason"] = (f"the arr file record for {basename} (size {file_size}) "
                            f"does not match the analyzed size ({expected_size}); "
                            "nothing was deleted or blocklisted")
        log.warning("%s: %s", service.capitalize(), report["reason"])
        return report
    if destructive and (isinstance(file_size, bool) or not isinstance(file_size, int)):
        destructive = False
        report["delete_withheld"] = f"the arr file record's size ({file_size!r}) is not known"
        log.warning("%s: arr file deletion withheld (%s)", service.capitalize(),
                    report["delete_withheld"])
    report["matched"] = True

    if service == "sonarr":
        status, episodes, _ = _request(
            base, f"/api/v3/episode?seriesId={series_id}&episodeFileId={file_id}", api_key
        )
        episode_ids = [e["id"] for e in (episodes or []) if isinstance(e, dict) and "id" in e]

    # Round-7 fix 2: the history event is consulted BEFORE anything
    # destructive. When it names the arr's file id, it must be THIS file's
    # id — a newest import record for another file at the same path means
    # the arr's file list and its history disagree about what sits there.
    # Round 8: every service-specific id field is checked, and a history
    # that is unavailable (non-200), None or malformed withholds everything
    # (validate, log, withhold) instead of crashing or passing as "empty".
    status, history, err = _request(base, history_url, api_key)
    records, problem = _records_of(history, "import history")
    if status != 200 or problem is not None:
        report["blocklisted"] = False
        report["reason"] = problem or f"import history HTTP {status}"
        log.warning("%s: %s for %s; nothing was deleted or blocklisted",
                    service.capitalize(), report["reason"], file_path)
        return report
    import_record, conflict = _newest_import_record(records, file_id, norm_path, service)
    if conflict is not None:
        report["reason"] = (f"the newest import history record for {basename} names {conflict}, "
                            f"not the arr file record's {file_id}; nothing was deleted or "
                            f"blocklisted")
        log.warning("%s: %s", service.capitalize(), report["reason"])
        return report

    if destructive:
        del_status, _, _ = _request(
            base, f"/api/v3/{kind}/{file_id}", api_key, method="DELETE"
        )
        if 200 <= del_status < 300:
            report["file_deleted_in_arr"] = True
            log.info("%s: deleted %s %s", service.capitalize(), kind, file_id)
        elif del_status == 404:
            log.warning("%s: %s %s already gone", service.capitalize(), kind, file_id)
        else:
            log.error("%s: failed to delete %s %s (HTTP %s)", service.capitalize(), kind,
                      file_id, del_status)
            report["reason"] = f"delete file HTTP {del_status}"
            return report

    def search(report):
        if service == "sonarr":
            _maybe_search_sonarr(base, api_key, parent_id, episode_ids, cfg, report)
        else:
            _maybe_search_radarr(base, api_key, parent_id, cfg, report)

    if import_record is None:
        report["blocklisted"] = False
        report["reason"] = "no import history record"
        log.error("%s: no import history record for %s", service.capitalize(), file_path)
        return report

    download_id = import_record.get("downloadId", "")
    if not isinstance(download_id, str) or not download_id:
        report["blocklisted"] = False
        report["reason"] = "import has no downloadId (manually imported)"
        log.warning("%s: import record has no downloadId for %s", service.capitalize(), file_path)
        search(report)
        return report

    grabbed_id, source_title, problem = _find_grabbed_record(base, api_key, download_id, service)
    if problem is not None:
        report["blocklisted"] = False
        report["reason"] = problem
        log.warning("%s: %s for downloadId %s", service.capitalize(), problem, download_id)
        search(report)
        return report
    if grabbed_id is None:
        report["blocklisted"] = False
        report["reason"] = "no grabbed history for downloadId"
        log.warning("%s: no grabbed history for downloadId %s", service.capitalize(), download_id)
        search(report)
        return report

    report["grabbed_history_id"] = grabbed_id
    report["source_title"] = source_title

    if not cfg.ARR_BLOCKLIST_ON_REJECT:
        log.info("%s: arr_blocklist_on_reject disabled; skipping blocklist", service.capitalize())
        search(report)
        return report

    if _mark_grab_as_failed(base, api_key, grabbed_id, service, report):
        _verify_blocklist(base, api_key, service,
                          series_id=parent_id if service == "sonarr" else None,
                          movie_id=parent_id if service == "radarr" else None,
                          source_title=source_title, file_path=file_path, report=report)
    search(report)
    return report


def _resolve_series(base: str, api_key: str, file_path: str):
    """Return (series_id, series_path) for the longest matching series path."""
    status, series_list, _ = _request(base, "/api/v3/series", api_key)
    series_list, problem = _records_of(series_list, "series list")
    if problem is not None:
        log.warning("Sonarr: %s; nothing resolved for %s", problem, file_path)
        return None, None

    best_id = None
    best_path = None
    for s in series_list:
        path = s.get("path", "")
        if not isinstance(path, str) or not path:
            continue
        norm = os.path.normpath(path)
        if file_path.startswith(norm + os.sep) or file_path == norm:
            if best_path is None or len(norm) > len(best_path):
                best_id = s.get("id")
                best_path = norm

    if best_id is not None:
        return best_id, best_path

    # Fallback: parse by basename
    basename = Path(file_path).name
    status, parsed, _ = _request(
        base, f"/api/v3/parse?title={urllib.parse.quote(basename)}", api_key
    )
    series = (parsed.get("series") if isinstance(parsed, dict) else None)
    if isinstance(series, dict):
        return series.get("id"), series.get("path")
    return None, None


def _resolve_movie(base: str, api_key: str, file_path: str):
    """Return (movie_id, movie_path) for the longest matching movie path."""
    status, movies, _ = _request(base, "/api/v3/movie", api_key)
    movies, problem = _records_of(movies, "movie list")
    if problem is not None:
        log.warning("Radarr: %s; nothing resolved for %s", problem, file_path)
        return None, None

    best_id = None
    best_path = None
    for m in movies:
        path = m.get("path", "")
        if not isinstance(path, str) or not path:
            continue
        norm = os.path.normpath(path)
        if file_path.startswith(norm + os.sep) or file_path == norm:
            if best_path is None or len(norm) > len(best_path):
                best_id = m.get("id")
                best_path = norm

    if best_id is not None:
        return best_id, best_path

    basename = Path(file_path).name
    status, parsed, _ = _request(
        base, f"/api/v3/parse?title={urllib.parse.quote(basename)}", api_key
    )
    movie = (parsed.get("movie") if isinstance(parsed, dict) else None)
    if isinstance(movie, dict):
        return movie.get("id"), movie.get("path")
    return None, None


def _resolve_sonarr_file_id(base: str, api_key: str, series_id, file_path: str):
    """(id, size) of the arr's episode-file record whose path is EXACTLY
    *file_path* (normalized), or (None, None) when there is none. Round 7
    removed the basename fallback: a record for another file that happens
    to share the basename never authorizes a delete or a blocklist. The
    size is what the caller checks against the analyzed version
    (round-6 fix 2)."""
    status, files, _ = _request(
        base, f"/api/v3/episodefile?seriesId={series_id}", api_key
    )
    files, problem = _records_of(files, "episode file list")
    if problem is not None:
        log.warning("Sonarr: %s", problem)
        return None, None
    for ef in files:
        if os.path.normpath(ef.get("path") or "") == file_path:
            return ef.get("id"), ef.get("size")
    return None, None


def _resolve_radarr_file_id(base: str, api_key: str, movie_id, file_path: str):
    """(id, size), see _resolve_sonarr_file_id."""
    status, files, _ = _request(
        base, f"/api/v3/moviefile?movieId={movie_id}", api_key
    )
    files, problem = _records_of(files, "movie file list")
    if problem is not None:
        log.warning("Radarr: %s", problem)
        return None, None
    for mf in files:
        if os.path.normpath(mf.get("path") or "") == file_path:
            return mf.get("id"), mf.get("size")
    return None, None


def _newest_import_record(records: list, file_id, file_path: str, service: str) -> tuple:
    """Find the newest import record (eventType=3) for the file: its data
    names the file id, or its importedPath is EXACTLY *file_path*
    (normalized). Round 7 removed every basename match (importedPath
    basename, Sonarr sourceTitle basename): a release that merely shares
    the filename must never have its grab blocklisted. Round 8 returns
    ``(record, conflict)``: *conflict* names the service-specific id field
    (episodeFileId/movieFileId, or fileId) of the NEWEST import record for
    this path that names ANOTHER file — contrary identity evidence that
    withholds everything — and is None otherwise. *records* is an already
    validated list of dicts (see _records_of)."""
    target_id = str(file_id)
    candidates = []
    for rec in records:
        if rec.get("eventType") != 3:
            continue
        data = rec.get("data")
        if not isinstance(data, dict):
            data = {}
        if str(data.get("fileId", "")) == target_id:
            candidates.append(rec)
            continue
        imported_path = data.get("importedPath", "")
        if isinstance(imported_path, str) and imported_path \
                and os.path.normpath(imported_path) == file_path:
            candidates.append(rec)

    if not candidates:
        return None, None
    # Newest first — history endpoints may already be sorted, but be explicit
    candidates.sort(key=lambda r: str(r.get("date", "")), reverse=True)
    newest = candidates[0]
    return newest, _conflicting_file_id(newest, file_id, service)


def _find_grabbed_record(base: str, api_key: str, download_id: str,
                         service: str) -> tuple:
    """(grabbed_history_id, source_title, problem) for a downloadId. A
    grabbed history that is unavailable, None or malformed yields
    ``(None, None, reason)`` — never a crash (round-8 fix 2)."""
    status, history, _ = _request(
        base,
        f"/api/v3/history?downloadId={urllib.parse.quote(download_id)}"
        f"&eventType=1&pageSize=50",
        api_key,
    )
    records, problem = _records_of(history, "grabbed history")
    if status != 200 or problem is not None:
        return None, None, problem or f"grabbed history HTTP {status}"
    grabs = [r for r in records if r.get("eventType") == 1]
    if not grabs:
        return None, None, None
    grabs.sort(key=lambda r: str(r.get("date", "")), reverse=True)
    rec = grabs[0]
    title = rec.get("sourceTitle", "")
    return rec.get("id"), (title if isinstance(title, str) else ""), None


def _mark_grab_as_failed(base: str, api_key: str, grabbed_history_id,
                         service: str, report: dict) -> bool:
    """POST /api/v3/history/failed/{id} (empty body). Retry once on 404/405."""
    path = f"/api/v3/history/failed/{grabbed_history_id}"
    status, _, err = _request(base, path, api_key, method="POST")
    if status in (200, 201, 202):
        log.info("%s: marked grab %s as failed", service.capitalize(),
                 grabbed_history_id)
        return True
    if status in (404, 405):
        fallback = f"/api/v3/history/failed?id={grabbed_history_id}"
        status, _, err = _request(base, fallback, api_key, method="POST")
        if status in (200, 201, 202):
            log.info("%s: marked grab %s as failed via fallback",
                     service.capitalize(), grabbed_history_id)
            return True
        report["blocklisted"] = False
        report["reason"] = f"mark-as-failed fallback HTTP {status}"
        log.error("%s: mark-as-failed fallback HTTP %s for grab %s",
                  service.capitalize(), status, grabbed_history_id)
        return False

    report["blocklisted"] = False
    report["reason"] = f"mark-as-failed HTTP {status}"
    log.error("%s: mark-as-failed HTTP %s for grab %s",
              service.capitalize(), status, grabbed_history_id)
    return False


def _verify_blocklist(base: str, api_key: str, service: str, *, series_id,
                      movie_id, source_title: str, file_path: str,
                      report: dict) -> None:
    """Read back the blocklist to confirm the mark-as-failed created a row."""
    if service == "sonarr":
        path = (
            f"/api/v3/blocklist?page=1&pageSize=50&sortKey=date"
            f"&sortDirection=descending&seriesIds={series_id}"
        )
    else:
        path = f"/api/v3/blocklist/movie?movieId={movie_id}"

    status, blocklist, _ = _request(base, path, api_key)
    records, problem = _records_of(blocklist, "blocklist")
    if status != 200 or problem is not None:
        report["blocklisted"] = False
        report["reason"] = f"blocklist verification HTTP {status}" if problem is None \
            else f"blocklist verification: {problem}"
        log.error("%s: %s for %s", service.capitalize(), report["reason"], file_path)
        return

    target = (source_title or "").casefold()
    for entry in records:
        entry_source = entry.get("sourceTitle", "")
        if entry_source and entry_source.casefold() == target:
            report["blocklisted"] = True
            report["blocklist_id"] = entry.get("id")
            log.info("%s: verified blocklist row %s for %s",
                     service.capitalize(), entry.get("id"), file_path)
            return

    report["blocklisted"] = False
    report["reason"] = "arr accepted mark-as-failed but no blocklist row appeared - check the arr log"
    log.error("%s: mark-as-failed succeeded but no blocklist row appeared for %s - check the arr log",
              service.capitalize(), file_path)


def _maybe_search_sonarr(base: str, api_key: str, series_id, episode_ids: list,
                         cfg, report: dict) -> None:
    if not cfg.ARR_SEARCH_AFTER_REJECT:
        return
    if not episode_ids:
        return

    # If autoRedownloadFailed is enabled the arr already queued a search.
    status, config_data, _ = _request(base, "/api/v3/config/downloadclient", api_key)
    if status == 200 and config_data:
        if config_data.get("autoRedownloadFailed"):
            log.info("Sonarr: autoRedownloadFailed enabled; skipping manual search")
            return

    status, _, err = _request(
        base, "/api/v3/command", api_key, method="POST",
        body={"name": "EpisodeSearch", "episodeIds": episode_ids}
    )
    if status in (200, 201, 202):
        report["search_triggered"] = True
        log.info("Sonarr: triggered EpisodeSearch for episode ids %s", episode_ids)
    else:
        log.warning("Sonarr: EpisodeSearch failed: %s", err or f"HTTP {status}")


def _maybe_search_radarr(base: str, api_key: str, movie_id, cfg, report: dict) -> None:
    if not cfg.ARR_SEARCH_AFTER_REJECT:
        return

    status, config_data, _ = _request(base, "/api/v3/config/downloadclient", api_key)
    if status == 200 and config_data:
        if config_data.get("autoRedownloadFailed"):
            log.info("Radarr: autoRedownloadFailed enabled; skipping manual search")
            return

    status, _, err = _request(
        base, "/api/v3/command", api_key, method="POST",
        body={"name": "MoviesSearch", "movieIds": [movie_id]}
    )
    if status in (200, 201, 202):
        report["search_triggered"] = True
        log.info("Radarr: triggered MoviesSearch for movie id %s", movie_id)
    else:
        log.warning("Radarr: MoviesSearch failed: %s", err or f"HTTP {status}")
