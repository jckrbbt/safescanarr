"""A fake mount topology for the mount-evidence tests (round 7, round 8).

Since round 7 the mount backing a path is the VISIBLE mount of the OPENED
object (``/proc/self/fdinfo`` ``mnt_id``), looked up by id in
``/proc/self/mountinfo`` — never a longest-prefix guess over the table. A
fake table therefore cannot make a path resolve to a fake entry on its own:
``fake_mounts`` patches the table AND the opened-object id resolution.

Since round 8 the EVIDENCE of a present media object is read from a
descriptor (the scan's pinned one, or one opened on the exact object for a
sweep observation), so the fake resolves a descriptor through the path it
names (``/proc/self/fd/<fd>``) to the id of its deepest fake mount point;
the path-based lookup (``_object_mount_id``) stays faked for ABSENT-path
eligibility (the cleanup rechecks), where the real one would fall back to a
real ancestor.
"""
import os
from unittest.mock import patch

from database import Database


def fake_mounts(table):
    """*table*: a list of (mount_point, major:minor, mount_id), or a
    zero-argument callable returning one (or None for an unreadable table).
    The fake resolution maps a path to the id of its deepest fake mount
    point — the highest id among stacked entries on one point, as the
    kernel stacks them (fakes have no shadowing by an ancestor)."""
    get = (lambda: table) if isinstance(table, (list, tuple)) else (lambda: table())

    def object_id(path):
        best = None
        for mp, _dev, mid in get() or []:
            if mp == "/" or path == mp or path.startswith(mp.rstrip("/") + "/"):
                if best is None or (len(mp), mid) > (len(best[0]), best[1]):
                    best = (mp, mid)
        return best[1] if best else None

    def fd_id(fd):
        try:
            target = os.readlink(f"/proc/self/fd/{fd}")
        except OSError:
            return None
        return object_id(target)

    return patch.multiple(Database,
                          _mount_table=staticmethod(get),
                          _object_mount_id=staticmethod(object_id),
                          _fd_mount_id=staticmethod(fd_id))
