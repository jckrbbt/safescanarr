#!/usr/bin/env python3
"""Tests for fileops.py (stdlib only).

Round 6 (round-6 fix 1): the move helper's contract is the no-media-loss
one — the source is pinned by an open descriptor, the destination reserved
with O_CREAT|O_EXCL, cross-device bytes copied FROM THE DESCRIPTOR into a
unique staging file (hash of the full source path + random suffix) and
verified against the pinned sampled hash before publication. Round 7 (fix
1): the source is never removed through a check-then-unlink on its live
name — it is first CAPTURED by a rename to an aside in its own directory,
the capture is verified to be the pinned file, and only that aside is
unlinked. The EXDEV seams below simulate a source on another filesystem:
they raise only for a rename whose source is the file AND whose
destination leaves its directory (the capture and the staging publication
rename within one directory, which is same-filesystem by construction).
"""

import errno
import os
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import fileops as fops


class FileopsTests(unittest.TestCase):
    def setUp(self):
        if os.geteuid() == 0:
            self.skipTest("chmod semantics differ when running as root")
        self.src_dir = tempfile.mkdtemp()
        self.dst_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.src_dir, ignore_errors=True)
        self.addCleanup(shutil.rmtree, self.dst_dir, ignore_errors=True)

    def make_src(self, name="test.bin", content=b"hello world"):
        src = Path(self.src_dir) / name
        src.write_bytes(content)
        return src, content

    @staticmethod
    def exdev_seam(src, real):
        """EXDEV for a publication of *src* that LEAVES its directory (the
        move to the destination); the owned-aside capture renames within the
        source directory and goes through untouched. Since round 8 the
        publication is the no-replace step (``_move_noreplace``: renameat2
        RENAME_NOREPLACE, else link+unlink) — the kernel's cross-device
        answer is simulated there, never at a clobber-capable rename."""
        src = str(src)

        def seam(a, b, *args, **kwargs):
            if os.fspath(a) == src and os.path.dirname(os.fspath(b)) != os.path.dirname(src):
                raise OSError(errno.EXDEV, "cross-device link")
            return real(a, b, *args, **kwargs)
        return seam

    def exdev_for_src(self, src):
        return self.exdev_seam(src, fops._move_noreplace)

    # T1 - same-dir rename returns MOVED
    def test_same_dir_rename(self):
        src, content = self.make_src()
        dst = Path(self.src_dir) / "moved.bin"
        result_path, outcome = fops.relocate(src, dst)
        self.assertEqual(outcome, fops.MOVED)
        self.assertEqual(result_path, dst)
        self.assertFalse(src.exists())
        self.assertTrue(dst.exists())
        self.assertEqual(dst.read_bytes(), content)

    # T2 - EXDEV writable -> MOVED, mtime preserved
    def test_exdev_writable_move(self):
        src, content = self.make_src()
        mtime_before = src.stat().st_mtime
        dst = Path(self.dst_dir) / "moved.bin"

        with patch.object(fops, "_move_noreplace", side_effect=self.exdev_for_src(src)):
            result_path, outcome = fops.relocate(src, dst)

        self.assertEqual(outcome, fops.MOVED)
        self.assertFalse(src.exists())
        self.assertTrue(dst.exists())
        self.assertEqual(dst.read_bytes(), content)
        # the pinned inode's timestamps are applied to the copy
        self.assertAlmostEqual(dst.stat().st_mtime, mtime_before, delta=0.01)

    # T3 - EXDEV + read-only media -> COPIED_SOURCE_KEPT, src intact, dst identical
    def test_exdev_readonly_media_copies_and_keeps_source(self):
        src_dir = Path(self.src_dir)
        src_dir.chmod(0o755)
        src, content = self.make_src()

        # Make the source directory unwritable/unexecutable so unlink fails.
        src_dir.chmod(0o555)
        self.addCleanup(src_dir.chmod, 0o755)

        dst = Path(self.dst_dir) / "copied.bin"

        with patch.object(fops, "_move_noreplace", side_effect=self.exdev_for_src(src)):
            result_path, outcome = fops.relocate(src, dst)

        self.assertEqual(outcome, fops.COPIED_SOURCE_KEPT)
        self.assertTrue(src.exists())
        self.assertEqual(src.read_bytes(), content)
        self.assertTrue(dst.exists())
        self.assertEqual(dst.read_bytes(), content)
        self.assertFalse(
            any(p.suffix == ".sspart" for p in Path(self.dst_dir).iterdir())
        )

    # T4 - copy raises ENOSPC -> raises, no .sspart left, the captured file
    #      PRESERVED under its recovery name (round 8; round 7 put it back),
    #      the error names it, no final dst
    def test_copy_enospc_cleans_up(self):
        src, content = self.make_src()
        dst = Path(self.dst_dir) / "nope.bin"

        def _raise_enospc(*args, **kwargs):
            raise OSError(errno.ENOSPC, "no space left")

        captured = []
        with patch.object(fops, "_move_noreplace", side_effect=self.exdev_for_src(src)), \
                patch.object(fops, "_copy_from_fd", side_effect=_raise_enospc):
            with self.assertRaises(OSError) as ctx:
                fops.relocate(src, dst, on_capture=captured.append)

        self.assertEqual(ctx.exception.errno, errno.ENOSPC)
        aside = captured[0]
        self.assertTrue(aside.exists(), "the analyzed file is PRESERVED, not lost")
        self.assertEqual(aside.read_bytes(), content)
        self.assertIn(str(aside), str(ctx.exception))
        self.assertFalse(dst.exists())
        self.assertFalse(
            any(p.suffix == ".sspart" for p in Path(self.dst_dir).iterdir())
        )

    # T5 - short copy -> verify raises
    def test_short_copy_raises(self):
        src, content = self.make_src()
        dst = Path(self.dst_dir) / "short.bin"

        def _zero_copy(fd, size, staging, st):
            Path(staging).write_bytes(b"")

        with patch.object(fops, "_move_noreplace", side_effect=self.exdev_for_src(src)), \
                patch.object(fops, "_copy_from_fd", side_effect=_zero_copy):
            with self.assertRaises(OSError) as ctx:
                fops.relocate(src, dst)

        self.assertEqual(ctx.exception.errno, errno.EIO)
        self.assertIn("short copy", str(ctx.exception))
        # Round 8: the captured file is PRESERVED under its recovery name
        # (the error names it) — never consumed by a put-back.
        preserved = [p for p in Path(self.src_dir).iterdir()
                     if p.name.startswith(fops.ASIDE_PREFIX)]
        self.assertEqual([p.read_bytes() for p in preserved], [content])
        self.assertIn(str(preserved[0]), str(ctx.exception))
        self.assertFalse(dst.exists())

    # T6 - dst collision -> a timestamped sibling, pre-existing file untouched
    def test_unique_target_avoids_collision(self):
        src1, content1 = self.make_src("test.bin", b"first")
        src2, content2 = self.make_src("test2.bin", b"second")
        dst_base = Path(self.dst_dir) / "test.bin"
        shutil.copy2(str(src1), str(dst_base))

        result_path1, outcome1 = fops.relocate(src1, dst_base)
        self.assertEqual(outcome1, fops.MOVED)
        self.assertNotEqual(result_path1, dst_base)
        self.assertTrue(result_path1.name.startswith("test_"))
        self.assertTrue(result_path1.exists())
        self.assertEqual(result_path1.read_bytes(), content1)

        # Original destination still holds first content
        self.assertEqual(dst_base.read_bytes(), content1)

    # T6b - two concurrent same-basename quarantines keep BOTH versions
    # (round-6 fix 1: the O_CREAT|O_EXCL reservation, not an exists() probe)
    def test_same_basinames_never_clobber_each_other(self):
        import threading

        q = Path(self.dst_dir) / "q"
        q.mkdir()
        base = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, base, ignore_errors=True)
        a, b = base / "a" / "same.mkv", base / "b" / "same.mkv"
        a.parent.mkdir()
        b.parent.mkdir()
        a.write_bytes(b"distinct fixture A")
        b.write_bytes(b"distinct fixture B")

        # Force both into the copy path, then race them at one instant.
        real_copy = fops._copy_from_fd
        gate = threading.Barrier(2, timeout=5)

        def slow_copy(fd, size, staging, st):
            gate.wait(2)
            real_copy(fd, size, staging, st)

        real_move = fops._move_noreplace

        def exdev_out_of_base(s, d, *args, **kwargs):
            if (os.fspath(s).startswith(str(base) + os.sep)
                    and os.path.dirname(os.fspath(d)) != os.path.dirname(os.fspath(s))):
                raise OSError(errno.EXDEV, "cross-device link")
            return real_move(s, d, *args, **kwargs)

        moved = {}
        with patch.object(fops, "_copy_from_fd", slow_copy), \
                patch.object(fops, "_move_noreplace", exdev_out_of_base):
            threads = [threading.Thread(target=lambda p=p: moved.setdefault(
                p, fops.relocate(p, q / p.name))) for p in (a, b)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(10)
        self.assertFalse(any(t.is_alive() for t in threads))
        moved_paths = [p for p, out in moved.values()]
        payloads = sorted(p.read_bytes() for p in moved_paths if p.exists())
        self.assertEqual(len(moved), 2, moved)
        self.assertEqual(payloads, [b"distinct fixture A", b"distinct fixture B"],
                         "both versions survive; neither clobbered")

    # T6c - a pre-existing file at the original name survives publication
    def test_publication_never_clobbers_an_occupied_name(self):
        src, content = self.make_src()
        q = Path(self.dst_dir) / "q"
        q.mkdir()
        q_src = q / "test.bin"
        q_src.write_bytes(b"PRECIOUS")
        moved, outcome = fops.relocate(src, q_src)
        self.assertNotEqual(moved, q_src)
        self.assertTrue(moved.name.startswith("test_"))
        self.assertEqual(q_src.read_bytes(), b"PRECIOUS")
        self.assertEqual(moved.read_bytes(), content)

    # T7 - the name vanished before the capture (ENOENT at the aside
    # rename): nothing was left to remove -> MOVED (round 7: there is no
    # unlink of the live name any more; the capture is the removal step)
    def test_name_gone_before_capture_returns_moved(self):
        src, content = self.make_src()
        dst = Path(self.dst_dir) / "gone.bin"

        def vanish_at_capture(a, b, *args, **kwargs):
            # The capture itself is a plain rename within the source
            # directory; the name is gone at that instant.
            if os.fspath(a) == str(src) and os.path.dirname(os.fspath(b)) == str(src.parent):
                os.unlink(a)                            # the name is gone at the capture
                raise FileNotFoundError(a)
            return os.rename(a, b, *args, **kwargs)

        with patch.object(fops, "_move_noreplace", side_effect=self.exdev_for_src(src)), \
                patch.object(fops.os, "rename", side_effect=vanish_at_capture):
            result_path, outcome = fops.relocate(src, dst)

        self.assertEqual(outcome, fops.MOVED)
        self.assertTrue(dst.exists())
        self.assertEqual(dst.read_bytes(), content)


if __name__ == "__main__":
    unittest.main()
