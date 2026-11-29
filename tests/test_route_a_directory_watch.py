"""Actual Linux directory events, shared fork lifetime and coarse-stat guards.

All mutations use owned temporary directories. No system preload file is read
or written, and no LLVM invocation is required for these event regressions.
"""
import ctypes
import errno
import multiprocessing
import os
from pathlib import Path
import select
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from route_a_zeta import zeta_llvm_oracle as llvm


def verify_in_fork(connection, watch):
    try:
        connection.send("ready")
        connection.recv()
        try:
            watch.verify()
        except ValueError as error:
            connection.send(("rejected", str(error)))
        else:
            connection.send(("accepted", ""))
    finally:
        # Do not remove the watch: the parent's inherited reference is live.
        watch.close()
        connection.close()


class DirectoryWatchTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.directory_fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        self.addCleanup(os.close, self.directory_fd)

    def watch(self):
        result = llvm._DirectoryWatch(self.directory_fd, "owned fixture directory")
        self.addCleanup(result.close)
        return result

    def test_read_only_lookup_and_access_do_not_invalidate(self):
        original = self.root / "original"
        original.write_bytes(b"owned input")
        (self.root / "alias").symlink_to("original")
        watch = self.watch()
        self.assertEqual(original.read_bytes(), b"owned input")
        os.listdir(self.directory_fd)
        os.stat("original", dir_fd=self.directory_fd)
        os.readlink("alias", dir_fd=self.directory_fd)
        watch.verify()
        watch.verify()
        self.assertFalse(os.get_inheritable(watch.fd))
        self.assertFalse(os.get_blocking(watch.fd))

    def test_create_remove_is_retained_without_a_live_child_entry(self):
        watch = self.watch()
        entry = self.root / "transient"
        entry.symlink_to("not-opened")
        entry.unlink()
        self.assertEqual(os.listdir(self.directory_fd), [])
        for _ in range(2):
            with self.assertRaisesRegex(ValueError, "directory generation changed"):
                watch.verify()

    def test_metadata_change_and_restore_is_retained(self):
        watch = self.watch()
        os.fchmod(self.directory_fd, 0o555)
        os.fchmod(self.directory_fd, 0o700)
        with self.assertRaisesRegex(ValueError, "directory generation changed"):
            watch.verify()

    def test_child_rename_and_restore_is_retained(self):
        original = self.root / "original"
        original.write_bytes(b"owned input")
        watch = self.watch()
        renamed = self.root / "renamed"
        original.rename(renamed)
        renamed.rename(original)
        with self.assertRaisesRegex(ValueError, "directory generation changed"):
            watch.verify()

    def test_directory_move_and_restore_is_retained(self):
        watched = self.root / "watched"
        moved = self.root / "moved"
        watched.mkdir()
        descriptor = os.open(watched, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, descriptor)
        watch = llvm._DirectoryWatch(descriptor, "moved fixture directory")
        self.addCleanup(watch.close)
        watched.rename(moved)
        moved.rename(watched)
        with self.assertRaisesRegex(ValueError, "directory generation changed"):
            watch.verify()

    def test_write_then_restore_existing_content_is_retained(self):
        original = self.root / "original"
        original.write_bytes(b"owned input")
        watch = self.watch()
        original.write_bytes(b"changed input")
        original.write_bytes(b"owned input")
        with self.assertRaisesRegex(ValueError, "directory generation changed"):
            watch.verify()

    def test_removed_watch_is_a_failure_without_directory_mutation(self):
        watch = self.watch()
        libc = ctypes.CDLL(None, use_errno=True)
        remove = libc.inotify_rm_watch
        remove.argtypes, remove.restype = [ctypes.c_int, ctypes.c_int], ctypes.c_int
        self.assertEqual(remove(watch.fd, watch.watch_descriptor), 0)
        # IN_IGNORED is queued even though no directory timestamp changed.
        with self.assertRaisesRegex(ValueError, "directory generation changed"):
            watch.verify()

    def test_poll_errors_and_overflow_readiness_cannot_be_accepted(self):
        watch = self.watch()
        for mask in (select.POLLIN, select.POLLERR, select.POLLHUP, select.POLLNVAL):
            with self.subTest(mask=mask), patch.object(watch, "poller",
                    SimpleNamespace(poll=lambda timeout: [(watch.fd, mask)])):
                with self.assertRaisesRegex(ValueError, "directory generation changed"):
                    watch.verify()

    def test_closed_watch_is_not_a_stat_only_fallback(self):
        watch = self.watch()
        descriptor = watch.fd
        watch.close()
        watch.close()
        with self.assertRaises(OSError):
            os.fstat(descriptor)
        with self.assertRaisesRegex(ValueError, "watch is closed"):
            watch.verify()

    def test_unavailable_inotify_rejects_without_a_stat_only_fallback(self):
        with patch.object(llvm.ctypes, "CDLL", return_value=SimpleNamespace()):
            with self.assertRaisesRegex(ValueError, "Linux inotify is required"):
                self.watch()

    def test_failed_add_watch_releases_the_allocated_descriptor(self):
        libc = ctypes.CDLL(None, use_errno=True)
        initialize = libc.inotify_init1
        initialize.argtypes, initialize.restype = [ctypes.c_int], ctypes.c_int
        descriptors = []
        def allocate(flags):
            descriptor = initialize(flags)
            self.assertGreaterEqual(descriptor, 0)
            descriptors.append(descriptor)
            return descriptor
        def fail(*arguments):
            ctypes.set_errno(errno.EINVAL)
            return -1
        fake = SimpleNamespace(inotify_init1=Mock(side_effect=allocate),
                               inotify_add_watch=Mock(side_effect=fail))
        with patch.object(llvm.ctypes, "CDLL", return_value=fake):
            with self.assertRaisesRegex(OSError, "cannot watch decoder directory"):
                self.watch()
        self.assertEqual(len(descriptors), 1)
        with self.assertRaises(OSError):
            os.fstat(descriptors[0])

    def test_fork_check_and_close_cannot_drain_the_parent_evidence(self):
        watch = self.watch()
        context = multiprocessing.get_context("fork")
        parent, child = context.Pipe()
        worker = context.Process(target=verify_in_fork, args=(child, watch))
        worker.start()
        child.close()
        try:
            self.assertTrue(parent.poll(10), "fork worker did not initialize")
            self.assertEqual(parent.recv(), "ready")
            entry = self.root / "transient"
            entry.write_bytes(b"owned input")
            entry.unlink()
            parent.send("verify")
            self.assertTrue(parent.poll(10), "fork worker did not verify")
            response = parent.recv()
            self.assertEqual(response[0], "rejected")
            worker.join(timeout=10)
            self.assertFalse(worker.is_alive())
            self.assertEqual(worker.exitcode, 0)
            for _ in range(2):
                with self.assertRaisesRegex(ValueError, "directory generation changed"):
                    watch.verify()
        finally:
            if worker.is_alive():
                worker.kill()
                worker.join(timeout=5)
            parent.close()


class SessionDirectoryWatchTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        # Keep the real ELF binding; only LLVM identification/closure is mocked.
        with patch.object(llvm.shutil, "which", return_value=str(Path(sys.executable).resolve())), \
                patch.object(llvm.DecoderSession, "_bind_libraries", return_value=None), \
                patch.object(llvm.DecoderSession, "run", return_value=(b"LLVM version 18.1.3\n", b"")):
            self.decoder = llvm.DecoderSession()
        self.addCleanup(self.decoder.close)

    def test_preload_create_remove_rejects_even_when_every_stat_generation_is_equal(self):
        with patch.object(llvm, "SYSTEM_PRELOAD_DIRECTORY", str(self.root)), \
                patch.object(llvm, "generation", return_value=("same-kernel-tick",)):
            self.decoder._bind_system_preload()
            self.decoder.verify()
            before = self.decoder.manifest()
            entry = self.root / "ld.so.preload"
            entry.write_bytes(b"/not-opened.so\n")
            entry.unlink()
            with self.assertRaisesRegex(ValueError, "preload directory generation changed"):
                self.decoder.verify()
            self.assertEqual(before, self.decoder.record)
            with self.assertRaisesRegex(ValueError, "preload directory generation changed"):
                self.decoder.verify()

    def test_library_create_remove_rejects_even_when_every_stat_generation_is_equal(self):
        decoder = self.decoder
        decoder.directory_fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        decoder.directory_watch = llvm._DirectoryWatch(decoder.directory_fd, "decoder FD library directory")
        with patch.object(llvm, "generation", return_value=("same-kernel-tick",)):
            decoder.directory_generation = llvm.generation(os.fstat(decoder.directory_fd))
            decoder.verify()
            entry = self.root / "unbound.so"
            entry.symlink_to("/not-opened.so")
            entry.unlink()
            with self.assertRaisesRegex(ValueError, "directory generation changed"):
                decoder.verify()

    def test_watch_precedes_the_initial_preload_absence_and_stat_snapshot(self):
        original = llvm._DirectoryWatch
        def mutate_after_watch(*arguments):
            watch = original(*arguments)
            entry = self.root / "ld.so.preload"
            entry.write_bytes(b"/not-opened.so\n")
            entry.unlink()
            return watch
        with patch.object(llvm, "SYSTEM_PRELOAD_DIRECTORY", str(self.root)), \
                patch.object(llvm, "_DirectoryWatch", side_effect=mutate_after_watch):
            with self.assertRaisesRegex(ValueError, "preload directory generation changed"):
                self.decoder._bind_system_preload()

    def test_watch_descriptor_is_not_passed_to_decoder_exec_and_is_closed(self):
        with patch.object(llvm, "SYSTEM_PRELOAD_DIRECTORY", str(self.root)):
            self.decoder._bind_system_preload()
            descriptor = self.decoder.preload_directory_watch.fd
            self.assertNotIn(descriptor, self.decoder._command([])[2])
            self.decoder.close()
        with self.assertRaises(OSError):
            os.fstat(descriptor)


if __name__ == "__main__":
    unittest.main()
