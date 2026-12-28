"""Host checks only. No simulated console transcript is boot evidence."""
import argparse
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts/route_a_guest_lab"))
import sqlite_bench as bench

TAG = "0123456789abcdef0123"


class SqliteTests(unittest.TestCase):
    def test_sql_matches_independent_integer_totals(self):
        totals = [0] * 256
        for i in range(1, 16385):
            totals[i * 73 % 256] += (i * 7919) % 10001 - 5000
        expected = (256, sum(i * v for i, v in enumerate(totals, 1)), min(totals), max(totals))
        self.assertEqual("|".join(map(str, expected)), bench.EXPECTED)
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.executescript(bench.SETUP)
        for query in bench.QUERY.values():
            self.assertEqual(db.execute(query).fetchall(), [expected])
        # Identical output even if there are empty accounts, missing
        # accounts, and entries for which all values are NULL.
        db.executescript("DELETE FROM ledger WHERE account_id=1; UPDATE ledger SET cents=NULL WHERE account_id=2;"
                         "INSERT INTO ledger VALUES(20000, 9999, 88);")
        self.assertEqual(db.execute(bench.QUERY["A"]).fetchall(), db.execute(bench.QUERY["B"]).fetchall())

    def test_jobs_are_tied_to_guest_and_plan_and_never_echo_a_marker(self):
        for linux in (False, True):
            text = bench.job(TAG, "BAAB", linux)
            self.assertEqual(bench.job_tag(text, "BAAB", linux), TAG)
            self.assertNotIn(TAG + " ", text)
            subprocess.run(["bash", "-n"], input=text.encode(), check=True)
            for order, system, script in (("ABBA", linux, text), ("BAAB", not linux, text),
                                          ("BAAB", linux, text + "true\n")):
                with self.assertRaises(ValueError):
                    bench.job_tag(script, order, system)

    def test_results_fail_closed(self):
        lines = ["os Darwin arm64 26C5035r", "start 0A", "end 0A 0 " + bench.EXPECTED, "version 3.46.1"]

        def replay(records):
            stream = bench.Samples(TAG, "A", False, 1)
            stream.read(b"other start 0A", 3)
            for i, line in enumerate(records):
                stream.read((TAG + " " + line).encode(), (i + 1) * 10)
            return stream

        complete = replay(lines)
        self.assertEqual(complete.rows[0]["command_ns"], 10)
        self.assertEqual(complete.rows[0]["from_launch_ns"], 29)
        self.assertIsNone(replay(lines[:-1]).version)
        for at, bad in [(0, "os Linux aarch64 test"), (0, "os Darwin arm64 wrong"), (1, "start 0B"),
                        (2, "start 0A"), (2, "end 0A 1 " + bench.EXPECTED), (2, "end 0A 0 256"),
                        (3, "version unknown")]:
            with self.assertRaises(ValueError):
                replay(lines[:at] + [bad] + lines[at+1:])

    def test_one_write_per_prompt(self):
        lines = list(bench.commands(TAG, "BA", False))
        # The generated commands fit even the POSIX minimum atomic pipe write.
        self.assertLessEqual(max(len(line.encode()) + 1 for line in lines), 512)
        with tempfile.TemporaryFile() as log, tempfile.TemporaryFile() as sent:
            chunks = iter([b"route-", b"a# "] * len(lines) + [b"finished\n"])
            writes = []
            peer = mock.Mock(stdin=sent)
            samples = mock.Mock(prefix=TAG.encode(), order="BA", linux=False, version=None,
                                start=time.monotonic_ns())
            samples.read.side_effect = lambda line, now: setattr(samples, "version", line)

            def receive(fd, size):
                writes.append(sent.tell())
                return next(chunks)

            with mock.patch.object(bench.selectors, "DefaultSelector") as selector, \
                    mock.patch.object(bench.os, "read", receive):
                selector.return_value.__enter__.return_value.select.return_value = [True]
                prompt = bench.collect(peer, log, samples, time.monotonic() + 5, True, True)
            self.assertGreater(prompt, 0)
            offsets = [0]
            for line in lines:
                offsets.extend([offsets[-1], offsets[-1] + len(line.encode()) + 1])
            self.assertEqual(writes, offsets)
            sent.seek(0)
            self.assertEqual(sent.read(), bench.job(TAG, "BA", False).encode())

    def test_line_input_rejects_a_job(self):
        proc = subprocess.run([sys.executable, bench.__file__, "run", "--job", "job", "--line-input"],
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("not allowed with argument --job", proc.stderr)

    def test_board_is_guarded_and_size_bounded(self):
        with tempfile.TemporaryDirectory() as work:
            image = Path(work) / "image"
            image.write_bytes(b"x")
            args = argparse.Namespace(qemu=Path(work) / "qemu", image=image, initrd=None, guard=Path("guard"))
            argv = bench.launch(args)
            self.assertEqual(argv[1:3], ["guard", str(args.qemu)])
            self.assertIn("tb371fc,kernel-load-base=0x1bfe00000,", argv[argv.index("-M") + 1])
            self.assertIn("qcom-adreno-a650.sp-backend=cpu", argv)
            self.assertIn(bench.board.INSTRUCTION_CLOCK, argv)
            image.write_bytes(b"")
            with self.assertRaises(ValueError):
                bench.launch(args)
