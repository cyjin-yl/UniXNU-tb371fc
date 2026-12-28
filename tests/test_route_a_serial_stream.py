"""Streaming UART recognition must agree with the whole transcript."""
import codecs
from pathlib import Path
import random
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts/route_a_tb371fc_hw_loader"))
from qemu_check import Serial


class StreamTests(unittest.TestCase):
    def check(self, chunks, prompts, stop):
        uart = Serial(None, None, [(p, i) for i, p in enumerate(prompts)], stop)
        decoder = codecs.getincrementaldecoder("utf-8")("replace")
        full, cursor, count = "", 0, 0
        for data in chunks:
            chunk = decoder.decode(data if isinstance(data, bytes) else data.encode())
            full += chunk
            uart.match(chunk)
            while count < len(prompts) and (at := full.find(prompts[count], cursor)) >= 0:
                cursor = at + len(prompts[count])
                self.assertEqual(uart.lines.get_nowait(), count)
                count += 1
            self.assertTrue(uart.lines.empty())
            self.assertEqual(uart.until_seen, bool(stop and stop in full))
            self.assertLessEqual(len(uart.prompt_tail), max(0, len(prompts[count]) - 1)
                                 if count < len(prompts) else 0)
            self.assertLessEqual(len(uart.until_tail), max(0, len(stop or "") - 1))

    def test_one_byte_reads_utf8_and_all_splits(self):
        data = "开机 route-a# route-a# x结束".encode() + b"\xff"
        prompts = ["开机", "route-a# ", "", "route-a# ", "结束", "\ufffd"]
        for i in range(len(data) + 1):
            self.check([data[:i], data[i:]], prompts, "# route-a")
        self.check([bytes([b]) for b in data], prompts, "x结束")

    def test_no_consumed_character_reused(self):
        self.check(["aaa", "aa", "ab", "aba"], ["aaa", "aaa", "aba"], "aaaaab")
        self.check(["x"] * 1000, ["y"], "z")
        self.check(["x" * 1000000, "Z"], [], None)

    def test_random_splits_and_unmatched_prefixes(self):
        rng = random.Random(371)
        for _ in range(150):
            def word(n):
                return "".join(rng.choices("aba", k=n))
            self.check([word(rng.randrange(1, 10)) for _ in range(23)],
                       [word(rng.randrange(5)) for _ in range(9)], word(6))
