"""Register-tracking rules of the vma2 member identity probe; authored words only."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import probe_route_a_vma2_iostorage_identity as probe

PC = 0x1000
LDXP_X0_X20_X1 = 0xC87F5020          # ldxp x0, x20, [x1]
CASP_X2_X3_X4_X5_X1 = 0x48227C24     # casp x2, x3, x4, x5, [x1]
BL_IMM_ENDING_23 = 0x94000017        # bl #0x105c: imm26 low bits are 23
LDR_X0_X1 = 0xF9400020               # ldr x0, [x1]


def tracked(*registers):
    return {r: (0x2000 + r, 0x3000 + r, frozenset((PC,)), True) for r in registers}


class RegisterWrites(unittest.TestCase):
    def test_every_destination_of_a_load_or_cas_is_cleared(self):
        # A stale ADRP value left in Rt2 or Rs+1 would let a later differing
        # access be checked against an address it no longer holds.
        after = probe.transfer(tracked(0, 1, 20), LDXP_X0_X20_X1, LDXP_X0_X20_X1, PC, PC)
        self.assertEqual(set(after), {1})
        after = probe.transfer(tracked(1, 2, 3), CASP_X2_X3_X4_X5_X1, CASP_X2_X3_X4_X5_X1, PC, PC)
        self.assertEqual(set(after), {1})
        after = probe.transfer(tracked(0, 1), LDR_X0_X1, LDR_X0_X1, PC, PC)
        self.assertEqual(set(after), {1})

    def test_branch_immediates_are_not_destinations(self):
        after = probe.transfer(tracked(0, 23), BL_IMM_ENDING_23, BL_IMM_ENDING_23, PC, PC)
        self.assertEqual(set(after), {23})    # x0 is the callee's; x23 is callee-saved


if __name__ == "__main__":
    unittest.main()
