import copy
from pathlib import Path
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
from verify_route_a_macos_vm_hint import (
    replay_patch,hint_policy,early_hint_policy,validate_snapshot,verify_vm_hint_increment,
    QEMU_SNAPSHOT_SHA,
)

class VmHintPatchAndAdmissionTests(unittest.TestCase):
    def patch_file(self):
        return (ROOT/"patches/route-a-macos-vm-no-hint-before-activation.patch").read_bytes()

    def synthetic_origin(self):
        """Make exactly 2044 preceding lines, then reconstruct original hunk."""
        patch=self.patch_file().decode().splitlines(True)
        before="".join(x[1:] for x in patch[3:] if x.startswith((" ","-")))
        # The original hunk begins at 2045, and has three lines of following context.
        return ("// unaffected line\n"*1763+before+"// unaffected tail\n").encode()

    def test_replay_byte_exact_patch_with_no_fuzzy_context(self):
        original=self.synthetic_origin()
        derived=replay_patch(original,self.patch_file())
        self.assertNotEqual(original,derived)
        self.assertEqual(derived.count(b"ARM64_GRANULE_ALLOW_HINT"),1)
        self.assertIn(b"segPRELINKTEXTB < segTEXTB + segSizeTEXT",derived)
        self.assertIn(b"text_granule = ARM64_GRANULE_ALLOW_BLOCK",derived)

    def test_replay_rejects_changed_input_context(self):
        original=self.synthetic_origin().replace(b"TEXT segment contains",b"TEXT segment excludes")
        with self.assertRaises(ValueError):
            replay_patch(original,self.patch_file())

    def test_replay_rejects_altered_hunk(self):
        patch=self.patch_file().replace(b"ALLOW_HINT",b"ALLOW_BLCK",1)
        with self.assertRaises(ValueError):
            replay_patch(self.synthetic_origin(),patch)

    def test_policy_matches_3512_real_vm_pages(self):
        lo=0xfffffff00700c000
        end=0xfffffff007dc4000
        native_end=0xfffffff0071ac000
        values=[hint_policy(lo,end,lo,native_end,va)
                for va in range(lo,end,4096)]
        self.assertEqual((len(values),sum(values)),(3512,400))
        self.assertEqual([hex(lo+i*4096) for i,v in enumerate(values) if v][:1],
                         ["0xfffffff007010000"])
        self.assertEqual([hex(lo+i*4096) for i,v in enumerate(values) if v][-1:],
                         ["0xfffffff00719f000"])
        self.assertFalse(hint_policy(lo,end,lo,native_end,lo))
        self.assertFalse(hint_policy(lo,end,lo,native_end,native_end))

    def test_early_mapping_never_hints_the_overlapping_native_text(self):
        lo=0xfffffff00700c000
        hi=0xfffffff007dc4000
        nat=0xfffffff0071ac000
        self.assertEqual(sum(early_hint_policy(lo,hi,lo,nat,page)
                       for page in range(lo,hi,4096)),0)

    def test_nonoverlap_does_not_introduce_hint(self):
        self.assertFalse(hint_policy(0x10000,0x50000,0x60000,0x80000,0x20000))
        with self.assertRaises(ValueError):
            hint_policy(0x10000,0x50000,0x60000,0x80000,0x20001)

    def test_actual_snapshot_contract_fail_closed(self):
        real=dict(page_count=3512,hinted_pages=400,hinted_groups=25,
                  hintless_pages=3112,matches=True,report=dict(sha256=QEMU_SNAPSHOT_SHA),
                  prelink_range=["0xfffffff00700c000","0xfffffff007dc4000"],
                  native_text_range=["0xfffffff00700c000","0xfffffff0071ac000"])
        validate_snapshot(real)
        for key, value in (("page_count",3511),("hinted_pages",401),
                           ("matches",False),("hintless_pages",3111)):
            mutated=copy.deepcopy(real);mutated[key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):
                validate_snapshot(mutated)

    def test_verifier_does_not_admit_missing_cumulative_build(self):
        with self.assertRaises(ValueError):
            verify_vm_hint_increment({"build_kind":"retained-startup-and-amfi-stack-increment"},lambda r:r)
        with self.assertRaises(ValueError):
            verify_vm_hint_increment({
                "build_kind":"retained-startup-stack-and-vm-hint-increment",
                "compiled_translation_units":3,
                "amfi_stack":{},"retained_startup":{},
                "vm_hint_increment":{}
            },lambda r:r)
if __name__=="__main__":unittest.main()
