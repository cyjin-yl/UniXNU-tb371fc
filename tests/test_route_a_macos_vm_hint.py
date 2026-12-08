import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
import verify_route_a_macos_vm_hint as verifier
from verify_route_a_macos_vm_hint import (
    replay_patch,hint_policy,early_hint_policy,validate_snapshot,verify_vm_hint_increment,
    verify_receipt_bindings,
)

class VmHintPatchAndAdmissionTests(unittest.TestCase):
    def patch_file(self):
        return (ROOT/"patches/route-a-macos-vm-no-hint-before-activation.patch").read_bytes()

    def synthetic_origin(self):
        """Make exactly 1763 preceding lines, then reconstruct original hunk."""
        patch=self.patch_file().decode().splitlines(True)
        before="".join(x[1:] for x in patch[3:] if x.startswith((" ","-")))
        # The original hunk begins at 1764, with three lines of following context.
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

    def test_early_mapping_preserves_disjoint_complete_native_groups(self):
        for pre_start,pre_end in ((0x10000,0x50000),(0x10000,0x60000),
                                  (0x68000,0x68000),(0x80000,0x90000)):
            with self.subTest(prelink=(pre_start,pre_end)):
                self.assertTrue(early_hint_policy(pre_start,pre_end,0x60000,0x80000,0x60000))
                self.assertTrue(early_hint_policy(pre_start,pre_end,0x60000,0x80000,0x7f000))
                self.assertFalse(early_hint_policy(pre_start,pre_end,0x60000,0x80000,0x50000))
        self.assertFalse(early_hint_policy(0x10000,0x50000,0x61000,0x81000,0x61000))
        self.assertTrue(early_hint_policy(0x10000,0x50000,0x61000,0x81000,0x70000))
        self.assertFalse(early_hint_policy(0x10000,0x50000,0x61000,0x81000,0x80000))
        self.assertFalse(early_hint_policy(0x7f000,0x90000,0x60000,0x80000,0x60000))

    @staticmethod
    def raw_fixture():
        lo,end,native_end = 0xfffffff00700c000,0xfffffff007dc4000,0xfffffff0071ac000
        rows = []
        for va in range(lo,end,4096):
            bit = 0xfffffff007010000 <= va < 0xfffffff0071a0000
            rows.append(dict(va=hex(va),descriptor=hex(3 | (int(bit)<<52)),
                             level=3,hint=bit))
        return dict(status="qemu_debugger_snapshot_observed",kernel_executed=True,
                    debugger_snapshot=dict(verified=True,status="captured",
                      vm_finalization=dict(before=dict(snapshot=dict(
                        geometry=dict(start=hex(lo),end=hex(end),native_start=hex(lo),
                                      native_end=hex(native_end)),pages=rows)))))

    @staticmethod
    def bind_fixture(root, raw):
        path=Path(root)/"report.json"
        payload=json.dumps(raw).encode("utf-8")
        path.write_bytes(payload)
        record=dict(path=str(path),size=len(payload),sha256=hashlib.sha256(payload).hexdigest())
        snapshot=dict(page_count=3512,hinted_pages=400,hinted_groups=25,
                      hintless_pages=3112,matches=True,report=record,
                      prelink_range=["0xfffffff00700c000","0xfffffff007dc4000"],
                      native_text_range=["0xfffffff00700c000","0xfffffff0071ac000"])
        return snapshot, mock.patch.multiple(verifier,QEMU_SNAPSHOT_SHA=record["sha256"],
                                             QEMU_SNAPSHOT_SIZE=record["size"])

    def test_actual_snapshot_contract_fail_closed(self):
        with tempfile.TemporaryDirectory() as root:
            real,pins=self.bind_fixture(root,self.raw_fixture())
            with pins:
                validate_snapshot(real,real["report"])
                for key,value in (("page_count",3511),("hinted_pages",401),
                                  ("hinted_groups",24),("matches",False),
                                  ("hintless_pages",3111)):
                    mutated=copy.deepcopy(real);mutated[key]=value
                    with self.subTest(key=key),self.assertRaises(ValueError):
                        validate_snapshot(mutated,real["report"])
                shifted=copy.deepcopy(real)
                for key in ("prelink_range","native_text_range"):
                    shifted[key]=[hex(int(x,16)+65536) for x in shifted[key]]
                with self.assertRaisesRegex(ValueError,"ranges differ"):
                    validate_snapshot(shifted,real["report"])
                with self.assertRaisesRegex(ValueError,"identities differ"):
                    validate_snapshot(real,dict(real["report"],path=str(Path(root)/"other.json")))
                path=Path(real["report"]["path"])
                path.write_bytes(path.read_bytes().replace(b'"captured"',b'"tampered"',1))
                with self.assertRaisesRegex(ValueError,"bytes differ"):
                    validate_snapshot(real,real["report"])

    def test_raw_page_geometry_and_bits_are_independently_checked(self):
        for defect in ("duplicate","swapped","hint","descriptor","invalid_leaf","wrong_level"):
            raw=self.raw_fixture()
            rows=raw["debugger_snapshot"]["vm_finalization"]["before"]["snapshot"]["pages"]
            if defect=="duplicate": rows[1]["va"]=rows[0]["va"]
            if defect=="swapped": rows[4],rows[20]=rows[20],rows[4]
            if defect=="hint": rows[4]["hint"]=False
            if defect=="descriptor":
                rows[4]["hint"]=False
                rows[4]["descriptor"]="0x3"
            if defect=="invalid_leaf": rows[4]["descriptor"]="0x10000000000000"
            if defect=="wrong_level": rows[4]["level"]=2
            with self.subTest(defect=defect),tempfile.TemporaryDirectory() as root:
                summary,pins=self.bind_fixture(root,raw)
                with pins,self.assertRaises(ValueError):
                    validate_snapshot(summary)

    def test_compile_and_link_bindings_reject_mismatched_receipts(self):
        vm={k:{"path":k,"sha256":k} for k in (
            "original_source","patch","derived_source","recipe","compiler",
            "object","source_report","compile_report","original_object")}
        vm["snapshot_validation"]={"report":{"sha256":"witness"}}
        fields=(("source","original_source"),("patch","patch"),
                ("derived","derived_source"),("recipe","recipe"),
                ("compiler","compiler"),("object","object"))
        c={a:copy.deepcopy(vm[b]) for a,b in fields}
        c["qemu_snapshot_validation"]=copy.deepcopy(vm["snapshot_validation"])
        l=dict(baseline_report=vm["source_report"],compile_report=vm["compile_report"],
               arm_vm_init={a:copy.deepcopy(vm[b]) for a,b in fields[:4]})
        l["arm_vm_init"].update(original=vm["original_object"],replacement=vm["object"],
                                dependency_count=374)
        verify_receipt_bindings(vm,c,l)
        for key in ("source","patch","derived","recipe","compiler","object","qemu_snapshot_validation"):
            bad=copy.deepcopy(c);bad[key]={}
            with self.subTest(compile=key),self.assertRaises(ValueError):
                verify_receipt_bindings(vm,bad,l)
        for key in ("baseline_report","compile_report"):
            bad=copy.deepcopy(l);bad[key]={}
            with self.subTest(link=key),self.assertRaises(ValueError):
                verify_receipt_bindings(vm,c,bad)
        for key in l["arm_vm_init"]:
            bad=copy.deepcopy(l);bad["arm_vm_init"][key]={}
            with self.subTest(link_member=key),self.assertRaises(ValueError):
                verify_receipt_bindings(vm,c,bad)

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
