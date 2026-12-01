import copy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from route_a_ordinary_error import verify_ordinary_error_return
from route_a_ordinary_return import verify_successful_ordinary_return


class OrdinaryErrorReturnTests(unittest.TestCase):
    def fixture(self, *, preserve=False, incoming_carry=False):
        entered = {f"x{i}": 0x1100000000000000 + i for i in range(29)}
        entered.update(x0=0, x1=0x5151, x2=0, x3=0x800088, x16=38,
                       x18=0x1818, fp=0, lr=0, sp=0x800000, pc=0x100004100,
                       far=0xdead)
        entered_cpsr = 0x90000000 | (0x20000000 if incoming_carry else 0)
        prepared = dict(entered, x0=45, x1=0)
        prepared_cpsr = 0xb0000000
        actual = {{"fp": "x29", "lr": "x30"}.get(k, k): v
                  for k, v in prepared.items() if k != "far"}
        actual.update(x18=entered["x18"] if preserve else 0, cpsr=prepared_cpsr)
        return [entered, entered_cpsr, prepared, prepared_cpsr, actual]

    def verify(self, values, *, errno=45, preserve=False):
        return verify_ordinary_error_return(*values, errno=errno, preserve_x18=preserve)

    def test_namespace_zero_state_error_and_complete_registers(self):
        values = self.fixture()
        original = copy.deepcopy(values)
        result = self.verify(values)
        self.assertEqual(result["compared_registers"], 33)
        self.assertEqual(result["errno"], 45)
        self.assertEqual(result["x1"], 0)
        self.assertTrue(result["carry"])
        self.assertEqual(result["saved_x18"], "0x1818")
        self.assertEqual(result["actual_x18"], "0x0")
        self.assertFalse(result["actual_xnu_dispatch_verified"])
        self.assertFalse(result["saved_state_modified"])
        self.assertEqual(values, original)

    def test_incoming_carry_does_not_select_a_different_contract(self):
        self.verify(self.fixture(incoming_carry=True))

    def test_both_explicit_x18_policies_are_exact(self):
        for preserve in (False, True):
            with self.subTest(preserve=preserve):
                values = self.fixture(preserve=preserve)
                self.verify(values, preserve=preserve)
                values[4]["x18"] ^= 1
                with self.assertRaisesRegex(ValueError, "x18"):
                    self.verify(values, preserve=preserve)

    def test_policy_must_be_an_explicit_boolean(self):
        values = self.fixture()
        with self.assertRaises(TypeError):
            verify_ordinary_error_return(*values, errno=45)
        for bad in (None, 0, 1, "clear", "preserve", [], {}):
            with self.subTest(policy=bad), self.assertRaisesRegex(ValueError, "explicit Boolean"):
                self.verify(values, preserve=bad)

    def test_success_special_and_invalid_errno_are_rejected(self):
        for bad in (0, -1, -2, -3, 1 << 31, True, "45", None):
            with self.subTest(errno=bad), self.assertRaisesRegex(ValueError, "positive signed"):
                self.verify(self.fixture(), errno=bad)

    def test_errno_must_match_actual_prepared_return(self):
        with self.assertRaisesRegex(ValueError, "x0"):
            self.verify(self.fixture(), errno=22)

    def test_wrong_x1_cannot_be_hidden_in_both_prepared_and_actual(self):
        values = self.fixture()
        values[2]["x1"] = values[4]["x1"] = values[0]["x1"]
        with self.assertRaisesRegex(ValueError, "x1"):
            self.verify(values)

    def test_every_prepared_nonreturn_register_matches_entry(self):
        for name in self.fixture()[2]:
            if name in ("x0", "x1"):
                continue
            values = self.fixture()
            values[2][name] ^= 1
            mapped = {"fp": "x29", "lr": "x30"}.get(name, name)
            if mapped in values[4]:
                values[4][mapped] = values[2][name]
            with self.subTest(register=name), self.assertRaisesRegex(ValueError, name):
                self.verify(values)

    def test_each_final_register_is_required_to_match(self):
        for name in self.fixture()[4]:
            if name == "cpsr":
                continue
            values = self.fixture()
            values[4][name] ^= 1
            with self.subTest(register=name), self.assertRaisesRegex(ValueError, name):
                self.verify(values)

    def test_all_prepared_and_actual_cpsr_bits_are_checked(self):
        for stage in ("prepared", "actual"):
            for bit in range(32):
                values = self.fixture()
                if stage == "prepared":
                    values[3] ^= 1 << bit
                    values[4]["cpsr"] = values[3]
                else:
                    values[4]["cpsr"] ^= 1 << bit
                with self.subTest(stage=stage, bit=bit), self.assertRaises(ValueError):
                    self.verify(values)

    def test_non_el0_entry_is_not_accepted(self):
        for mode in (1, 4, 5, 8, 9, 12, 13, 31):
            values = self.fixture()
            values[1] |= mode
            with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, "EL0t"):
                self.verify(values)

    def test_restart_pc_is_not_an_ordinary_error_completion(self):
        values = self.fixture()
        values[2]["pc"] -= 4
        values[4]["pc"] -= 4
        with self.assertRaisesRegex(ValueError, "pc"):
            self.verify(values)

    def test_complete_inventory_is_required_at_every_stage(self):
        for index in (0, 2, 4):
            for name in self.fixture()[index]:
                values = self.fixture()
                del values[index][name]
                with self.subTest(stage=index, missing=name), self.assertRaisesRegex(ValueError, "register set"):
                    self.verify(values)
            values = self.fixture()
            values[index]["unexpected"] = 0
            with self.subTest(stage=index, extra=True), self.assertRaisesRegex(ValueError, "register set"):
                self.verify(values)

    def test_unsigned_fields_reject_boolean_or_out_of_range_values(self):
        for index, name in ((0, "x18"), (0, "far"), (2, "x1"), (4, "x29")):
            for bad in (-1, 1 << 64, True, "0", None):
                values = self.fixture()
                values[index][name] = bad
                with self.subTest(stage=index, name=name, bad=bad), self.assertRaisesRegex(ValueError, "unsigned"):
                    self.verify(values)
        for index in (1, 3, 4):
            for bad in (-1, 1 << 32, True, "0", None):
                values = self.fixture()
                if index == 4:
                    values[index]["cpsr"] = bad
                else:
                    values[index] = bad
                with self.subTest(stage=index, bad=bad), self.assertRaisesRegex(ValueError, "unsigned"):
                    self.verify(values)

    def test_success_checker_still_rejects_cf_one(self):
        values = self.fixture()
        with self.assertRaisesRegex(ValueError, "successful ordinary"):
            verify_successful_ordinary_return(values[2], values[3], values[4], preserve_x18=False)
        values[3] &= ~0x20000000
        values[4]["cpsr"] = values[3]
        with self.assertRaisesRegex(ValueError, "CF=1"):
            self.verify(values)


if __name__ == "__main__":
    unittest.main()
