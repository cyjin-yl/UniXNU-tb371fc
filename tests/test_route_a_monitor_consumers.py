"""Incoming-monitor and event provenance, distinct from code/entry closure."""
from pathlib import Path
import importlib.util
import unittest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('monitor_consumers', ROOT / 'scripts/arm64_lowering/monitor_consumers.py')
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)


def graph(*instructions):
    return {4 * index: value for index, value in enumerate(instructions)}


class MonitorConsumerTests(unittest.TestCase):
    def analyze(self, instructions, entries=(0,), tables=(), proven=None, known_data=()):
        return M.analyze(instructions, instructions if proven is None else proven, tables,
                         entries, known_data=known_data)

    def test_fresh_load_dominates_store_but_normal_return_is_not_entry_closure(self):
        value = self.analyze(graph(('ldxr', 'w1, [x2]'), ('cbnz', 'w1, #0xc'),
                                   ('stxr', 'wzr, w0, [x2]'), ('ret', '')))
        self.assertTrue(value['local_consumer_independence'])
        self.assertFalse(value['complete_entry_closure'])
        self.assertFalse(value['eligible_to_discharge_live_escapes'])
        self.assertEqual(value['frontier_counts'], {'return-destination-provenance-unresolved': 1})

    def test_declared_middle_entry_denies_fresh_load_dominance(self):
        value = self.analyze(graph(('ldxr', 'w1, [x2]'), ('stxr', 'wzr, w0, [x2]'), ('ret', '')), entries=(0, 4))
        self.assertFalse(value['local_consumer_independence'])
        self.assertEqual(value['consumers'][0]['unsafe_states'], [(True, M.EVENT_INCOMING)])

    def test_conditional_path_bypassing_load_is_not_hidden_by_safe_path(self):
        value = self.analyze(graph(('cbz', 'x0, #8'), ('ldxr', 'w1, [x2]'),
                                   ('stxr', 'wzr, w0, [x2]'), ('ret', '')))
        self.assertFalse(value['local_consumer_independence'])

    def test_unknown_callee_return_cannot_preserve_a_fresh_monitor_assumption(self):
        value = self.analyze(graph(('ldxr', 'w1, [x2]'), ('blr', 'x7'),
                                   ('stxr', 'wzr, w0, [x2]'), ('ret', '')))
        self.assertFalse(value['local_consumer_independence'])
        self.assertEqual(value['frontier_counts']['computed-call-destination-unresolved'], 1)

    def test_first_wfe_needs_an_independent_event_state(self):
        for prefix in (('nop', ''), ('ldaxr', 'x1, [x2]'), ('clrex', '')):
            with self.subTest(prefix=prefix):
                value = self.analyze(graph(prefix, ('wfe', ''), ('brk', '#0')))
                self.assertFalse(value['local_consumer_independence'])

    def test_sevl_makes_only_the_first_wait_immediate(self):
        first = self.analyze(graph(('sevl', ''), ('wfe', ''), ('brk', '#0')))
        self.assertTrue(first['local_consumer_independence'])
        second = self.analyze(graph(('sevl', ''), ('wfe', ''), ('wfe', ''), ('brk', '#0')))
        self.assertFalse(second['local_consumer_independence'])
        self.assertTrue(second['consumers'][0]['independent_for_declared_graph'])
        self.assertFalse(second['consumers'][1]['independent_for_declared_graph'])

    def test_local_load_after_consumed_local_event_establishes_second_wait_origin(self):
        value = self.analyze(graph(('sevl', ''), ('wfe', ''), ('ldaxr', 'x1, [x2]'),
                                   ('wfe', ''), ('stlxr', 'w3, x4, [x2]'), ('brk', '#0')))
        self.assertTrue(value['local_consumer_independence'])

    def test_wfet_has_no_unjustified_sevl_exemption(self):
        value = self.analyze(graph(('sevl', ''), ('wfet', 'x1'), ('brk', '#0')))
        self.assertFalse(value['local_consumer_independence'])

    def test_closed_table_includes_every_alternative_including_middle_entry(self):
        insns = graph(('br', 'x3'), ('ldxr', 'w1, [x2]'), ('stxr', 'wzr, w0, [x2]'), ('brk', '#0'))
        safe = self.analyze(insns, tables=({'dispatch': 0, 'targets': [4]},))
        self.assertTrue(safe['local_consumer_independence'])
        bad = self.analyze(insns, tables=({'dispatch': 0, 'targets': [4, 8]},))
        self.assertFalse(bad['local_consumer_independence'])

    def test_computed_branch_remains_unknown_even_when_declared_consumers_are_safe(self):
        insns = graph(('ldxr', 'w1, [x2]'), ('stxr', 'wzr, w0, [x2]'), ('br', 'x3'))
        value = self.analyze(insns)
        self.assertTrue(value['local_consumer_independence'])
        self.assertFalse(value['eligible_to_discharge_live_escapes'])
        self.assertEqual(value['frontier_counts'], {'computed-branch-destination-unresolved': 1})

    def test_unproven_consumer_or_other_word_cannot_be_promoted_to_code(self):
        insns = graph(('brk', '#0'), ('stxr', 'wzr, w0, [x2]'))
        value = self.analyze(insns, proven={0})
        self.assertEqual(value['consumer_count'], 0)
        self.assertFalse(value['complete_entry_closure'])
        self.assertEqual(value['frontier_counts'], {'instruction-word-neither-proven-code-nor-known-data': 1,
                                                   'exception-resume-entry-domain-unresolved': 1})

    def test_unreachable_consumer_is_an_explicit_unknown_not_vacuous_success(self):
        value = self.analyze(graph(('brk', '#0'), ('stxr', 'wzr, w0, [x2]'), ('brk', '#0')))
        self.assertFalse(value['local_consumer_independence'])
        self.assertEqual(value['frontier_counts'], {'consumer-not-reached-from-conservative-entries': 1,
                                                   'exception-resume-entry-domain-unresolved': 2})

    def test_cross_owner_edge_is_not_a_closed_exit(self):
        value = self.analyze(graph(('ldxr', 'w1, [x2]'), ('stxr', 'wzr, w0, [x2]'), ('b', '#0x4000')))
        self.assertTrue(value['local_consumer_independence'])
        self.assertFalse(value['complete_entry_closure'])
        self.assertEqual(value['frontier_examples'][0]['target'], '0x4000')

    def test_negative_branch_is_not_reinterpreted_as_a_positive_local_destination(self):
        value = self.analyze(graph(('b', '#-4'), ('brk', '#0')))
        self.assertEqual(value['frontier_examples'][0]['target'], '-0x4')
        self.assertFalse(value['complete_entry_closure'])

    def test_existing_syscall_clears_monitor_but_does_not_certify_every_resume_entry(self):
        value = self.analyze(graph(('svc', '#0x80'), ('stxr', 'wzr, w0, [x2]'), ('brk', '#0')))
        self.assertTrue(value['local_consumer_independence'])
        self.assertFalse(value['complete_entry_closure'])
        self.assertEqual(value['frontier_counts'], {'exception-resume-entry-domain-unresolved': 2})

    def test_declared_entry_outside_instruction_mapping_is_not_silently_dropped(self):
        value = self.analyze(graph(('b', '#0')), entries=(0, 0x4000))
        self.assertFalse(value['complete_entry_closure'])
        self.assertEqual(value['frontier_counts'], {'declared-entry-not-proven-code': 1})
        self.assertEqual(value['frontier_examples'][0]['va'], '0x4000')

    def test_trap_mnemonic_does_not_prove_the_handler_cannot_resume(self):
        for mnemonic in ('brk', 'udf', 'hlt'):
            with self.subTest(mnemonic=mnemonic):
                value = self.analyze(graph((mnemonic, '#0')))
                self.assertFalse(value['complete_entry_closure'])
                self.assertFalse(value['admission_granted'])
                self.assertEqual(value['frontier_counts'], {'exception-resume-entry-domain-unresolved': 1})


if __name__ == '__main__':
    unittest.main()
