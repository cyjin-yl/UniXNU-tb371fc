"""The linker's PIE Mach-header symbol is metadata, never a code root."""
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from route_a_zeta import zeta_macho_entries as entries
from route_a_zeta import zeta_userland_code as code

BASE = 0x100000000


def fixture(*, base=BASE, name=b'__mh_execute_header', kind=0xf, section=1,
            desc=0x10, value=None, filetype=2, flags=0x200000, text_offset=0x400):
    value = base if value is None else value
    text = struct.pack('<2I16s4Q4I', 0x19, 152, b'__TEXT', base, 0x1000, 0, 0x1000,
                       5, 5, 1, 0)
    text += struct.pack('<16s16s2Q8I', b'__text', b'__TEXT', base + text_offset, 4,
                        text_offset, 2, 0, 0, 0x80000400, 0, 0, 0)
    link = struct.pack('<2I16s4Q4I', 0x19, 72, b'__LINKEDIT', base + 0x1000,
                       0x1000, 0x1000, 0x200, 1, 1, 0, 0)
    commands = text + link + struct.pack('<6I', 2, 24, 0x1000, 1, 0x1020, 0x40)
    data = bytearray(0x1200)
    struct.pack_into('<8I', data, 0, 0xfeedfacf, 0x0100000c, 2, filetype, 3,
                     len(commands), flags, 0)
    data[32:32 + len(commands)] = commands
    if text_offset >= 32 + len(commands):
        struct.pack_into('<I', data, text_offset, 0xd65f0fff)
    struct.pack_into('<IBBHQ', data, 0x1000, 1, kind, section, desc, value)
    data[0x1021:0x1021 + len(name)] = name
    return data


class MachHeaderSymbolTests(unittest.TestCase):
    def test_linker_pie_header_is_an_exact_declared_address(self):
        for base in (BASE, 0x123400000):
            self.assertEqual(entries.standalone_declared_entries(fixture(base=base)), {base})

    def test_header_declaration_does_not_prove_text_or_grant_a_root(self):
        data = fixture()
        section = dict(name='__text', addr=BASE + 0x400, offset=0x400, size=4)
        info = dict(segments=[dict(name='__TEXT', vmaddr=BASE, sections=[section])])
        result = code.prove(data, info, [section], lambda address, size: address - BASE)
        self.assertEqual(result[1], {})

    def test_name_alone_cannot_authorize_an_out_of_section_symbol(self):
        cases = [dict(name=b'__mh_execute_headerX'), dict(value=BASE + 4), dict(kind=0xe),
                 dict(desc=0), dict(desc=0x90), dict(flags=0), dict(filetype=6),
                 dict(section=2), dict(text_offset=16)]
        for kw in cases:
            with self.subTest(fields=kw), self.assertRaises(ValueError):
                entries.standalone_declared_entries(fixture(**kw))

    def test_other_outside_symbol_is_still_rejected(self):
        with self.assertRaisesRegex(ValueError, 'leaves its section'):
            entries.standalone_declared_entries(fixture(name=b'arbitrary_symbol'))

    def test_regular_defined_symbol_inside_section_still_works(self):
        self.assertEqual(entries.standalone_declared_entries(
            fixture(name=b'normal', desc=0, value=BASE + 0x400)), {BASE + 0x400})

    def test_nonpie_absolute_header_needs_no_section_exception(self):
        self.assertEqual(entries.standalone_declared_entries(
            fixture(kind=3, section=0, flags=0)), {BASE})


if __name__ == '__main__':
    unittest.main()
