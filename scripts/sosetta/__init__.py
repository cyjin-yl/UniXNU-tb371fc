"""Sosetta (Snapdragon Rosetta): sparse static translation for Route A.

Source and target share the A64 base instruction set, so nothing is
retranslated wholesale and no address moves. Only instructions that the
selected target CPU does not implement are handled, each in one of three ways:

* ``inline``   one equal-width replacement word;
* ``island``   a branch to an out-of-line sequence placed in the zero slack
               that already ends an executable segment, then a branch back;
* ``retained`` left byte-for-byte unchanged and recorded with its feature.
               It still raises an Undefined Instruction exception if executed.

Nothing is replaced by NOP merely to make an image look compatible. Sosetta
runs after the existing equal-width PAuth lowering and never weakens its
Mach-O, CFG, proof or signature checks. See docs/SOSETTA.md.
"""

SCHEMA = "sosetta-translation-v1"
