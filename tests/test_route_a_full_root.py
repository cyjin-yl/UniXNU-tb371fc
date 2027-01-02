# SPDX-License-Identifier: BSD-2-Clause-Patent
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts/route_a_tb371fc_hw_loader"))
import make_full_root as full  # noqa: E402

LISTING = """/: 
040755   0   0            2 01/01/2027 19:57 usr

usr:
040755   0   0            4 01/01/2027 19:57 bin

usr/bin:
100755   0   0           10 01/01/2027 19:57 tool
100755   0   0            7 01/01/2027 19:57 second name
100644   0   0           {size} 01/01/2027 19:57 words.strings
120755   0   0            4 01/01/2027 19:57 link -> tool
"""


class Lost(unittest.TestCase):
    def test_a_missing_and_an_emptied_file_are_lost(self):
        source = full.files(LISTING.format(size=759))
        self.assertEqual(source, {"/usr/bin/tool": 10, "/usr/bin/second name": 7, "/usr/bin/words.strings": 759})
        root = {"/C" + name: size for name, size in full.files(LISTING.format(size=0)).items()}
        del root["/C/usr/bin/second name"]
        root["/C/usr/bin/tool"] = 99    # converted
        self.assertEqual(full.lost(source, root, {"/C/usr/bin/tool"}, "/C"), ["/C/usr/bin/second name", "/C/usr/bin/words.strings"])

    def test_what_only_the_cryptex_has_gets_a_link(self):
        listing = "".join(f"{directory.strip('/')}:\n" + "".join(f"{kind}0755   0   0            2 01/01/2027 19:57 {name}\n" for kind, name in entries) + "\n"
                          for directory, entries in {
                              "/usr/lib": [("04", "swift"), ("10", "dyld")],
                              "/System/Library": [("12", "W.framework -> ../Cryptexes/OS/System/Library/W.framework")],
                              "/System": [("04", "Library")], "/usr": [("04", "lib")], "": [("04", "usr"), ("04", "System")],
                              full.CRYPTEX: [("04", "usr"), ("04", "System")], full.CRYPTEX + "/usr": [("04", "lib")],
                              full.CRYPTEX + "/usr/lib": [("10", "libA.dylib"), ("10", "dyld"), ("12", "libB.dylib -> libA.dylib"), ("04", "new")],
                              full.CRYPTEX + "/usr/lib/new": [("10", "inside")],
                              full.CRYPTEX + "/System": [("04", "Library")], full.CRYPTEX + "/System/Library": [("04", "W.framework")]}.items())
        self.assertEqual(full.cryptex_links(listing), {
            f"/usr/lib/{name}": f"../../System/Cryptexes/OS/usr/lib/{name}" for name in ("libA.dylib", "libB.dylib", "new")})

    def test_our_bundle_among_the_extensions_is_protected(self):
        place = "/System/Library/Extensions/"
        self.assertEqual(full.protected_own({place + "N.bundle/Contents/MacOS/N": b"", "/usr/local/bin/tool": b"", place + "N.publish": b""}),
                         [place + name for name in ("N.bundle", "N.bundle/Contents", "N.bundle/Contents/MacOS", "N.bundle/Contents/MacOS/N", "N.publish")])


if __name__ == "__main__":
    unittest.main()
