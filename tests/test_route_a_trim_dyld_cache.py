"""Tests for make_launchd_root helpers and the standalone Rust cache-cut/seal CLI.

The legacy Python ``trim_dyld_cache.py`` and ``dsc/soft2.py`` scripts were
retired once ``cyjin-yl/sosetta`` v0.3.0 provided pure-Rust ``cache-cut``,
``cache-seal``, and ``cache-soft-links`` (covered by ``cache_trim`` unit and
integration tests in ``cyjin-yl/sosetta``).
"""
from __future__ import annotations

from pathlib import Path
import io
import plistlib
import tarfile
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "scripts/route_a_tb371fc_hw_loader"))
import make_launchd_root
import sosetta_cli


class TrimAndRootTest(unittest.TestCase):
    def test_link_prefixes_preserve_boundaries_versions_and_nested_frameworks(self):
        base = "/Library/Ω.framework"
        inner = f"{base}/Versions/A/Frameworks/Inner.framework"
        programs = [f"{base}/Versions/A/Ω", f"{inner}/Versions/B/Inner"]
        names = [f"{base}/Versions/A/ResourcesElse/a", f"{base}/Versions/B/Resources/a",
                 f"{base}/Versions/A/PlugIns", f"{base}/Versions/A/Support-/a",
                 f"{inner}/Versions/B/Resources/en/a", f"{base}/Versions/A/Support/y",
                 f"{inner}/Versions/B/Resources/en/a", f"{inner}/Versions/B/XPCServices/Z"]
        before = names.copy()
        links = make_launchd_root.cached_links(programs, names)
        self.assertEqual(names, before)
        self.assertEqual(links, make_launchd_root.cached_links(programs, reversed(names)))
        self.assertIn(f"{base}/Frameworks", links)
        self.assertIn(f"{base}/Support", links)
        self.assertIn(f"{inner}/Resources", links)
        self.assertIn(f"{inner}/XPCServices", links)
        self.assertNotIn(f"{base}/Resources", links)
        self.assertNotIn(f"{base}/PlugIns", links)
        self.assertNotIn(f"{inner}/Support", links)
        self.assertNotIn(f"{inner}/Resources", make_launchd_root.cached_links(programs, []))

    def test_standalone_sosetta_exposes_cache_trim_subcommands(self):
        sroot = sosetta_cli.sosetta_root()
        self.assertTrue((sroot / "crates/sosetta-cli/src/cache_trim.rs").is_file())
        self.assertTrue((sroot / "crates/sosetta-cli/tests/cache_trim.rs").is_file())
        proc = subprocess.run([str(sosetta_cli.binary()), "--help"], capture_output=True, text=True)
        combined = proc.stdout + proc.stderr
        for subcmd in ("cache-cut", "cache-seal", "cache-soft-links"):
            self.assertIn(subcmd, combined, f"missing {subcmd} in sosetta --help")

    def test_the_kernel_gets_each_directory_of_the_data_volume_before_its_files(self):
        base = make_launchd_root.DATA_TEMPLATE + "private/var/db/"
        text = make_launchd_root.data_list({base + "dslocal/nodes/Default/users/root.plist": b"", "/etc/hosts": b"",
                                            base + "other": b""})
        # The account records are a link to the root: opendirectoryd wants them on APFS.
        self.assertEqual(text.decode().splitlines(), [
            "555 private/var/empty/", "755 private/var/db/", "120755 private/var/db/dslocal", "755 private/var/db/caches/",
            "755 private/var/db/caches/opendirectory/", "644 private/var/db/other"])

    def test_the_index_of_the_account_records_is_on_the_data_volume(self):
        node = make_launchd_root.DATA_TEMPLATE + "private/var/db/dslocal/nodes/Default/"
        self.assertEqual(make_launchd_root.account_index({node + "users/root.plist": b""}),
                         {node + "sqlindex": "/private/var/db/caches/opendirectory/sqlindex"})
        self.assertEqual(make_launchd_root.account_index({"/etc/hosts": b""}), {})

    def test_services_get_the_home_directories_of_their_accounts(self):
        node = make_launchd_root.DATA_TEMPLATE + "private/var/db/dslocal/nodes/Default/users/"
        accounts = {node + f"{i}.plist": plistlib.dumps({"home": [home], "uid": [uid], "gid": ["9"]}) for i, (home, uid) in enumerate(
            [("/var/db/b", "7"), ("/var/ma", "8"), ("/var/empty", "5"), ("/var/root", "0"), ("/Users/x", "501"), ("/var/$(x)", "6")])}
        self.assertEqual(make_launchd_root.home_list({**accounts, "/etc/hosts": b""}), b"7 9 db/b\n8 9 ma\n")

    def test_only_the_wanted_languages_stay(self):
        table = {"en_GB": {"a": "b"}, "zh_CN": {"a": "c"}, "zh_TW": {"a": "d"}, "de": {"a": "e"}, "LocProvenance": {"en": 1}}
        plain = {"/A.app/Contents/Resources/X.loctable": plistlib.dumps(table), "/A.app/Contents/Resources/de.lproj/M.nib": b"1",
                 "/A.app/Contents/Resources/Base.lproj/M.nib": b"2", "/A.app/Contents/Resources/en.lproj/M.nib": b"3", "/own/de.lproj/x": b"4"}
        make_launchd_root.keep_languages(plain, list(plain)[:4], ["en", "zh_CN"])
        self.assertEqual(sorted(plain), ["/A.app/Contents/Resources/Base.lproj/M.nib", "/A.app/Contents/Resources/X.loctable",
                                         "/A.app/Contents/Resources/en.lproj/M.nib", "/own/de.lproj/x"])
        self.assertEqual(sorted(plistlib.loads(plain["/A.app/Contents/Resources/X.loctable"])), ["LocProvenance", "en_GB", "zh_CN"])

    def test_a_copied_bundle_has_its_empty_language_directories(self):
        names = [f"/{bundle}/Resources/{name}.lproj" for bundle in ("A", "B") for name in ("Base", "English", "de", "en", "en_GB", "zh_CN")]
        taken, languages = ["/A/Resources/X.loctable"], ["en"]
        kept = make_launchd_root.language_directories(names, taken, languages)
        self.assertEqual(kept, [f"/A/Resources/{name}.lproj" for name in ("Base", "English", "en", "en_GB")])
        self.assertEqual(len(make_launchd_root.language_directories(names, taken, [])), 6)
        with tarfile.open(fileobj=io.BytesIO(make_launchd_root.root_tar({}, {}, {taken[0]: b"x"}, empty=kept))) as tar:
            self.assertTrue(tar.getmember("A/Resources/en.lproj").isdir())

    def test_the_service_cache_keeps_what_the_root_has(self):
        job, there, missing = "/System/Library/LaunchDaemons/a.plist", "/System/Library/A.appex", "/System/Library/B.appex"
        cache = {"LaunchDaemons": {job: {"Label": "a"}, "other": {}}, "AppExtensions": {there: {"x": 1}, missing: {}},
                 "Symlinks": {"a": "b"}, "SystemLibraryTreeState": {"a": {}}, "VersionNumber": 7}
        image = type("Image", (), {"read": staticmethod(lambda name: plistlib.dumps(
            cache if name == make_launchd_root.SERVICE_CACHE else {"Label": "a"}))})
        made = plistlib.loads(make_launchd_root.service_cache(image, [job], {}, [there + "/Contents/Info.plist"]))
        self.assertEqual(made, {"LaunchDaemons": {job: {"Label": "a"}}, "AppExtensions": {there: {"x": 1}}, "Symlinks": {},
                                "SystemLibraryTreeState": {}, "VersionNumber": 7})

    def test_a_framework_whose_library_is_in_the_cache_keeps_its_links(self):
        base = "/System/Library/Frameworks/Security.framework"
        self.assertEqual(make_launchd_root.cached_links([f"{base}/Versions/A/Security", "/usr/lib/libz.1.dylib"],
                                                        [f"{base}/Versions/A/Resources/csp.mdsinfo",
                                                         f"{base}/Versions/A/PlugIns/csparser.bundle/Contents/Info.plist",
                                                         f"{base}/Versions/A/XPCServices/authd.xpc/Contents/MacOS/authd"]),
                         {f"{base}/Security": "Versions/Current/Security", f"{base}/Versions/Current": "A",
                          f"{base}/PlugIns": "Versions/Current/PlugIns",
                          f"{base}/Resources": "Versions/Current/Resources",
                          f"{base}/XPCServices": "Versions/Current/XPCServices"})


if __name__ == "__main__":
    unittest.main()
