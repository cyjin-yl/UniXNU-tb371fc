"""macOS collection input boundaries; no Apple payload or kernel execution."""
from copy import deepcopy
import hashlib
from pathlib import Path
import plistlib
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import build_route_a_macos_fileset as build
import build_route_a_macos_platform as platform
import build_route_a_fileset as fileset
import build_route_a_macos_runtime as runtime
import relink_route_a_fileset as relink


def source_receipt():
    env = dict(relink.corecrypto.Journal(Path("/build/tmp")).environment,
               UNIXNU_XNU_TARGET="macosx", DARWIN_TRIPLE="arm64-apple-ios27.0")
    argv = ["/tools/clang++", "-arch", "arm64", "-filelist", "/build/inputs/link.filelist",
            "/build/corecrypto.a", "-Wl,-map,/build/kernel.map", "-o", "/build/kernel.unsealed.macho",
            "-Wl,-force_load,/build/platform/libArmCpu.a", "-Wl,-force_load,/build/platform/libArmDTPlatform.a"]
    command = dict(argv=argv, cwd="/original/objects", environment=env,
                   exit=0, reaped=True, group_absent_after_wait=True)
    baseline = deepcopy(command)
    baseline["argv"][-3] = "/build/baseline/kernel.macho"
    armcpu_member = "/build/platform/libArmCpu.a(ArmCpu.o)"
    verification = dict(
        components=[dict(component="ArmCpu", map_member=armcpu_member),
                    dict(component="ArmDTPlatform", map_member="/build/platform/libArmDTPlatform.a(ArmDTPlatform.o)")],
        armcpu_spi_definitions={name: armcpu_member for name in platform.ARMCPU_SPI_SYMBOLS})
    return dict(schema=relink.MACOS_SCHEMA, status="provider_built_linked_loaded", build_verified=True,
                input_recheck={"unchanged": True}, undefined_symbol_count=0,
                macos_prepared_inventory_sha256=runtime.PREPARED_INVENTORY,
                platform_report={"path": "/build/platform/report.json"}, platform_archives_linked=True,
                platform_link_verification=verification,
                macos_configuration=dict(kernel_os="XNU_TARGET_OS_OSX", ordinary_arm64=True,
                                         source_crypto_provider=1),
                archive={"path": "/build/corecrypto.a"},
                link=dict(argv=argv, cwd=command["cwd"], environment=env,
                          filelist={"path": "/build/inputs/link.filelist"},
                          unsealed_kernel={"path": "/build/kernel.unsealed.macho"}),
                commands=[baseline, command])


class MacOSFinalLinkSelection(unittest.TestCase):
    def test_final_link_is_selected_among_successful_baseline_links(self):
        record = source_receipt()
        self.assertIs(relink.macos_link_command(record), record["commands"][1])
        redirected = relink.relink_command(record["link"]["argv"], Path("/new"))
        self.assertEqual(redirected[-3:], list(relink.FLAGS))
        self.assertIn("/build/inputs/link.filelist", redirected)
        self.assertIn("/build/corecrypto.a", redirected)
        self.assertNotIn("/build/baseline/kernel.macho", redirected)

    def test_strong_armcpu_spi_definitions_admit_the_final_fileset_link(self):
        record = source_receipt()
        self.assertIs(relink.macos_link_command(record), record["commands"][1])

    def test_missing_or_unlinked_platform_evidence_is_rejected(self):
        record = source_receipt()
        record["platform_archives_linked"] = False
        with self.assertRaisesRegex(ValueError, "requires linked ArmCpu and ArmDTPlatform archives"):
            relink.macos_link_command(record)
        record = source_receipt()
        del record["platform_link_verification"]
        with self.assertRaisesRegex(ValueError, "requires platform link verification"):
            relink.macos_link_command(record)

    def test_spi_definitions_must_belong_to_the_armcpu_archive_member(self):
        for owner in ("/build/platform/libArmCpu.a(board_stub.o)",
                      "/build/platform/libArmCpu.a(ArmDTPlatform.o)",
                      "/build/platform/libOther.a(ArmCpu.o)"):
            record = source_receipt()
            for name in platform.ARMCPU_SPI_SYMBOLS:
                record["platform_link_verification"]["armcpu_spi_definitions"][name] = owner
            with self.subTest(owner=owner), \
                    self.assertRaisesRegex(ValueError, "SPI symbols are not the verified ArmCpu archive member"):
                relink.macos_link_command(record)

    def test_armcpu_component_cannot_name_another_archive_member(self):
        record = source_receipt()
        component = next(item for item in record["platform_link_verification"]["components"]
                         if item["component"] == "ArmCpu")
        component["map_member"] = "/build/platform/libArmCpu.a(board_stub.o)"
        with self.assertRaisesRegex(ValueError, "ArmCpu platform link names the wrong archive member"):
            relink.macos_link_command(record)

    def test_verified_platform_archives_must_be_force_loaded(self):
        record = source_receipt()
        argv = record["link"]["argv"]
        argv.remove("-Wl,-force_load,/build/platform/libArmCpu.a")
        record["commands"][1]["argv"] = list(argv)
        with self.assertRaisesRegex(ValueError, "ArmCpu platform archive was not force-loaded"):
            relink.macos_link_command(record)

    def test_report_cannot_substitute_the_other_os_or_unprepared_build(self):
        for field, value in (("schema", "route-a-corecrypto-build-v1"),
                             ("macos_prepared_inventory_sha256", "0" * 64),
                             ("undefined_symbol_count", 1), ("build_verified", False)):
            record = source_receipt()
            record[field] = value
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "own prepared inputs"):
                relink.macos_link_command(record)
        record = source_receipt()
        record["macos_configuration"]["kernel_os"] = "XNU_TARGET_OS_IOS"
        with self.assertRaisesRegex(ValueError, "ordinary macOS provider ABI"):
            relink.macos_link_command(record)

    def test_only_the_completed_recorded_final_link_is_accepted(self):
        for key, value in (("exit", 1), ("reaped", False), ("group_absent_after_wait", False)):
            record = source_receipt()
            record["commands"][1][key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "finish cleanly"):
                relink.macos_link_command(record)
        record = source_receipt()
        record["commands"].append(deepcopy(record["commands"][1]))
        with self.assertRaisesRegex(ValueError, "unique recorded final link"):
            relink.macos_link_command(record)

    def test_changed_filelist_output_or_archive_cannot_reuse_the_receipt(self):
        for key in ("filelist", "unsealed_kernel"):
            record = source_receipt()
            record["link"][key]["path"] = "/other/input"
            with self.subTest(key=key), self.assertRaises(ValueError):
                relink.macos_link_command(record)
        record = source_receipt()
        record["archive"]["path"] = "/other/corecrypto.a"
        with self.assertRaisesRegex(ValueError, "recorded objects and provider archive"):
            relink.macos_link_command(record)

    def test_journal_defaults_are_reconstructed_for_older_link_receipts(self):
        record = source_receipt()
        record["link"]["environment"] = {key: value for key, value in record["link"]["environment"].items()
                                           if key not in {"PATH", "LANG", "LC_ALL", "ZERO_AR_DATE", "TZ"}}
        self.assertIs(relink.macos_link_command(record), record["commands"][1])
        record["link"]["environment"]["DARWIN_TRIPLE"] = "arm64e-apple-macos27.0"
        with self.assertRaisesRegex(ValueError, "invocation differs"):
            relink.macos_link_command(record)


class MacOSTargetBinding(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="macos-fileset-input-")
        self.addCleanup(temporary.cleanup)
        self.out = Path(temporary.name)
        self.kernel = self.out / "authored-provider-input"
        self.kernel.write_bytes(b"authored bytes for input identity tests only")
        self.manifest = self.out / "BuildManifest.plist"
        self.manifest_data = dict(ProductVersion="27.3", ProductBuildVersion="26C5035r",
                                  SupportedProductTypes=["Mac17,11"],
                                  BuildIdentities=[{"Info": {"DeviceClass": "k114cap"}}])
        self.save_manifest()

    def save_manifest(self):
        self.manifest.write_bytes(plistlib.dumps(self.manifest_data))

    def test_manifest_alone_cannot_admit_a_foreign_collection(self):
        with self.assertRaisesRegex(ValueError, "fixed 26C5035r mac17j or vma2"):
            build.target_input(self.kernel, self.manifest)

    def test_target_manifest_and_source_digest_are_independent_requirements(self):
        digest = relink.identity(self.kernel)["sha256"]
        for name in ("mac17j", "vma2"):
            with self.subTest(collection=name), \
                    patch.dict(build.KERNELCACHES, {name: digest}):
                target, source = build.target_input(self.kernel, self.manifest)
                self.assertTrue(target["manifest_verified"])
                self.assertFalse(target["binary_membership_verified"])
                self.assertEqual((source["sha256"], source["collection"]), (digest, name))
        with patch.object(build, "KERNELCACHES", {"mac17j": digest}):
            self.manifest_data["ProductBuildVersion"] = "24A446"
            self.save_manifest()
            with self.assertRaisesRegex(ValueError, "selected target"):
                build.target_input(self.kernel, self.manifest)


class MacOSEarlySecurity(unittest.TestCase):
    def test_default_image4_selection_does_not_inject_amfi_initialization(self):
        self.assertIsNone(build.early_security(build.DEFAULT_ROOTS, False, "mac17j"))
        with self.assertRaisesRegex(ValueError, "explicit root"):
            build.early_security(build.DEFAULT_ROOTS, True, "mac17j")
        roots = [*build.DEFAULT_ROOTS, fileset.AMFI_PROVIDER]
        self.assertEqual(build.early_security(roots, True, "mac17j"),
                         {fileset.AMFI_PROVIDER: fileset.MACOS_AMFI_INITIALIZER})
        self.assertEqual(build.early_security(roots, True, "vma2"),
                         {fileset.AMFI_PROVIDER: fileset.VMA2_AMFI_INITIALIZER})

    def test_original_wrapper_and_complete_source_pins_remain_profile_specific(self):
        old = fileset.early_security_identity({fileset.AMFI_PROVIDER: fileset.AMFI_INITIALIZER})
        new = fileset.early_security_identity({fileset.AMFI_PROVIDER: fileset.MACOS_AMFI_INITIALIZER})
        lane = fileset.early_security_identity({fileset.AMFI_PROVIDER: fileset.VMA2_AMFI_INITIALIZER})
        self.assertEqual(old, (fileset.AMFI_SOURCE_SHA256, fileset.AMFI_FUNCTIONS))
        self.assertEqual(new, (fileset.MACOS_AMFI_SOURCE_SHA256, fileset.MACOS_AMFI_FUNCTIONS))
        self.assertEqual(lane, (fileset.VMA2_AMFI_SOURCE_SHA256, fileset.VMA2_AMFI_FUNCTIONS))
        self.assertEqual(len({old[0], new[0], lane[0]}), 3)
        self.assertEqual(len({old[1][0][0], new[1][0][0], lane[1][0][0]}), 3)
        # vma2's copy is mac17j's moved by one __TEXT_EXEC shift: same sizes,
        # and the wrapper, which encodes no address, keeps its digest.
        shifts = {b[0] - a[0] for a, b in zip(new[1], lane[1])}
        self.assertEqual(len(shifts), 1)
        self.assertEqual([f[1] for f in new[1]], [f[1] for f in lane[1]])
        self.assertEqual(new[1][0][2], lane[1][0][2])
        paths = [fileset.MACOS_AMFI_PROFILES[digest]["registration_path"] for digest in (new[0], lane[0])]
        self.assertEqual({paths[1][key] - paths[0][key] for key in paths[0]}, shifts)
        for functions in (old[1], new[1], lane[1]):
            # A void implementation is not interchangeable with its int kmod
            # wrapper, even when the source image itself is known.
            for address, _, _ in functions[1:]:
                with self.subTest(address=address), self.assertRaisesRegex(ValueError, "ABI identity"):
                    fileset.early_security_identity({fileset.AMFI_PROVIDER: address})

    def test_named_macos_wrapper_still_requires_the_exact_complete_collection(self):
        request = {fileset.AMFI_PROVIDER: fileset.MACOS_AMFI_INITIALIZER}
        with self.assertRaisesRegex(ValueError, "source identity"):
            fileset.review_early_security(b"authored foreign collection", None, set(request), request)


class MacOSNamedPairing(unittest.TestCase):
    def setUp(self):
        self.names = SimpleNamespace(symbol_bearing=Mock(return_value=True),
                                     match_by_names=Mock(return_value={"method": "symbol-names"}))
        self.stripped_matcher = SimpleNamespace(match_images=Mock(side_effect=AssertionError("stripped matcher used")))
        self.modules = {"fileset_names": self.names, "fileset_match": self.stripped_matcher}

    def test_named_target_uses_original_kernel_view_and_the_name_mapping_api(self):
        value = build.named_mapping(b"named original", b"ordinary native", self.modules)
        self.assertEqual(value["method"], "symbol-names")
        self.names.symbol_bearing.assert_called_once_with(b"named original", entry_name="com.apple.kernel", minimum=4000)
        self.names.match_by_names.assert_called_once_with(b"named original", b"ordinary native", entry_name="com.apple.kernel")
        self.stripped_matcher.match_images.assert_not_called()

    def test_missing_symbols_do_not_fall_back_to_an_unrelated_fixture(self):
        self.names.symbol_bearing.return_value = False
        with self.assertRaisesRegex(ValueError, "required original symbols"):
            build.named_mapping(b"stripped original", b"ordinary native", self.modules)
        self.names.match_by_names.assert_not_called()
        self.stripped_matcher.match_images.assert_not_called()

    def test_other_pairing_methods_cannot_be_reported_as_named_target_mapping(self):
        self.names.match_by_names.return_value = {"method": "code-matching"}
        with self.assertRaisesRegex(ValueError, "named target's symbols"):
            build.named_mapping(b"named original", b"ordinary native", self.modules)


class MacOSSavedPairing(unittest.TestCase):
    def setUp(self):
        self.raw, self.native = b"authored original", b"authored ordinary kernel"
        self.modules = {
            "fileset_names": SimpleNamespace(names_signature=lambda: "current-names-signature"),
            "fileset_match": SimpleNamespace(MATCHER_VERSION=7),
        }
        self.mapping = dict(method="symbol-names", matcher_version=7,
                            matcher_signature="current-names-signature",
                            inputs=dict(kernelcache_sha256=hashlib.sha256(self.raw).hexdigest(),
                                        native_sha256=hashlib.sha256(self.native).hexdigest(),
                                        entry="com.apple.kernel"),
                            functions={}, data={})

    def test_reuse_preserves_the_original_pairing(self):
        original = deepcopy(self.mapping)
        self.assertIs(build.check_named_mapping(self.mapping, self.raw, self.native, self.modules), self.mapping)
        self.assertEqual(self.mapping, original)

    def test_matching_names_do_not_admit_different_input_bytes_or_entry(self):
        for raw, native in ((b"another original", self.native), (self.raw, b"another native")):
            with self.subTest(raw=raw, native=native), self.assertRaisesRegex(ValueError, "another collection"):
                build.check_named_mapping(self.mapping, raw, native, self.modules)
        self.mapping["inputs"]["entry"] = "com.apple.other"
        with self.assertRaisesRegex(ValueError, "another collection"):
            build.check_named_mapping(self.mapping, self.raw, self.native, self.modules)

    def test_foreign_method_or_changed_matcher_is_rejected(self):
        for field, value, message in (("method", "code-matching", "not a symbol-names"),
                                      ("matcher_version", 6, "fixed named matcher"),
                                      ("matcher_signature", "old", "fixed named matcher")):
            mapping = dict(self.mapping, **{field: value})
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, message):
                build.check_named_mapping(mapping, self.raw, self.native, self.modules)


if __name__ == "__main__":
    unittest.main()
