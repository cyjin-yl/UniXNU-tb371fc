"""The --writer suite exercises real APFS images with authored data only."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import plistlib
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import build_route_a_macos_service_root as root

LOGGER = "/usr/sbin/syslogd"
COMPOSITOR = "/System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/Resources/WindowServer"
LOG_JOB = dict(Label=root.SYSLOG, ProgramArguments=[LOGGER, "-d"],
               MachServices={"com.apple.system.logger": True})
WINDOW_JOB = dict(Label=root.WINDOW, Program=COMPOSITOR, RunAtLoad=False)
WRITER = VERIFIED = None


class Jobs(unittest.TestCase):
    def test_program_arguments_and_program(self):
        for job, expected in ((LOG_JOB, LOGGER), (WINDOW_JOB, COMPOSITOR)):
            for fmt in (plistlib.FMT_XML, plistlib.FMT_BINARY):
                raw = plistlib.dumps(job, fmt=fmt)
                self.assertEqual(root.job_program(job["Label"], raw), expected)

    def test_logger_registration_requires_true_or_options(self):
        for value in (False, 1, "", "true", []):
            job = dict(LOG_JOB, MachServices={"com.apple.system.logger": value})
            with self.subTest(value=value), self.assertRaises(ValueError):
                root.job_program(root.SYSLOG, plistlib.dumps(job))
        options = {"com.apple.system.logger": {"ResetAtClose": True}}
        raw = plistlib.dumps(dict(LOG_JOB, MachServices=options))
        self.assertEqual(root.job_program(root.SYSLOG, raw), LOGGER)

    def test_wrong_label_path_and_service(self):
        for change in (dict(Label="another.job"), dict(Program=COMPOSITOR),
                       dict(ProgramArguments=[]), dict(MachServices={})):
            with self.subTest(change=change), self.assertRaises(ValueError):
                root.job_program(root.SYSLOG, plistlib.dumps(dict(LOG_JOB, **change)))
        for program in ("WindowServer", "/tmp/../WindowServer", "//usr/WindowServer",
                        "/bin/xpcproxy", "/bin//WindowServer"):
            with self.subTest(program=program), self.assertRaises(ValueError):
                root.job_program(root.WINDOW, plistlib.dumps(dict(WINDOW_JOB, Program=program)))

    def test_require_one_exact_service_volume(self):
        vol = root.Volume("test", "unused")
        header = b"#   UUID Role Names Name\n"
        expected = "5B8D33E2-AD83-454B-80CB-BE4396C25B79"
        row = f"0 {expected} none case/normalization-sensitive RouteA\n".encode()
        with patch.object(vol, "run", return_value=header + row):
            vol.check_volume(expected)
        for invalid in (row, header, header + row * 2, header + row.replace(b"0 ", b"1 ", 1),
                        header + row.replace(b"5B8D", b"0000"), header + row.replace(b"none", b"system"),
                        header + row.replace(b"RouteA", b"Other"), header + row + b"[sealed]"):
            with patch.object(vol, "run", return_value=invalid), self.assertRaises(ValueError):
                vol.check_volume(expected)

    def test_query_only_accepts_unique_regular_programs(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "root.tar"
            programs = ("/usr/bin/syslog", LOGGER)
            for bad in ("missing", "repeat", "link", "empty"):
                with self.subTest(bad=bad), tarfile.open(source, "w:") as tar:
                    for name in (LOGGER, "/usr/bin/syslog"):
                        if name != LOGGER and bad == "missing":
                            continue
                        member = tarfile.TarInfo(name[1:])
                        member.size = 1
                        if name != LOGGER and bad == "link":
                            member.type, member.linkname, member.size = tarfile.SYMTYPE, LOGGER, 0
                        if name != LOGGER and bad == "empty":
                            member.size = 0
                        tar.addfile(member, io.BytesIO(b"x"))
                        if bad == "repeat":
                            member.name = "./" + member.name
                            tar.addfile(member, io.BytesIO(b"x"))
                with self.assertRaisesRegex(ValueError, "query program"):
                    root.check_daemon_names(source, set(), query_programs=programs)
            authored_tar(source, extra={programs[0]: (b"client", 0o755)})
            checked = root.check_daemon_names(source, set(), query_programs=programs)
            self.assertEqual(checked[programs[0]], (6, hashlib.sha256(b"client").hexdigest()))
            self.assertEqual(checked[LOGGER], (6, hashlib.sha256(b"inert\n").hexdigest()))

    def test_lookup_failure_is_not_permission_to_create(self):
        vol = root.Volume("test", "unused")
        for status in (1, 2, -1):
            failure = subprocess.CompletedProcess([], status, b"", b"error: cannot access\n")
            with patch.object(subprocess, "run", return_value=failure), self.assertRaises(ValueError):
                vol.run("stat", "/job", missing_ok=True)


def authored_tar(path, *, version=root.BUILD, skip=None, extra=None, linked=False):
    # No Apple code. The executable stand-ins are deliberately inert.
    files = {name: (b"inert\n", 0o755) for name in (*root.REQUIRED, LOGGER, COMPOSITOR)}
    files[root.VERSION] = (plistlib.dumps({"ProductBuildVersion": version}), 0o644)
    if extra:
        files.update(extra)
    dirs = {parent for file in files for parent in Path(file).parents}
    dirs.add(Path(root.DAEMONS))
    with tarfile.open(path, "w:", format=tarfile.PAX_FORMAT) as tar:
        for directory in sorted(dirs):
            info = tarfile.TarInfo(str(directory.relative_to("/")))
            info.type, info.mode = tarfile.DIRTYPE, 0o755
            if linked and str(directory) == root.DAEMONS:
                info.type, info.linkname = tarfile.SYMTYPE, "/bin"
            tar.addfile(info)
        for name, (data, mode) in files.items():
            if name != skip:
                info = tarfile.TarInfo(name[1:])
                info.mode, info.size = mode, len(data)
                tar.addfile(info, io.BytesIO(data))


def writer_suite():
    # Only selected by the explicit --writer invocation. The default unit
    # suite exercises the parser and failure semantics without an external tool.
    class Images(unittest.TestCase):
        def setUp(self):
            temp = tempfile.TemporaryDirectory()
            self.addCleanup(temp.cleanup)
            base = Path(temp.name)
            self.source, self.image = base / "root.tar", base / "lun0.raw"
            self.log_job, self.ws_job = base / "syslogd.plist", base / "ws.plist"
            self.log_job.write_bytes(plistlib.dumps(LOG_JOB))
            self.ws_job.write_bytes(plistlib.dumps(WINDOW_JOB, fmt=plistlib.FMT_BINARY))

        def build(self):
            return root.build(WRITER, self.source, self.log_job, self.image, 64, self.ws_job)

        def test_real_apfs_apple_job_layout_and_fresh_probe(self):
            with self.subTest(syslog_query=True):
                image = self.image.with_name("query.raw")
                authored_tar(self.source)
                def assemble():
                    return root.build(WRITER, self.source, self.log_job, image, 64, syslog_query=True)
                with self.assertRaisesRegex(ValueError, "missing query program"):
                    assemble()
                client = "/usr/bin/syslog"
                authored_tar(self.source, extra={client: (b"client", 0o644)})
                with self.assertRaisesRegex(ValueError, "missing execute permission"):
                    assemble()
                authored_tar(self.source, extra={client: (b"client", 0o755)})
                original = root.Volume.run
                def damaged(volume, *args, **kwargs):
                    data = original(volume, *args, **kwargs)
                    return bytes(len(data)) if args == ("cat", client) else data
                with patch.object(root.Volume, "run", damaged), self.assertRaisesRegex(
                        ValueError, "program readback mismatch"):
                    assemble()
                self.assertFalse(image.exists())
                result = assemble()
                self.assertEqual(result["syslog_query_sha256"],
                                 {client: hashlib.sha256(b"client").hexdigest(),
                                  LOGGER: hashlib.sha256(b"inert\n").hexdigest()})
                self.check_identity(image, result)
                probe = root.Volume(WRITER, image).inspect("/" + root.session.MEMBER)
                self.assertEqual(plistlib.loads(probe)["ProgramArguments"][-1], root.session.QUERY_PROGRAM)
            existing = f"{root.DAEMONS}/{root.SYSLOG}.plist"
            with self.subTest(windowserver=False):
                authored_tar(self.source, skip=COMPOSITOR)
                minimal = self.image.with_name("minimal.raw")
                first = root.build(WRITER, self.source, self.log_job, minimal, 64)
                vol = root.Volume(WRITER, minimal)
                self.assertEqual(vol.inspect(existing), self.log_job.read_bytes())
                self.assertEqual(plistlib.loads(vol.inspect("/" + root.session.MEMBER))["Label"],
                                 root.session.LABEL)
                self.assertIsNone(vol.inspect(f"{root.DAEMONS}/{root.WINDOW}.plist", optional=True))
            authored_tar(self.source, extra={existing: (self.log_job.read_bytes(), 0o644)})
            result = self.build()
            self.assertNotIn("syslog_query_sha256", result)
            self.assertFalse(result["guest_executed"])
            self.assertFalse(result["sealed"])
            self.assertEqual(result["image_bytes"], 64 << 20)
            self.assertNotEqual(result["volume_uuid"], first["volume_uuid"])
            self.check_identity(self.image, result)
            self.assertEqual(self.image.stat().st_mode & 0o777, 0o600)
            self.assertEqual(root.sha(self.image), result["image_sha256"])
            def read(member):
                return subprocess.check_output([WRITER, self.image, "cat", member], timeout=30)
            self.assertEqual(read(existing), self.log_job.read_bytes())
            self.assertEqual(read(f"{root.DAEMONS}/{root.WINDOW}.plist"), self.ws_job.read_bytes())
            self.assertEqual(plistlib.loads(read("/" + root.session.MEMBER))["ProgramArguments"][-1],
                             root.session.PROGRAM)
            with self.assertRaisesRegex(ValueError, "new image"):
                self.build()
            self.assertEqual(root.sha(self.image), result["image_sha256"])

        def check_identity(self, image, result):
            info = subprocess.check_output([WRITER, image, "info"], timeout=30).decode()
            container, volume = [row.split()[1] for row in info.splitlines() if row.startswith("  uuid:")]
            self.assertNotEqual(container, volume)
            self.assertEqual(result["volume_uuid"], volume)
            if VERIFIED:
                self.check_manifest(image, result, container)

        def check_manifest(self, image, result, container):
            # No production inputs. Keep the throwaway key, library and
            # manifest beside this authored image in its private temp dir.
            work = image.with_suffix(".check")
            work.mkdir(mode=0o700)
            private, public = work / "test.pem", work / "test.pub"
            library, output = work / "provider.so", work / "owner"
            tools = VERIFIED / "tools"

            def invoke(*args):
                subprocess.run(args, check=True, stdin=subprocess.DEVNULL,
                               capture_output=True, timeout=60)

            invoke("cc", "-std=c11", "-shared", "-fPIC", "-I", VERIFIED / "include",
                   VERIFIED / "src/verified_root.c", VERIFIED / "tests/openssl_provider.c",
                   "-lcrypto", "-o", library)
            invoke("openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072",
                   "-out", private)
            invoke("openssl", "pkey", "-in", private, "-pubout", "-out", public)
            invoke(sys.executable, "-I", tools / "manifest.py", "--image", image,
                   "--private-key", private, "--public-key", public, "--volume-uuid",
                   result["volume_uuid"], "--generation", "1", "--output", output)
            private.unlink()
            report = work / "check.json"
            verify = [sys.executable, "-I", tools / "verify_image.py", "--library", library,
                      "--image", image, "--manifest", output / "manifest.bin",
                      "--trusted-key", output / "trusted-key.bin", "--minimum-generation", "1",
                      "--output", report, "--volume-uuid"]
            with self.assertRaises(subprocess.CalledProcessError) as rejection:
                invoke(*verify, container)
            self.assertIn(b"authorized volume identity failed", rejection.exception.stderr)
            self.assertFalse(report.exists())
            invoke(*verify, result["volume_uuid"])
            checked = json.loads(report.read_bytes())
            self.assertTrue(checked["real_c_signature_and_block_verification"])
            self.assertEqual(checked["blocks_verified"], 16384)
            for name in ("volume_uuid", "image_sha256", "image_bytes"):
                self.assertEqual(checked[name], result[name])
            self.assertEqual(root.sha(image), result["image_sha256"])
            # Pass those same files through the entry adapter's geometry
            # checks. Its admission alone is never an authenticity verdict.
            import probe_route_a_qemu_entry as entry
            platform = entry.platforms.select("tb371fc", memory_profile="896m-fb", native_devices=True)
            args = argparse.Namespace(ufs_lun0=image, owner_root_manifest=output / "manifest.bin")
            disk = dict(entry.identity(image), lun=0, logical_block_size=4096,
                        read_only=True, format="raw", bus="ufs0")
            plan = entry.plan_owner_root_manifest(args, platform, "tb371fc", True, [disk])
            self.assertEqual(plan["input"], entry.identity(args.owner_root_manifest))
            self.assertEqual(plan["geometry"]["block_count"], checked["blocks_verified"])
            self.assertFalse(plan["geometry"]["authentication_performed"])
            with self.assertRaisesRegex(entry.EntryError, "image identity"):
                entry.plan_owner_root_manifest(args, platform, "tb371fc", True,
                                               [dict(disk, sha256="0" * 64)])
            print("Host fixture passed RSA, 16384 APFS blocks, wrong-volume rejection and UFS admission")

        def test_real_apfs_rejects_conflicts_before_publication(self):
            existing = f"{root.DAEMONS}/{root.SYSLOG}.plist"
            for opts, message in ((dict(version="other"), "wrong root build"),
                                  (dict(skip=COMPOSITOR), "APFS stat failed"),
                                  (dict(linked=True), "invalid service directory"),
                                  (dict(extra={existing: (plistlib.dumps(dict(LOG_JOB, Disabled=True)),
                                                          0o644)}), "conflicting daemon"),
                                  (dict(extra={root.DAEMONS + "/other.plist":
                                               (self.log_job.read_bytes(), 0o644)}),
                                   "duplicate daemon label"),
                                  (dict(extra={"/" + root.session.MEMBER:
                                               (plistlib.dumps(dict(Label=root.session.LABEL)), 0o644)}),
                                   "conflicting daemon")):
                with self.subTest(message=message):
                    authored_tar(self.source, **opts)
                    with self.assertRaisesRegex(ValueError, message):
                        self.build()
                    self.assertFalse(os.path.lexists(self.image))

        def test_real_apfs_refuses_corrupt_readback_or_failed_verify(self):
            authored_tar(self.source)
            original = root.Volume.run
            for failure in ("cat", "verify", "volumes"):
                def damaged(volume, *args, **kwargs):
                    data = original(volume, *args, **kwargs)
                    if args[0] == failure and root.VERSION not in args:
                        return bytes(len(data))
                    return data
                with self.subTest(failure=failure), patch.object(root.Volume, "run", damaged):
                    with self.assertRaisesRegex(ValueError, "readback mismatch|verification failed|volume identity"):
                        self.build()
                    self.assertFalse(os.path.lexists(self.image))

    return unittest.defaultTestLoader.loadTestsFromTestCase(Images)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--writer", type=Path, required=True)
    parser.add_argument("--verified-root", type=Path, help="pinned public VerifiedRoot checkout")
    args = parser.parse_args()
    WRITER = args.writer.resolve(strict=True)
    VERIFIED = args.verified_root.resolve(strict=True) if args.verified_root else None
    result = unittest.TextTestRunner(verbosity=2).run(writer_suite())
    raise SystemExit(0 if result.wasSuccessful() and result.testsRun == 3 and not result.skipped else 1)
