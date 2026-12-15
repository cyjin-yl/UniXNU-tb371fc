"""Exercise the shipped job body with authored command responses on the host."""
import io
from pathlib import Path
import plistlib
import subprocess
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import route_a_macos_service_probe as probe


# No guest binaries, registry, launch daemon, or live host process lists.
FIXTURE = r'''
mock_list() {
    [ "$*" = list ] || return 9
    if [ -e first ]; then
        [ "$FAIL" != second-list ] || return 1
        printf '%s\t0\t%s\n' "$$" "$LABEL"
        printf '%s\n' "$SECOND"
    else
        [ "$FAIL" != first-list ] || return 1
        : >first
        printf '%s\t0\t%s\n' "$$" "$LABEL"
        printf '%s\n' "$FIRST"
    fi
    printf '3 0 com.apple.syslogd\n8 0 do.not.print\n'
}
mock_ps() {
    [ "$*" = "-axww -o pid=,ppid=,comm=" ] && [ "$FAIL" != ps ] || return 1
    printf '    1    0 %s\n  %s   %s /bin/bash\n' "$INIT" "$$" "$PARENT"
    printf '3 1 /usr/sbin/syslogd\n8 1 /tmp/unrelated\n%s\n' "$PROCESSES"
}
mock_ioreg() {
    case "$*" in
        '-r -c IOFramebuffer -d 1') echo '+-o Display  <class Display, id 0x1>' ;;
        '-r -c IOHIDSystem -d 1') return 0 ;;
        *) return 1 ;;
    esac
}
'''
WS = "22 0 com.apple.WindowServer"


class ServiceProbeTests(unittest.TestCase):
    def test_archive_is_one_deterministic_root_owned_plist(self):
        data = probe.overlay()
        self.assertEqual(data, probe.overlay())
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            item, = archive.getmembers()
            self.assertEqual(item.name, "System/Library/LaunchDaemons/" + probe.LABEL + ".plist")
            self.assertTrue(item.isfile())
            self.assertEqual((item.uid, item.gid, item.mode, item.mtime), (0, 0, 0o644, 0))
            job = plistlib.loads(archive.extractfile(item).read())
        self.assertEqual(job["Label"], probe.LABEL)
        self.assertEqual(job["ProgramArguments"], ["/bin/bash", "--noprofile", "--norc", "-c", probe.PROGRAM])
        self.assertIs(job["RunAtLoad"], True)
        self.assertNotIn("KeepAlive", job)
        self.assertEqual(job["StandardOutPath"], "/dev/console")
        self.assertEqual(job["StandardErrorPath"], "/dev/console")

    def test_exclusive_destination_outside_worktree(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "job.tar"
            probe.write_overlay(path)
            with self.assertRaises(FileExistsError):
                probe.write_overlay(path)
            self.assertEqual(path.read_bytes(), probe.overlay())
            link = Path(work) / "tree"
            link.symlink_to(probe.ROOT, target_is_directory=True)
            with self.assertRaises(ValueError):
                probe.write_overlay(link / "job.tar")

    def sample(self, **updates):
        env = dict(FIRST=WS, SECOND=WS, LABEL=probe.LABEL, INIT="/sbin/launchd",
                   PARENT="1", PROCESSES="22 1 /System/Library/WindowServer")
        env.update(updates)
        script = probe.PROGRAM
        for path, command in (("/bin/launchctl", "mock_list"), ("/bin/ps", "mock_ps"),
                              ("/usr/sbin/ioreg", "mock_ioreg")):
            script = script.replace(path, command)
        with tempfile.TemporaryDirectory() as work:
            return subprocess.run(["/bin/bash", "--noprofile", "--norc", "-c", FIXTURE + script],
                                  cwd=work, capture_output=True, text=True, env=env, timeout=5)

    def test_process_and_registry_are_independent(self):
        result = self.sample()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertRegex(result.stdout, r"^ROUTE_A_SESSION_V1 probe=observed pid=\d+ syslogd=observed WindowServer=observed\n")
        self.assertIn("class=IOFramebuffer query=observed", result.stdout)
        self.assertIn("class=IOMobileFramebuffer query=unavailable", result.stdout)
        self.assertIn("class=IOGPU query=unavailable", result.stdout)
        self.assertIn("class=IOSurfaceRoot query=unavailable", result.stdout)
        self.assertIn("class=IOHIDSystem query=absent", result.stdout)
        self.assertNotIn("unrelated", result.stdout)
        self.assertNotIn("do.not.print", result.stdout)
        from probe_route_a_qemu_entry import SessionSample
        stream = SessionSample()
        self.assertTrue(stream.feed(result.stdout.encode()))
        sample = stream.finish()
        self.assertEqual(sample["services"], {"syslogd": "observed", "WindowServer": "observed"})
        self.assertEqual(sample["registry"]["IOHIDSystem"], "absent")

    def test_observation_requires_stable_label_and_process(self):
        for expected, args in (
            ("absent", dict(FIRST=WS + ".extra", SECOND=WS + ".extra")),
            ("inactive", dict(FIRST="- 0 com.apple.WindowServer", SECOND="- 0 com.apple.WindowServer")),
            ("duplicate", dict(FIRST=WS + "\n" + WS, SECOND=WS + "\n" + WS)),
            ("malformed", dict(FIRST=WS + " extra", SECOND=WS + " extra")),
            ("malformed", dict(FIRST="22 bad com.apple.WindowServer", SECOND="22 bad com.apple.WindowServer")),
            ("observed", dict(FIRST="22 -9 com.apple.WindowServer", SECOND="22 -9 com.apple.WindowServer")),
            ("changed", dict(SECOND="23 0 com.apple.WindowServer")),
            ("missing", dict(PROCESSES="222 1 WindowServer")),
            ("mismatch", dict(PROCESSES="22 1 WindowServerHelper")),
            ("mismatch", dict(PROCESSES="22 2 WindowServer")),
            ("proxy", dict(PROCESSES="22 1 /usr/libexec/xpcproxy")),
            ("duplicate", dict(PROCESSES="22 1 WindowServer\n22 1 WindowServer")),
        ):
            with self.subTest(expected=expected, args=args):
                result = self.sample(**args)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("WindowServer=" + expected + "\n", result.stdout)

    def test_no_success_on_command_or_identity_failure(self):
        for step, args in (
            ("first-list", dict(FAIL="first-list")), ("second-list", dict(FAIL="second-list")),
            ("ps", dict(FAIL="ps")), ("pid1", dict(INIT="launchd-helper")),
            ("child", dict(PARENT="42")), ("first-job", dict(LABEL=probe.LABEL + ".other")),
            ("second-job", dict(SECOND="99 0 " + probe.LABEL)),
        ):
            with self.subTest(step=step):
                result = self.sample(**args)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "ROUTE_A_SESSION_V1 probe=error step=" + step + "\n")
