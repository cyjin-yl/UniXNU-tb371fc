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
    if [ -e queried ]; then
        [ "$FAIL" != final-list ] || return 1
        [ "$FAIL" = final-job ] || printf '%s 0 %s\n' "$$" "$LABEL"
        printf '%s 0 com.apple.syslogd\n' "$FINAL_PID"
        printf '%s\n' "$FINAL_WS"
        return 0
    fi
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
    if [ "$*" = "-ww -p 22 -o pid=,ppid=,state=,lstart=,comm=" ]; then
        if [ -e queried ]; then echo "$WS_POST"; else echo "$WS_PRE"; fi
        return 0
    fi
    if [ "$*" = "-ww -p 3 -o pid=,ppid=,state=,lstart=,comm=" ]; then
        if [ -e queried ]; then echo "$POST"; else echo "$PRE"; fi
        return 0
    fi
    [ "$*" = "-axww -o pid=,ppid=,comm=" ] && [ "$FAIL" != ps ] || return 1
    printf '    1    0 %s\n  %s   %s /bin/bash\n' "$INIT" "$$" "$PARENT"
    printf '3 1 /usr/sbin/syslogd\n8 1 /tmp/unrelated\n%s\n' "$PROCESSES"
}
mock_syslog() {
    [ "$#" = 1 ] && [ "$1" = -config ] && [ ! -e queried ] || return 9
    : >queried
    printf '%s\n' "$REPLY"
    [ "$FAIL" != syslog-command ]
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
COMPOSITOR = "/System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/Resources/WindowServer"
WINDOW = " 22  1  Ss   Wed Dec  9 10:15:01 2026   " + COMPOSITOR

LOGGER = "  3  1  Ss   Wed Dec  9 10:15:00 2026   /usr/sbin/syslogd"
CONFIG = "debug 1 /private/never-print\ndbtype file memory\nmps_limit 500"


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

    def sample(self, *, query=False, **updates):
        env = dict(FIRST=WS, SECOND=WS, LABEL=probe.LABEL, INIT="/sbin/launchd",
                   PARENT="1", PROCESSES="22 1 " + COMPOSITOR, FINAL_WS=WS, WS_PRE=WINDOW, WS_POST=WINDOW)
        env.update(PRE=LOGGER, POST=LOGGER, FINAL_PID="3", REPLY=CONFIG, BASH_COMPAT="3.2")
        env.update(updates)
        with tarfile.open(fileobj=io.BytesIO(probe.overlay(syslog_query=query))) as archive:
            job = plistlib.loads(archive.extractfile(probe.MEMBER).read())
        script = job["ProgramArguments"][-1]
        for path, command in (("/bin/launchctl", "mock_list"), ("/bin/ps", "mock_ps"),
                              ("/usr/sbin/ioreg", "mock_ioreg"), ("/usr/bin/syslog", "mock_syslog")):
            script = script.replace(path, command)
        with tempfile.TemporaryDirectory() as work:
            return subprocess.run(["/bin/bash", "--noprofile", "--norc", "-c", FIXTURE + script],
                                  cwd=work, capture_output=True, text=True, env=env, timeout=5)

    def test_query_returns_only_the_bracketed_pid_and_outcome(self):
        from probe_route_a_qemu_entry import SessionSample
        for reply in (CONFIG, "mps_limit 0\ndbtype file", "dbtype memory\nmps_limit 4294967295"):
            result = self.sample(query=True, POST=LOGGER.replace("Ss", "R"), REPLY=reply)
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            self.assertNotIn("never-print", result.stdout + result.stderr)
            self.assertNotIn("mps_limit", result.stdout + result.stderr)
            self.assertNotIn("10:15", result.stdout + result.stderr)
            stream = SessionSample()
            for byte in result.stdout.encode():
                stream.feed(bytes([byte]))
            self.assertEqual(stream.finish()["syslogd_config"], {"pid": 3, "reply_observed": True})
            self.assertEqual(stream.finish()["windowserver"], {"pid": 22, "matched_across_query": True})
            self.assertNotIn(COMPOSITOR, result.stdout + result.stderr)

    def test_windowserver_changes_do_not_erase_an_independent_reply(self):
        from probe_route_a_qemu_entry import SessionSample
        for expected, changes in (
            ("changed", dict(FINAL_WS="")),
            ("changed", dict(FINAL_WS=WS.replace("22", "23"))),
            ("changed", dict(FINAL_WS=WS.replace("22", "-"))),
            ("changed", dict(FINAL_WS=WS + "\n" + WS)),
            ("changed", dict(WS_POST=WINDOW.replace("10:15:01", "10:15:02"))),
            ("changed", dict(WS_POST=WINDOW.replace("  1 ", "  2 "))),
            ("changed", dict(WS_POST=WINDOW.replace(" 22 ", " 23 "))),
            ("changed", dict(WS_POST=WINDOW.replace("/Versions/A/", "/Versions/B/"))),
            ("changed", dict(WS_POST=WINDOW.replace("Ss", "R<Es"))),
            ("changed", dict(WS_POST=WINDOW + "\n" + WINDOW)),
            ("changed", dict(WS_POST="")),
            ("mismatch", dict(WS_PRE=WINDOW.replace("Ss", "Z"))),
            ("mismatch", dict(WS_PRE=WINDOW.replace(COMPOSITOR, "/tmp/WindowServer"))),
            ("mismatch", dict(PROCESSES="22 1 /tmp/WindowServer")),
            ("mismatch", dict(PROCESSES="22 1 /tmp/" + COMPOSITOR)),
            ("mismatch", dict(WS_PRE=WINDOW.replace("10:15:01", "26:92:90"),
                              WS_POST=WINDOW.replace("10:15:01", "26:92:90"))),
            ("proxy", dict(PROCESSES="22 1 /usr/libexec/xpcproxy")),
            ("absent", dict(FIRST="", SECOND="", FINAL_WS="")),
        ):
            with self.subTest(changes=changes):
                result = self.sample(query=True, **changes)
                self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
                stream = SessionSample()
                self.assertTrue(stream.feed(result.stdout.encode()))
                sample = stream.finish()
                self.assertEqual(sample["services"]["WindowServer"], expected)
                self.assertNotIn("windowserver", sample)
                self.assertTrue(sample["syslogd_config"]["reply_observed"])
                self.assertEqual(len(sample["registry"]), 5)

    def test_query_rejects_failed_ambiguous_and_restarted_service(self):
        for step, changes in (
            ("syslog-job", dict(SECOND=WS + "\n4 0 com.apple.syslogd")),
            ("syslog-before", dict(PRE=LOGGER.replace("Ss", "Z"))),
            ("syslog-before", dict(PRE=LOGGER.replace("Ss", "SE"))),
            ("syslog-after", dict(POST=LOGGER.replace("Ss", "R<Es"))),
            ("syslog-before", dict(PRE=LOGGER.replace("/usr/sbin/", "/tmp/"))),
            ("syslog-before", dict(PRE=LOGGER.replace("10:15:00", "-"))),
            ("syslog-before", dict(PRE=LOGGER.replace("10:15:00", "24:00:00"))),
            ("syslog-before", dict(PRE=LOGGER.replace("Dec  9", "Dec 32"))),
            ("syslog-command", dict(FAIL="syslog-command")),
            ("syslog-after", dict(POST=LOGGER + "\n" + LOGGER)),
            ("syslog-after", dict(POST=LOGGER.replace("  1 ", "  2 "))),
            ("syslog-after", dict(POST=LOGGER.replace("  3 ", "  4 "))),
            ("syslog-after", dict(POST="")),
            ("syslog-replaced", dict(POST=LOGGER.replace("10:15:00", "10:15:01"))),
            ("final-list", dict(FAIL="final-list")), ("final-job", dict(FAIL="final-job")),
            ("syslog-changed", dict(FINAL_PID="4")),
        ):
            with self.subTest(step=step, changes=changes):
                result = self.sample(query=True, **changes)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, f"ROUTE_A_SESSION_V1 probe=error step={step}\n")

    def test_zero_exit_is_not_a_reply(self):
        for reply in ("", "usage", "dbtype file", "mps_limit 5", CONFIG + "\ndbtype memory",
                      CONFIG + "\nmps_limit 0", CONFIG + "\n mps_limit 1",
                      CONFIG.replace("file memory", "unknown"),
                      *(CONFIG.replace("500", s) for s in ("-1", "0002", "4294967296", "5 6"))):
            with self.subTest(reply=reply):
                result = self.sample(query=True, REPLY=reply)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "ROUTE_A_SESSION_V1 probe=error step=syslog-reply\n")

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
        self.assertNotIn("syslogd_config", sample)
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
