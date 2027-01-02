# SPDX-License-Identifier: BSD-2-Clause-Patent
"""The channel code for the tablet's DSPs, against a made-up DSP in ordinary memory."""
from pathlib import Path
import os
import shlex
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CC = shlex.split(os.environ.get("CC", "cc"))

LID = r'''
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int launches, polls, killed, reaped, mode;
static int spawn_probe(pid_t *pid, const char *path, char *const args[]) {
    assert(!strcmp(path, args[0]));
    if (launches == 0) {
        assert(!strcmp(path, "/usr/bin/pmset") && !strcmp(args[1], "displaysleepnow") && !args[2]);
    } else {
        assert(!strcmp(path, "/usr/bin/caffeinate") && !strcmp(args[1], "-u"));
        assert(!strcmp(args[2], "-t") && !strcmp(args[3], "1") && !args[4]);
    }
    ++launches;
    *pid = 42;
    return mode == 1 ? ENOENT : 0;
}
static pid_t wait_probe(pid_t pid, int *status, int flags) {
    assert(pid == 42);
    if (flags == 0) { assert(killed); ++reaped; return pid; }
    assert(flags == WNOHANG);
    ++polls;
    *status = mode == 2 ? 256 : 0;
    return mode == 3 ? 0 : pid;
}
static int kill_probe(pid_t pid, int sig) {
    assert(mode == 3 && pid == 42 && sig == SIGKILL);
    ++killed;
    return 0;
}
static void delay_probe(unsigned us) { assert(us == 25000); }
static int next_reading(pthread_cond_t *, pthread_mutex_t *);
#define posix_spawn(pid, path, actions, attr, args, env) ((void)(env), spawn_probe(pid, path, args))
#define waitpid wait_probe
#define kill kill_probe
#define usleep delay_probe
#define pthread_cond_wait next_reading
#define main sensors_main
#include "main.c"
#undef main

static int next_reading(pthread_cond_t *condition, pthread_mutex_t *mutex) {
    static unsigned step;
    assert(condition == &lid_changed && mutex == &lock);
    switch (step++) {
    case 0: hub.known = true; break;                          // initially open
    case 1: assert(launches == 0); hub.closed = true; break;
    case 2: assert(launches == 1); break;                     // repeated close
    case 3: hub.known = false; hub.closed = false; break;     // DSP disappeared
    case 4: assert(launches == 1); hub.known = true; break;   // confirmed open
    case 5: assert(launches == 2); stopping = true; break;
    default: assert(0);
    }
    return 0;
}
int main(void) {
    display(NULL);
    assert(launches == 2 && polls == 2);
    mode = 1;
    assert(display_request(false) == ENOENT && polls == 2);
    mode = 2;
    assert(display_request(false) == EIO && polls == 3);
    mode = 3;
    assert(display_request(false) == ETIMEDOUT && polls == 123 && killed == 1 && reaped == 1);
    puts("OK");
}
'''


class QcomDsp(unittest.TestCase):
    def run_against(self, test, *sources, package="QcomDsp"):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "dsp"
            subprocess.run([*CC, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                            "-I", ROOT / "package" / package, ROOT / "tests" / test,
                            *(ROOT / "package" / package / name for name in sources), "-o", binary], check=True)
            done = subprocess.run([binary], capture_output=True, text=True, timeout=60)
            self.assertEqual((done.returncode, done.stdout.splitlines()[-1:]), (0, ["OK"]), done.stdout + done.stderr)

    def test_channels(self):
        self.run_against("qcom_dsp_test.c", "Dsp.c")

    def test_playback(self):
        self.run_against("qcom_sound_test.c", "Sound.c")

    def test_microphones(self):
        self.run_against("qcom_microphone_test.c", "Microphone.c")

    def test_calls_for_the_sensors(self):
        self.run_against("qcom_fastrpc_test.c", "Fastrpc.c")

    def test_sensors(self):
        self.run_against("mac_sensors_test.c", "Hub.c", package="MacSensors")

    def test_lid_display_requests(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "sys").mkdir()
            (root / "sys/sysctl.h").write_text("#define sysctlbyname(a,b,c,d,e) ((void)(d), 0)\n")
            source = root / "display.c"
            source.write_text(LID)
            sensors = ROOT / "package/MacSensors"
            subprocess.run([*CC, "-std=gnu17", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread",
                            "-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-I", root,
                            "-I", sensors, source, sensors / "Hub.c", "-o", root / "display"], check=True)
            done = subprocess.run([root / "display"], check=True, capture_output=True, text=True, timeout=10)
            self.assertEqual(done.stdout.splitlines()[-1], "OK")

    def test_amplifier(self):
        self.run_against("qcom_amplifier_test.c", "Amplifier.c")

    def test_clock_for_macos(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "clock"
            subprocess.run([*CC, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-I", ROOT / "package/MacSound",
                            ROOT / "tests/mac_sound_clock_test.c", "-lm", "-o", binary], check=True)
            self.assertEqual(subprocess.run([binary], capture_output=True, text=True, timeout=60).stdout, "OK\n")


if __name__ == "__main__":
    unittest.main()
