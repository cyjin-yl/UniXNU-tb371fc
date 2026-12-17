"""Two opt-in, paused TB371FC firmware scanouts for the fileset session observer."""
import hashlib
import json
import os
import stat
import time

HEADER = b"P6\n2944 1840\n255\n"
RAW_BYTES = 2944 * 1840 * 3
LIMIT = 65536


def check(value, message):
    if not value:
        raise ValueError(message)


class Capture:
    """Keep one QMP connection and the original observation deadline."""

    def __init__(self, connection, deadline):
        self.channel = connection
        self.deadline = deadline
        self.pending = b""
        self.sequence = 0
        self.files = []
        check(isinstance(self.read().get("QMP"), dict), "missing QMP greeting")
        check(self.command("qmp_capabilities") == {}, "QMP negotiation failed")

    def budget(self):
        remaining = self.deadline - time.monotonic()
        check(remaining > 0, "session scanout timed out")
        self.channel.settimeout(remaining)

    def read(self):
        while b"\n" not in self.pending:
            self.budget()
            check(len(self.pending) < LIMIT, "QMP record too long")
            block = self.channel.recv(min(8192, LIMIT - len(self.pending)))
            check(block, "QMP closed early")
            self.pending += block
        raw, self.pending = self.pending.split(b"\n", 1)
        check(time.monotonic() < self.deadline, "session scanout timed out")
        packet = json.loads(raw)
        check(isinstance(packet, dict), "invalid QMP record")
        return packet

    def command(self, name, **arguments):
        self.sequence += 1
        request = {"execute": name, "id": self.sequence, "arguments": arguments}
        self.budget()
        self.channel.sendall(json.dumps(request).encode("ascii") + b"\n")
        for _ in range(64):
            packet = self.read()
            if "event" in packet:
                check("id" not in packet and "return" not in packet and "error" not in packet,
                      "invalid QMP event")
                continue
            check(type(packet.get("id")) is int and packet["id"] == self.sequence and
                  "return" in packet and "error" not in packet, "QMP command failed: " + name)
            return packet["return"]
        raise ValueError("too many QMP events")

    def frame(self, output, *, final):
        check(len(self.files) == int(final), "incorrect frame order")
        if final:
            state = self.command("query-status")
            check(isinstance(state, dict) and state.get("running") is True,
                  "guest stopped before final scanout")
            check(self.command("stop") == {}, "could not pause final scanout")
        state = self.command("query-status")
        allowed = ("paused",) if final else ("debug", "paused", "prelaunch")
        check(isinstance(state, dict) and state.get("running") is False and
              state.get("status") in allowed, "scanout requires a paused guest")
        path = output / ("session.ppm" if final else "entry.ppm")
        check(path.is_absolute() and not os.path.lexists(path), "scanout needs a new absolute path")
        check(self.command("screendump", device="firmware-framebuffer", head=0,
                           filename=str(path), format="ppm") == {},
              "screendump did not complete")
        data = pixels(path)
        self.files.append((path, hashlib.sha256(data).hexdigest()))

    def compare(self):
        check(len(self.files) == 2, "missing session scanout")
        frames = []
        for path, expected in self.files:
            data = pixels(path)
            check(hashlib.sha256(data).hexdigest() == expected, "scanout changed after capture")
            frames.append(data)
        a, b = frames
        changed = sum(a[i:i + 3] != b[i:i + 3] for i in range(0, RAW_BYTES, 3)) if a != b else 0
        # Equality is a valid observation. Pixel differences can be caused by
        # the kernel console and cannot identify a compositor or prove input.
        return {"width": 2944, "height": 1840, "format": "rgb24",
                "entry_rgb_sha256": self.files[0][1], "session_rgb_sha256": self.files[1][1],
                "changed_pixels": changed}


def pixels(path):
    meta = path.lstat()
    check(stat.S_ISREG(meta.st_mode) and meta.st_size == len(HEADER) + RAW_BYTES,
          "unexpected firmware scanout size or type")
    with path.open("rb") as stream:
        check(stream.read(len(HEADER)) == HEADER, "unexpected firmware scanout geometry")
        data = stream.read(RAW_BYTES + 1)
    check(len(data) == RAW_BYTES, "truncated or extended scanout")
    return data
