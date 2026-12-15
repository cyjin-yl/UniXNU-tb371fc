#!/usr/bin/env python3
"""Assemble a fresh, unsealed Route A service root without mounting it.

Only use a trusted patched apfs-tool and a prepared, same-build root tar.
Keep Apple inputs and the output image outside the repository. See
docs/ROUTE_A_MACOS_SERVICE_ROOT.md for the supported development layout.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import plistlib
import re
import struct
import subprocess
import tarfile
import tempfile
import uuid

import route_a_macos_service_probe as session

VERSION = "/System/Library/CoreServices/SystemVersion.plist"
DAEMONS = "/System/Library/LaunchDaemons"
SYSLOG = "com.apple.syslogd"
WINDOW = "com.apple.WindowServer"
BUILD = "26C5035r"
MAX_PLIST = 1024 * 1024
MAX_QUERY_PROGRAM = 32 * 1024 * 1024
SYSLOG_CLIENT = "/usr/bin/syslog"
REQUIRED = ("/sbin/launchd", "/usr/libexec/xpcproxy", "/bin/bash", "/bin/launchctl", "/bin/ps")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def job_program(label, raw):
    require(label in (SYSLOG, WINDOW) and 0 < len(raw) <= MAX_PLIST, "unexpected daemon")
    job = plistlib.loads(raw)
    require(isinstance(job, dict) and job.get("Label") == label, "wrong daemon label")
    args = job.get("ProgramArguments")
    if args is not None:
        require(isinstance(args, list) and args and all(isinstance(x, str) for x in args),
                "malformed ProgramArguments")
    path = job.get("Program", args[0] if args else None)
    require(isinstance(path, str) and path.startswith("/") and not path.startswith("//")
            and str(PurePosixPath(path)) == path and ".." not in path.split("/")
            and all(c.isprintable() for c in path), "expected absolute program path")
    if label == SYSLOG:
        services = job.get("MachServices")
        logger = services.get("com.apple.system.logger") if isinstance(services, dict) else None
        require(path == "/usr/sbin/syslogd" and (logger is True or isinstance(logger, dict)),
                "wrong syslogd service")
    else:
        require(PurePosixPath(path).name == "WindowServer", "wrong WindowServer program")
    return path


def check_daemon_names(source, labels, *, query_programs=()):
    """Check label ownership and return input sizes and hashes for query executables."""
    # Check the prepared, uncompressed development tar before importing it.
    # launchd identifies a job by Label, independent of its file name.
    identities = {}
    with tarfile.open(source, "r:") as archive:
        for member in archive:
            name = PurePosixPath("/", member.name)
            require(".." not in name.parts, "unexpected parent in root tar")
            if str(name) in query_programs:
                require(str(name) not in identities and member.isfile()
                        and 0 < member.size <= MAX_QUERY_PROGRAM, "invalid or duplicate query program")
                with archive.extractfile(member) as stream:
                    identities[str(name)] = (member.size, hashlib.file_digest(stream, "sha256").hexdigest())
            if str(name.parent) != DAEMONS or name.suffix != ".plist":
                continue
            require(member.isfile() and 0 < member.size <= MAX_PLIST, "invalid daemon member")
            job = plistlib.loads(archive.extractfile(member).read())
            require(isinstance(job, dict) and isinstance(job.get("Label"), str),
                    "invalid daemon label")
            label = job["Label"]
            if label in labels:
                require(name.name == label + ".plist", "duplicate daemon label")
    require(identities.keys() == set(query_programs), "missing query program")
    return identities


class Volume:
    def __init__(self, tool, image):
        self.tool, self.image = tool, image

    def run(self, *args, missing_ok=False):
        proc = subprocess.run([self.tool, self.image, *args], stdin=subprocess.DEVNULL,
                              capture_output=True, timeout=1800 if args[0] == "untar" else 180)
        if missing_ok and proc.returncode == 1 and not proc.stdout and proc.stderr == (
                f"error: cannot access {args[1]}: no such file or directory\n").encode():
            return None
        require(proc.returncode == 0, f"APFS {args[0]} failed ({proc.returncode})")
        return proc.stdout

    def check_volume(self, expected):
        # "info" also prints the container UUID. Use only the volume table
        # and require the single unsealed volume we asked the writer to make.
        rows = [line.split() for line in self.run("volumes").splitlines()]
        require(rows == [[b"#", b"UUID", b"Role", b"Names", b"Name"],
                         [b"0", expected.encode("ascii"), b"none", b"case/normalization-sensitive", b"RouteA"]],
                "APFS service volume identity mismatch")

    def inspect(self, name, *, optional=False, executable=False, expected_program=None):
        # stat checks the final component without following it. Walk each
        # ancestor before cat, which would otherwise follow symlinks.
        path = PurePosixPath(name)
        for parent in reversed(path.parents):
            data = self.run("stat", str(parent))
            require(re.search(rb"^  Type: d  Mode: 040[57]55  Uid: 0  Gid: [0-9]+$", data, re.M),
                    f"invalid service directory {parent}")
        data = self.run("stat", name, missing_ok=optional)
        if data is None:
            return None
        meta = re.search(rb"^  Type: -  Mode: 10([0-7]{4})  Uid: 0  Gid: [0-9]+$", data, re.M)
        size = re.search(rb"^ Links: [0-9]+  Size: ([0-9]+)$", data, re.M)
        require(meta and size and int(size[1]) > 0, f"invalid service file {name}")
        mode = int(meta[1], 8)
        require(not mode & 0o7022 and mode & 0o400, f"unsafe service mode {name}")
        if executable:
            require(mode & 0o100, f"missing execute permission {name}")
            if expected_program is not None:
                length, digest = expected_program
                require(int(size[1]) == length, f"program size mismatch {name}")
                raw = self.run("cat", name)
                require(len(raw) == length and hashlib.sha256(raw).hexdigest() == digest,
                        f"program readback mismatch {name}")
            return
        require(int(size[1]) <= MAX_PLIST, "oversized property list")
        raw = self.run("cat", name)
        require(len(raw) == int(size[1]), "incomplete property list readback")
        return raw

    def add(self, label, expected, scratch):
        target = f"{DAEMONS}/{label}.plist"
        previous = self.inspect(target, optional=True)
        if previous is not None:
            require(previous == expected and label != session.LABEL, "conflicting daemon")
            return
        archive = scratch / f"{label}.tar"
        with tarfile.open(archive, "x:", format=tarfile.USTAR_FORMAT) as tar:
            info = tarfile.TarInfo(target[1:])
            info.size, info.mode = len(expected), 0o644
            tar.addfile(info, io.BytesIO(expected))
        self.run("untar", archive, "/")
        require(self.inspect(target) == expected, "daemon readback mismatch")
        require(b"  Type: -  Mode: 100644  Uid: 0  Gid: 0" in
                self.run("stat", target).splitlines(), "daemon metadata mismatch")


def build(tool, root_tar, syslogd_plist, image, mib, windowserver_plist=None, *, syslog_query=False):
    target = image.parent.resolve(strict=True) / image.name
    require(not target.is_relative_to(session.ROOT) and not os.path.lexists(target),
            "use a new image outside the source tree")
    require(type(mib) is int and 64 <= mib <= 65536, "image size out of range")
    paths = {"writer": tool, "root": root_tar, SYSLOG: syslogd_plist}
    if windowserver_plist is not None:
        paths[WINDOW] = windowserver_plist
    for key, path in paths.items():
        require(path.is_file() and not path.is_symlink(), f"expected regular {key} input")
        if key in (SYSLOG, WINDOW):
            require(0 < path.stat().st_size <= MAX_PLIST, "oversized daemon input")
    pins = {key: sha(path) for key, path in paths.items()}
    jobs = {key: path.read_bytes() for key, path in paths.items() if key in (SYSLOG, WINDOW)}
    require(all(hashlib.sha256(data).hexdigest() == pins[key] for key, data in jobs.items()),
            "daemon input changed")
    programs = [job_program(key, raw) for key, raw in jobs.items()]
    query_programs = (SYSLOG_CLIENT, "/usr/sbin/syslogd") if syslog_query else ()
    identities = check_daemon_names(root_tar, {*jobs, session.LABEL}, query_programs=query_programs)
    if syslog_query:
        programs.append(SYSLOG_CLIENT)
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        scratch = Path(tmp)
        raw = scratch / "root.raw"
        vol = Volume(tool.resolve(strict=True), raw)
        volume_uuid = str(uuid.uuid4()).upper()
        vol.run("create", f"{mib}m", "-f", "raw", "-b", "4096", "-n", "RouteA", "-U", volume_uuid,
                "-e", "-r", "none", "-O", "0:0", "-m", "0755")
        raw.chmod(0o600)
        vol.run("untar", root_tar.resolve(strict=True), "/")
        version = plistlib.loads(vol.inspect(VERSION))
        require(isinstance(version, dict) and version.get("ProductBuildVersion") == BUILD,
                "wrong root build")
        for label, data in jobs.items():
            vol.add(label, data, scratch)
        with tarfile.open(fileobj=io.BytesIO(session.overlay(syslog_query=syslog_query)), mode="r:") as archive:
            probe = archive.extractfile(session.MEMBER).read()
        vol.add(session.LABEL, probe, scratch)
        require(b"The container appears to be OK." in vol.run("verify").splitlines(),
                "container verification failed")
        vol.check_volume(volume_uuid)
        for name in (*REQUIRED, *programs):
            vol.inspect(name, executable=True, expected_program=identities.get(name))
        with raw.open("rb") as stream:
            header = stream.read(48)
        require(raw.stat().st_size == mib << 20 and
                struct.unpack_from("<4sIQ", header, 32) == (b"NXSB", 4096, mib * 256),
                "APFS container does not span the raw image")
        report = {"root_build_field": BUILD, "input_sha256": pins, "image_sha256": sha(raw),
                  "volume_uuid": volume_uuid, "image_bytes": raw.stat().st_size, "guest_executed": False,
                  "probe_sha256": hashlib.sha256(probe).hexdigest(), "sealed": False}
        if identities:
            report["syslog_query_sha256"] = {name: digest for name, (_, digest) in identities.items()}
        require(all(sha(path) == pins[key] for key, path in paths.items()), "input changed")
        raw.chmod(0o600)
        os.link(raw, target)
        return report


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for option in ("tool", "root-tar", "syslogd-plist", "image", "windowserver-plist"):
        cli.add_argument("--" + option, type=Path, required=option != "windowserver-plist")
    cli.add_argument("--syslog-query", action="store_true",
                     help="require the guest syslog client and query syslogd in sessioncheck")
    cli.add_argument("--mib", type=int, required=True)
    print(json.dumps(build(**vars(cli.parse_args())), sort_keys=True))
