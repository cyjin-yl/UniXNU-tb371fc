#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Build a RAM disk root with Apple's own dyld and launchd for the hardware loader.

The programs come from the restore RAM disk of the pinned macOS build. Each
one, and every library it loads, is taken from that image, lowered to ordinary
pointers by Sosetta, and given a CodeDirectory with 4 KiB pages. The tools are
the ones of docs/ROUTE_A_MACOS_STAGE4_APPLE_DYLD_LAUNCHD.md, so the resulting
code hashes can be compared with that record.

Four small launchd jobs, written here, run Apple's id, uname, sysctl and ls
with their output on /dev/console. The trust cache has one module that names
exactly the lowered files. XNU loads it as the static trust cache, in place of
Apple's: the lowering changes every hash, so Apple's cache cannot match.

The output contains Apple code. Keep it outside the repository and private.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import plistlib
import re
import struct
import subprocess
import sys
import tarfile
import tempfile
import uuid

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from route_a_macos_resign_4k import build_trustcache_v1, bundle_trustcaches, resign_macho_bytes  # noqa: E402

VOLUME = "RouteALaunchd"
CACHE_UUID = uuid.UUID("0f0b8f7e-6a1d-5c5e-8a34-5d1f2d3a9f10")  # fixed: same files, same cache
PROGRAMS = ("/usr/lib/dyld", "/sbin/launchd", "/usr/libexec/xpcproxy",
            "/usr/bin/id", "/usr/bin/uname", "/usr/sbin/sysctl", "/bin/ls")
JOBS = {
    "id": ["/usr/bin/id"],
    "uname": ["/usr/bin/uname", "-a"],
    "sysctl": ["/usr/sbin/sysctl", "kern.ostype", "kern.osrelease", "hw.machine", "hw.pagesize", "hw.memsize"],
    "ls": ["/bin/ls", "-la", "/bin"],
}
DIRECTORIES = {"dev": 0o555, "private/etc": 0o755, "private/tmp": 0o1777, "private/var/db": 0o755,
               "private/var/log": 0o755, "private/var/run": 0o755, "private/var/tmp": 0o1777}
LINKS = {"etc": "private/etc", "tmp": "private/tmp", "var": "private/var"}
VERSION = "/System/Library/CoreServices/SystemVersion.plist"
# LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LOAD_UPWARD_DYLIB
LOADS = {0xc: False, 0x80000018: True, 0x8000001f: False, 0x80000023: False}
MAX_LINKS = 8
SERVICE_CACHE = "/System/Library/xpc/launchd.plist"
# xpcproxy opens this one at run time for a job with a sandbox profile, so no load command names it.
SANDBOX_LIBRARY = "/usr/lib/libsandbox.1.dylib"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def loaded_libraries(macho):
    """(install name, is weak) of every library a thin 64-bit Mach-O loads."""
    magic, _, _, _, count = struct.unpack_from("<5I", macho)
    if magic != 0xfeedfacf:
        raise SystemExit("expected a thin 64-bit Mach-O")
    found, at = [], 32
    for _ in range(count):
        command, size = struct.unpack_from("<2I", macho, at)
        if command in LOADS:
            name = at + struct.unpack_from("<I", macho, at + 8)[0]
            found.append((macho[name:macho.index(b"\0", name)].decode(), LOADS[command]))
        at += size
    return found


class Image:
    """Read-only access to the restore RAM disk through apfs-tool."""

    def __init__(self, tool, path):
        self.tool, self.path = tool, path

    def run(self, *args):
        return subprocess.run([self.tool, self.path, *args], capture_output=True, check=False)

    def links(self, name):
        """The symbolic links to follow from name, and the file they end at; None if absent."""
        crossed = {}
        for _ in range(MAX_LINKS):
            state = self.run("stat", name)
            if state.returncode:
                if b"no such file" not in state.stderr:
                    raise SystemExit(f"cannot examine {name}: {state.stderr.decode()}")
                return None
            if not re.search(rb"^  Type: l ", state.stdout, re.M):
                return crossed, name
            target = self.run("readlink", name).stdout.decode().strip()
            crossed[name] = target
            name = str(PurePosixPath("/", *_normal(PurePosixPath(name).parent / target)))
        raise SystemExit(f"too many links from {name}")

    def read(self, name):
        done = self.run("cat", name)
        if done.returncode or not done.stdout:
            raise SystemExit(f"cannot read {name} from the image")
        return done.stdout


class Overlay:
    """A directory of files of the installed system in front of the restore image.

    The restore image has no notifyd, logd or taskgated. route_a_extraction reads
    them from the OS image of the same build. Only regular files are looked up here.
    """

    def __init__(self, image, directory):
        self.image, self.directory = image, directory.resolve(strict=True)

    def _own(self, name):
        path = self.directory / name.lstrip("/")
        return path if path.is_file() and path.resolve() == path else None

    def links(self, name):
        return ({}, name) if self._own(name) else self.image.links(name)

    def read(self, name):
        path = self._own(name)
        return path.read_bytes() if path else self.image.read(name)


def _normal(path):
    parts = []
    for part in path.parts[1:]:
        if part == "..":
            parts.pop()
        elif part != ".":
            parts.append(part)
    return parts


def one_directory(macho):
    """Drop a SHA-1 CodeDirectory that stands in front of a SHA-256 one.

    libxar carries both, and Sosetta and the re-signer accept one directory only.
    The SHA-256 directory is Apple's own and is kept as it is; only the index of
    the signature changes. The file gets a new ad-hoc signature later anyway.
    """
    count, at = struct.unpack_from("<I", macho, 16)[0], 32
    for _ in range(count):
        command, size, offset = struct.unpack_from("<3I", macho, at)
        if command == 0x1d:  # LC_CODE_SIGNATURE
            break
        at += size
    else:
        return macho
    slots = struct.unpack_from(">I", macho, offset + 8)[0]
    index = [struct.unpack_from(">2I", macho, offset + 12 + 8 * i) for i in range(slots)]
    directories = [(slot, blob, macho[offset + blob + 37]) for slot, blob in index
                   if slot == 0 or 0x1000 <= slot < 0x1005]
    if [(slot, kind) for slot, _, kind in directories] != [(0, 1), (0x1000, 2)]:
        return macho
    kept = [(0, directories[1][1])] + [entry for entry in index if entry[0] not in (0, 0x1000)]
    result = bytearray(macho)
    struct.pack_into(">I", result, offset + 8, len(kept))
    for i, entry in enumerate(kept):
        struct.pack_into(">2I", result, offset + 12 + 8 * i, *entry)
    return bytes(result)


def thin(data):
    """The arm64 slice of a universal file; other files unchanged."""
    if data[:4] != b"\xca\xfe\xba\xbe":
        return data
    for i in range(struct.unpack_from(">I", data, 4)[0]):
        cpu, _, offset, size, _ = struct.unpack_from(">5I", data, 8 + 20 * i)
        if cpu == 0x100000c:
            return data[offset:offset + size]
    raise SystemExit("universal file without an arm64 slice")


def lower(sosetta, kernel, data, work):
    """One Apple Mach-O to an ordinary-pointer one with 4 KiB code pages."""
    source, target, report = (Path(work) / name for name in ("in", "out", "report.json"))
    single = one_directory(thin(data))
    # Pass the original bytes unless the second directory had to go.
    source.write_bytes(data if single == thin(data) else single)
    subprocess.run([sosetta, "translate", "--target", "sm8250-kryo585", "--plain-pointer-abi",
                    "--input", source, "--output", target, "--report", report, "--universal-slice",
                    "--strip-cms-to-adhoc", "--pacga-policy", "qarma5-svc-v1", "--pacga-kernel", kernel],
                   check=True, stdout=subprocess.DEVNULL)
    program, signature = resign_macho_bytes(target.read_bytes())
    return program, signature["cdhash"], json.loads(report.read_text())["original_cdhash"]


def closure(image, sosetta, kernel, programs):
    """Lower the programs and everything they load. Returns files, links, records, absent weak names."""
    files, links, records, absent = {}, {}, [], set()
    waiting = [(name, False, "requested") for name in programs]
    present = set()
    while waiting:
        name, weak, user = waiting.pop(0)
        if name in present or weak and name in absent:
            continue
        if not name.startswith("/"):
            raise SystemExit(f"{user} loads {name}, which is not an absolute path")
        found = image.links(name)
        if found is None:
            if not weak:
                raise SystemExit(f"{name}, needed by {user}, is not in the image")
            absent.add(name)
            continue
        present.add(name)
        crossed, actual = found
        links.update(crossed)
        if actual in files:
            continue
        original = image.read(actual)
        with tempfile.TemporaryDirectory() as work:
            program, cdhash, original_cdhash = lower(sosetta, kernel, original, work)
        files[actual] = program
        records.append({"path": actual, "bytes": len(program), "sha256": sha(program), "cdhash": cdhash,
                        "original_sha256": sha(original), "original_cdhash": original_cdhash})
        waiting += [(library, is_weak, actual) for library, is_weak in loaded_libraries(program)]
    return files, links, records, sorted(absent)


def apple_job(image, label):
    """An unchanged LaunchDaemons plist of the image, and the program it starts."""
    name = f"/System/Library/LaunchDaemons/{label}.plist"
    data = image.read(name)
    value = plistlib.loads(data)
    # mDNSResponder's file, for one, holds the label com.apple.mDNSResponder.reloaded.
    if not str(value.get("Label")).startswith(label):
        raise SystemExit(f"{name} carries another label")
    program = value.get("Program") or value["ProgramArguments"][0]
    return name, data, program


def service_cache(image, paths):
    """Apple's launchd service cache, cut down to the jobs that this root has.

    launchd treats a job as a system service only if this file lists it. Each kept
    entry is Apple's, unchanged. Jobs written here are never added.
    """
    cache = plistlib.loads(image.read(SERVICE_CACHE))
    for path in paths:
        if cache["LaunchDaemons"].get(path) != plistlib.loads(image.read(path)):
            raise SystemExit(f"the service cache and {path} differ")
    return plistlib.dumps({**cache, "AppExtensions": {}, "SystemLibraryTreeState": {}, "Symlinks": {},
                           "LaunchDaemons": {path: cache["LaunchDaemons"][path] for path in paths}},
                          fmt=plistlib.FMT_BINARY)


def job(name, arguments, **more):
    return plistlib.dumps({"Label": "org.route-a." + name, "ProgramArguments": arguments, "RunAtLoad": True,
                           "StandardOutPath": "/dev/console", "StandardErrorPath": "/dev/console", **more})


def shell_job():
    """An interactive bash on the console, started again when it exits."""
    return job("shell", ["/bin/bash", "--noprofile", "--norc", "-i"], StandardInPath="/dev/console",
               KeepAlive=True, WorkingDirectory="/", ProcessType="Interactive",
               EnvironmentVariables={"PS1": "route-a# ", "TERM": "dumb", "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"})


def root_tar(files, links, plain, scripts=None):
    """A tar whose directories and files are all owned by root; no Apple metadata is copied."""
    directories = {"private": 0o755, **DIRECTORIES}
    scripts = scripts or {}
    for name in (*files, *links, *plain, *scripts):
        for parent in PurePosixPath(name[1:]).parents:
            directories.setdefault(str(parent), 0o755)
    for name in DIRECTORIES:
        for parent in PurePosixPath(name).parents:
            directories.setdefault(str(parent), 0o755)
    directories.pop(".")
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        def add(name, kind, mode, data=b"", target=""):
            item = tarfile.TarInfo(name)
            item.type, item.mode, item.size, item.linkname = kind, mode, len(data), target
            tar.addfile(item, io.BytesIO(data))
        add("./", tarfile.DIRTYPE, 0o755)
        for name in sorted(directories):
            add(name, tarfile.DIRTYPE, directories[name])
        for name, target in sorted({**LINKS, **{k[1:]: v for k, v in links.items()}}.items()):
            add(name, tarfile.SYMTYPE, 0o755, target=target)
        for name, data in sorted(files.items()):
            add(name[1:], tarfile.REGTYPE, 0o755, data)
        for name, data in sorted(scripts.items()):
            add(name[1:], tarfile.REGTYPE, 0o755, data)
        for name, data in sorted(plain.items()):
            add(name[1:], tarfile.REGTYPE, 0o644, data)
    return stream.getvalue()


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--image", type=Path, required=True,
                        help="RestoreRamDisk member, already checked against the BuildManifest")
    parser.add_argument("--image-sha256", required=True)
    parser.add_argument("--apfs-tool", type=Path, required=True,
                        help="patched writer, see scripts/route_a_apfs_writer/README.md")
    parser.add_argument("--sosetta", type=Path, required=True, help="release build of sosetta-cli")
    parser.add_argument("--pacga-kernel", type=Path, required=True,
                        help="the MH_EXECUTE kernel whose PACGA service the lowered code calls")
    parser.add_argument("--no-jobs", action="store_true", help="only dyld, launchd and xpcproxy; no launchd job")
    parser.add_argument("--program", action="append", default=[], metavar="PATH",
                        help="also take this program of the image, with everything it loads")
    parser.add_argument("--copy", action="append", default=[], metavar="PATH",
                        help="also take this file of the image unchanged, for example /private/etc/group")
    parser.add_argument("--apple-job", action="append", default=[], metavar="LABEL",
                        help="also take this LaunchDaemons plist unchanged, with its program")
    parser.add_argument("--service-cache", action="store_true",
                        help="also take launchd's service cache, with only the --apple-job entries")
    parser.add_argument("--overlay", type=Path, metavar="DIR",
                        help="files of the installed system of the same build, by their path; used first")
    parser.add_argument("--script", type=Path,
                        help="a bash script to run as one more launchd job, with its output on the console")
    parser.add_argument("--shell", action="store_true",
                        help="an interactive bash on /dev/console; it needs a console with input")
    parser.add_argument("--boot-script", type=Path,
                        help="a script of ours as /usr/libexec/rc.temporaryDataVolume, which launchd runs early in the boot; Apple leaves it out")
    parser.add_argument("--mib", type=int, default=64)
    parser.add_argument("--output", type=Path, required=True, help="new directory outside the repository")
    args = parser.parse_args()
    out = args.output.resolve()
    if out.is_relative_to(HERE.parents[1]):
        raise SystemExit("the root contains Apple code; build it outside the repository")
    if sha(args.image.read_bytes()) != args.image_sha256:
        raise SystemExit("the restore image differs from --image-sha256")
    out.mkdir(parents=True)
    out.chmod(0o700)
    tool = args.apfs_tool.resolve(strict=True)
    image = Image(tool, args.image.resolve(strict=True))
    if args.overlay:
        image = Overlay(image, args.overlay)
        builds = [plistlib.loads(source.read(VERSION))["ProductBuildVersion"] for source in (image, image.image)]
        if builds[0] != builds[1]:
            raise SystemExit("the overlay is not from the build of the restore image")
    programs = PROGRAMS[:3] if args.no_jobs else PROGRAMS
    apple = [apple_job(image, label) for label in args.apple_job]
    programs = [*programs, *args.program, *(program for _, _, program in apple)]
    if args.script or args.shell or args.boot_script:
        programs.append("/bin/bash")
    if apple:
        programs.append(SANDBOX_LIBRARY)
    files, links, records, absent = closure(image, args.sosetta.resolve(strict=True),
                                            args.pacga_kernel.resolve(strict=True), programs)
    jobs = {} if args.no_jobs else dict(JOBS)
    if args.script:
        jobs["script"] = ["/bin/bash", "-c", args.script.read_text()]
    plain = {f"/System/Library/LaunchDaemons/org.route-a.{name}.plist": job(name, arguments)
             for name, arguments in jobs.items()}
    if args.shell:
        plain["/System/Library/LaunchDaemons/org.route-a.shell.plist"] = shell_job()
    plain.update((name, data) for name, data, _ in apple)
    plain.update((name, image.read(name)) for name in args.copy)
    if args.service_cache:
        plain[SERVICE_CACHE] = service_cache(image, [name for name, _, _ in apple])
    if image.links(VERSION) is not None:
        plain[VERSION] = image.read(VERSION)
    scripts = {"/usr/libexec/rc.temporaryDataVolume": args.boot_script.read_bytes()} if args.boot_script else {}
    (out / "root.tar").write_bytes(root_tar(files, links, plain, scripts))
    volume = Image(tool, out / "root.raw")
    for command in (("create", f"{args.mib}m", "-n", VOLUME), ("untar", out / "root.tar", "/"), ("verify",)):
        done = volume.run(*command)
        if done.returncode:
            raise SystemExit(f"apfs-tool {command[0]} failed: {done.stderr.decode()}")
    for name, data in {**files, **plain, **scripts}.items():
        if volume.read(name) != data:
            raise SystemExit(f"{name} read back from the volume differs")
    cache = bundle_trustcaches([build_trustcache_v1([r["cdhash"] for r in records], cache_uuid=CACHE_UUID)])
    (out / "TrustCache.bin").write_bytes(cache)
    root = (out / "root.raw").read_bytes()
    report = {"schema": "route-a-tb371fc-hw-loader-launchd-root-v1", "apple_files": True, "private": True,
              "source_image": {"name": args.image.name, "sha256": args.image_sha256},
              "programs": records, "absent_weak_libraries": absent,
              "jobs": {name: value for name, value in jobs.items()}, "shell": args.shell,
              "boot_script": args.boot_script.read_text() if args.boot_script else None,
              "apple_jobs": {label: sha(data) for label, (_, data, _) in zip(args.apple_job, apple)},
              "service_cache": sha(plain[SERVICE_CACHE]) if args.service_cache else None,
              "copied": {name: sha(plain[name]) for name in args.copy},
              "root": {"filesystem": "APFS, unsealed, one volume", "bytes": len(root), "sha256": sha(root),
                       "writer_sha256": sha(tool.read_bytes())},
              "trust_cache": {"sha256": sha(cache), "bytes": len(cache), "modules": 1,
                              "entries": len({r["cdhash"] for r in records}), "slot": "static, in place of Apple's"},
              "sosetta_sha256": sha(args.sosetta.read_bytes()),
              "pacga_kernel_sha256": sha(args.pacga_kernel.read_bytes()), "guest_executed": False}
    (out / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({**report, "programs": len(records)}, indent=2))


if __name__ == "__main__":
    main()
