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
from bisect import bisect_left
from contextlib import contextmanager
import hashlib
import hmac
import io
import json
from pathlib import Path, PurePosixPath
import plistlib
import re
import shlex
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import uuid

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import data_seed  # noqa: E402
from route_a_macos_resign_4k import build_trustcache_v1, bundle_trustcaches, resign_macho_bytes  # noqa: E402

VOLUME = "Macintosh HD"
CACHE_UUID = uuid.UUID("0f0b8f7e-6a1d-5c5e-8a34-5d1f2d3a9f10")  # fixed: same files, same cache
PROGRAMS = ("/usr/lib/dyld", "/sbin/launchd", "/usr/libexec/xpcproxy",
            "/usr/bin/id", "/usr/bin/uname", "/usr/sbin/sysctl", "/bin/ls")
JOBS = {
    "id": ["/usr/bin/id"],
    "uname": ["/usr/bin/uname", "-a"],
    "sysctl": ["/usr/sbin/sysctl", "kern.ostype", "kern.osrelease", "hw.machine", "hw.pagesize", "hw.memsize"],
    "ls": ["/bin/ls", "-la", "/bin"],
}
DIRECTORIES = {"Applications": 0o775, "Library": 0o755, "Users": 0o755, "Volumes": 0o755, "dev": 0o555, "private/etc": 0o755, "private/tmp": 0o1777, "private/var/db": 0o755,
               "private/var/log": 0o755, "System/Volumes/Data": 0o755, "System/Library/AssetsV2": 0o755, "System/Library/Caches": 0o755, "cores": 0o755, "private/var/run": 0o755, "private/var/tmp": 0o1777}
LINKS = {"etc": "private/etc", "tmp": "private/tmp", "var": "private/var"}
VERSION = "/System/Library/CoreServices/SystemVersion.plist"
# LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LOAD_UPWARD_DYLIB
LOADS = {0xc: False, 0x80000018: True, 0x8000001f: False, 0x80000023: False}
MAX_LINKS = 8
# Apple's own list of the paths that System Integrity Protection covers.
PROTECTED_PATHS = "/System/Library/Sandbox/rootless.conf"
SERVICE_CACHE = "/System/Library/xpc/launchd.plist"
# xpcproxy opens this one at run time for a job with a sandbox profile, so no load command names it.
SANDBOX_LIBRARY = "/usr/lib/libsandbox.1.dylib"
SHARED_CACHE = "/System/Library/dyld"
DATA_TEMPLATE = "/System/Library/Templates/Data/"
# Two of our scripts for a normal boot from a RAM root (rootdev=md0). launchd stops without either program.
RAM_ROOT_SCRIPTS = {"/sbin/fsck_apfs": "ram_fsck.sh",
                    "/System/Library/Filesystems/apfs.fs/Contents/Resources/apfs_boot_util": "ram_volumes.sh"}
UFS_ROOT_SCRIPTS = {"/sbin/fsck_apfs": "ufs_fsck.sh",
                    "/System/Library/Filesystems/apfs.fs/Contents/Resources/apfs_boot_util": "ufs_volumes.sh"}


def root_scripts_for_medium(medium):
    if medium == "ram":
        return RAM_ROOT_SCRIPTS
    if medium in ("ufs", "sdcc2"):
        return UFS_ROOT_SCRIPTS
    raise ValueError("unsupported root medium: " + str(medium))
# Apple ships these with the set-user-ID bit. Terminal starts login as the user, and login has to become root for the session.
SET_USER_ID = {"/bin/ps", "/usr/bin/at", "/usr/bin/crontab", "/usr/bin/login", "/usr/bin/newgrp", "/usr/bin/quota", "/usr/bin/su", "/usr/bin/sudo", "/usr/bin/top",
               "/usr/libexec/authopen", "/usr/libexec/security_authtrampoline", "/usr/sbin/traceroute", "/usr/sbin/traceroute6"}
RAM_ROOT_PROGRAMS = ("/bin/bash", "/sbin/fsck", "/sbin/mount", "/bin/mkdir", "/bin/chmod", "/usr/bin/grep",
                     "/usr/libexec/dirs_cleaner", "/usr/libexec/cc_fips_test")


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


def digest_and_size(path):
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256")
        return digest.hexdigest(), stream.seek(0, io.SEEK_END)


def plain_ramdisk(header, size):
    """Recognize only the bare, uncompressed rdsk envelope of the restore image.

    The sequence must end with the APFS octet string. Any other encoding,
    compression, or trailing field stays with the regular image reader.
    """
    return (len(header) == 63 and header[:2] == b"\x30\x84"
            and int.from_bytes(header[2:6], "big") + 6 == size
            and header[6:23] == b"\x16\x04IM4P\x16\x04rdsk\x16\x010\x04\x84"
            and int.from_bytes(header[23:27], "big") + 27 == size
            and header[59:63] == b"NXSB" and (size - 27) % 4096 == 0)


@contextmanager
def source_image(tool, path, expected, directory):
    # apfs-tool reads an entire IM4P into memory on every stat/readlink/cat.
    # Give its ordinary raw reader the same APFS bytes once per build. The
    # digest still covers the whole original, including the container header.
    with path.open("rb") as source:
        header = source.read(63)
        size = source.seek(0, io.SEEK_END)
        if directory is not None and plain_ramdisk(header, size) and shutil.disk_usage(directory).free >= size:
            source.seek(len(header))
            digest = hashlib.sha256(header)
            with tempfile.NamedTemporaryFile(dir=directory, suffix=".raw") as raw:
                raw.write(header[27:])
                while block := source.read(1024 * 1024):
                    digest.update(block)
                    raw.write(block)
                raw.flush()
                if digest.hexdigest() != expected or raw.tell() != size - 27:
                    raise SystemExit("the restore image differs from --image-sha256")
                yield Image(tool, Path(raw.name))
            return
        source.seek(0)
        if hashlib.file_digest(source, "sha256").hexdigest() != expected:
            raise SystemExit("the restore image differs from --image-sha256")
    yield Image(tool, path)


class Image:
    """Read-only access to the restore RAM disk through apfs-tool."""

    def __init__(self, tool, path):
        self.tool, self.path, self.targets = tool, path, {}

    def run(self, *args):
        return subprocess.run([self.tool, self.path, *args], capture_output=True, check=False)

    def target(self, name):
        """What a link at this path points to, "" if it is no link, None if nothing is there."""
        if name not in self.targets:
            state = self.run("stat", name)
            if state.returncode and b"no such file" not in state.stderr:
                raise SystemExit(f"cannot examine {name}: {state.stderr.decode()}")
            link = re.search(rb"^  Type: l ", state.stdout, re.M)
            self.targets[name] = (None if state.returncode else
                                  self.run("readlink", name).stdout.decode().strip() if link else "")
        return self.targets[name]

    def links(self, name):
        """Every symbolic link on the way from name, and the path without links; None if absent.

        A link is recorded where it really is, so no directory of the root takes the place of one."""
        crossed, waiting, path, followed = {}, _normal(PurePosixPath(name)), PurePosixPath("/"), 0
        while waiting:
            here = path / waiting.pop(0)
            target = self.target(str(here))
            if target is None:
                return None
            if not target:
                path = here
                continue
            followed += 1
            if followed > MAX_LINKS:
                raise SystemExit(f"too many links from {name}")
            crossed[str(here)] = target
            waiting, path = _normal(PurePosixPath("/", path, target, *waiting)), PurePosixPath("/")
        return crossed, str(path)

    def read(self, name):
        done = self.run("cat", name)
        if done.returncode:  # An empty file is a file: the sensor registry has one as its mark.
            raise SystemExit(f"cannot read {name} from the image")
        return done.stdout


class Overlay(Image):
    """A directory of files of the installed system in front of the restore image.

    The restore image has no notifyd, logd or taskgated. route_a_extraction reads
    them from the OS image of the same build. It leaves out symbolic links, so those
    that a program is started through are made by hand in the directory.
    """

    def __init__(self, image, directory):
        super().__init__(image.tool, image.path)
        self.image, self.directory = image, directory.resolve(strict=True)

    def target(self, name):
        path = self.directory / name.lstrip("/")
        if path.is_symlink():
            return str(path.readlink())
        return "" if path.exists() else self.image.target(name)

    def read(self, name):
        path = self.directory / name.lstrip("/")
        return path.read_bytes() if path.is_file() and path.resolve() == path else self.image.read(name)

    def tree(self, name):
        """Every regular file below a directory of the overlay."""
        found = [path for path in sorted((self.directory / name.lstrip("/")).rglob("*")) if path.is_file()]
        if not found:
            raise SystemExit(f"{name} is not a directory of the overlay")
        return ["/" + str(path.relative_to(self.directory)) for path in found if not path.is_symlink()]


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


def fips_seal(macho):
    """Offset of the 32-byte __fips_hmacs seal and the value corecrypto's self-test computes, or None.

    The self-test takes HMAC-SHA256 with a zero key over __text."""
    found, offset = {}, 32
    for _ in range(struct.unpack_from("<I", macho, 16)[0]):
        command, size = struct.unpack_from("<2I", macho, offset)
        if command == 0x19:
            for i in range(struct.unpack_from("<I", macho, offset + 64)[0]):
                at = offset + 72 + 80 * i
                name = macho[at:at + 16].rstrip(b"\0")
                if name in (b"__text", b"__fips_hmacs"):
                    found.setdefault(name, []).append(struct.unpack_from("<QI", macho, at + 40))
        offset += size
    if b"__fips_hmacs" not in found:
        return None
    ((size, seal),), ((length, text),) = found[b"__fips_hmacs"], found[b"__text"]
    if size != 32:
        raise SystemExit("unexpected FIPS seal size")
    return seal, hmac.digest(bytes(32), macho[text:text + length], "sha256")


def reseal(original, lowered):
    """Seal the lowered text the way dyld's cache builder does (docs/SOSETTA_FIPS_POLICY.md).

    Only a library whose own seal holds is sealed again. The self-test then shows that the
    loaded text is the one written here; it does not make the module Apple's validated one."""
    before, after = fips_seal(original), fips_seal(lowered)
    if before is None:
        return lowered
    at, value = before
    if original[at:at + 32] != value:
        raise SystemExit("the original FIPS seal does not match its text")
    result = bytearray(lowered)
    result[after[0]:after[0] + 32] = after[1]
    return bytes(result)


def lower(sosetta, kernel, data, work):
    """One Apple Mach-O to an ordinary-pointer one with 4 KiB code pages."""
    source, target, report = (Path(work) / name for name in ("in", "out", "report.json"))
    single = one_directory(thin(data))
    # Pass the original bytes unless the second directory had to go.
    source.write_bytes(data if single == thin(data) else single)
    done = subprocess.run([sosetta, "translate", "--target", "sm8250-kryo585", "--plain-pointer-abi",
                           "--input", source, "--output", target, "--report", report, "--universal-slice",
                           "--strip-cms-to-adhoc", "--pacga-policy", "qarma5-svc-v1", "--pacga-kernel", kernel],
                          stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=False)
    if done.returncode:
        raise ValueError(f"{done.stderr.decode(errors='replace').strip()[-300:] or 'sosetta failed'} ({done.returncode})")
    program, signature = resign_macho_bytes(reseal(thin(data), target.read_bytes()))
    return program, signature["cdhash"], json.loads(report.read_text())["original_cdhash"]


def framework_links(image, name):
    """The links behind the short path of a framework's library (X.framework/X), as CoreFoundation opens it."""
    short = re.sub(r"(\.framework)/Versions/[^/]+", r"\1", name)
    found = image.links(short) if short != name else None
    return found[0] if found and found[1] == name else {}


def cached_links(images, names=()):
    """The links that an installed framework has although its library is only in the shared cache.

    `names` are the files taken from such frameworks. Their Resources, PlugIns, XPCServices (where libxpc looks for a
    service of a loaded framework) and their Support programs are looked for without the version."""
    # All matches form a contiguous run. Only the first candidate at
    # or after a prefix can be needed, including for nested frameworks.
    paths = sorted(names)
    links = {}
    for name in images:
        found = re.fullmatch(r"(.*/([^/]+)\.framework)/Versions/([^/]+)/\2", name)
        if not found:
            continue
        base, short, version = found.groups()
        links[f"{base}/{short}"] = f"Versions/Current/{short}"
        links[f"{base}/Versions/Current"] = version
        outer = re.fullmatch(r"(.*\.framework)/Versions/[^/]+/Frameworks/[^/]+", base)
        if outer:
            links[f"{outer[1]}/Frameworks"] = "Versions/Current/Frameworks"
        for part in ("PlugIns", "Resources", "Support", "XPCServices"):
            prefix = f"{base}/Versions/{version}/{part}/"
            index = bisect_left(paths, prefix)
            if index < len(paths) and paths[index].startswith(prefix):
                links[f"{base}/{part}"] = f"Versions/Current/{part}"
    return links


LANGUAGE = re.compile(r"[a-z]{2,3}([_-][A-Za-z0-9]+)*")


def other_language(name, languages):
    """Whether this is a language (en, zh_CN, pt-BR) of which `languages` has neither the whole nor the first part."""
    return bool(LANGUAGE.fullmatch(name)) and name not in languages and re.split("[_-]", name)[0] not in languages


def keep_languages(plain, names, languages):
    """Take the texts of all other languages out of the copied files `names`: *.lproj directories and the tables in *.loctable."""
    for name in names:
        parts = PurePosixPath(name).parts
        if any(part.endswith(".lproj") and other_language(part[:-6], languages) for part in parts):
            del plain[name]
        elif name.endswith(".loctable"):
            table = plistlib.loads(plain[name])
            kept = {key: value for key, value in table.items() if not other_language(key, languages)}
            if len(kept) != len(table):
                plain[name] = plistlib.dumps(kept, fmt=plistlib.FMT_BINARY)


def closure(image, sosetta, kernel, programs, cached=()):
    """Lower the programs and everything they load. Returns files, links, records, absent weak names.

    dyld takes a library from the shared cache without looking for a file, so the root has none for `cached`."""
    files, links, records, absent = {}, {}, [], set()
    waiting = [(name, False, "requested") for name in programs]
    present = set()
    while waiting:
        name, weak, user = waiting.pop(0)
        if name in present or name in cached or weak and name in absent:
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
        links.update(framework_links(image, actual))
        if actual in files:
            continue
        original = image.read(actual)
        with tempfile.TemporaryDirectory() as work:
            program, cdhash, original_cdhash = lower(sosetta, kernel, original, work)
        files[actual] = program
        records.append({"path": actual, "bytes": len(program), "sha256": sha(program), "cdhash": cdhash,
                        "original_sha256": sha(original), "original_cdhash": original_cdhash,
                        **({"fips_resealed": True} if fips_seal(program) else {})})
        waiting += [(library, is_weak, actual) for library, is_weak in loaded_libraries(program)]
    return files, links, records, sorted(absent)


def apple_job(image, label):
    """The unchanged launchd plists of the image for a label, daemon and agent, and the programs they start.

    Some labels have both, such as lsd and secinitd: the agent serves the user's session, and the daemon turns that session's requests down.
    """
    names = [name for name in (f"/System/Library/{kind}/{label}.plist" for kind in ("LaunchDaemons", "LaunchAgents"))
             if image.links(name) is not None]
    jobs = []
    for name in names or [f"/System/Library/LaunchDaemons/{label}.plist"]:
        data = image.read(name)
        value = plistlib.loads(data)
        # The label can differ from the file's name: com.apple.mDNSResponder.reloaded, com.apple.BTServer.le.agent in com.apple.BTServerAgent.le.
        if not str(value.get("Label")).startswith("com.apple."):
            raise SystemExit(f"{name} has no label of Apple's")
        jobs.append((name, data, value.get("Program") or value["ProgramArguments"][0]))
    return jobs


def job_environment(apple, wanted):
    """The plists of `apple` that get an environment variable more, by path. Apple's own variables cannot be replaced."""
    changed = {}
    for entry in wanted:
        label, _, assignment = entry.partition(":")
        name, equals, value = assignment.partition("=")
        found = [(path, data) for path, data, _ in apple if plistlib.loads(data).get("Label") == label]
        if not equals or not name or not found:
            raise SystemExit(f"--job-environment {entry}: no such job, or not LABEL:NAME=VALUE")
        for path, data in found:
            more = changed.setdefault(path, plistlib.loads(data)).setdefault("EnvironmentVariables", {})
            if name in more:
                raise SystemExit(f"--job-environment {entry}: {path} sets that already")
            more[name] = value
    return changed


def job_arguments(apple, changed, wanted):
    """Add one more argument to a job, for each LABEL:ARGUMENT of `wanted`. Works on job_environment()'s result."""
    for entry in wanted:
        label, _, argument = entry.partition(":")
        found = [(path, data) for path, data, _ in apple if plistlib.loads(data).get("Label") == label]
        if not argument or not found:
            raise SystemExit(f"--job-argument {entry}: no such job, or not LABEL:ARGUMENT")
        for path, data in found:
            changed.setdefault(path, plistlib.loads(data))["ProgramArguments"].append(argument)
    return changed


def service_cache(image, paths, changed, there=()):
    """Apple's launchd service cache, cut down to the jobs and the extensions that this root has (`there`: its files).

    Each kept entry is Apple's, unchanged except for job_environment() and job_arguments(). Jobs written here are never
    added. This file does not decide what a system service is: see protect().
    """
    cache = plistlib.loads(image.read(SERVICE_CACHE))
    for path in paths:
        if cache["LaunchDaemons"].get(path) != plistlib.loads(image.read(path)):
            raise SystemExit(f"the service cache and {path} differ")
    directories = {str(parent) for name in there for parent in PurePosixPath(name).parents}
    extensions = {path: value for path, value in cache.get("AppExtensions", {}).items() if path in directories}
    return plistlib.dumps({**cache, "AppExtensions": extensions, "SystemLibraryTreeState": {}, "Symlinks": {},
                           "LaunchDaemons": {path: changed.get(path, cache["LaunchDaemons"][path]) for path in paths}},
                          fmt=plistlib.FMT_BINARY)


def job(name, arguments, **more):
    return plistlib.dumps({"Label": "org.route-a." + name, "ProgramArguments": arguments, "RunAtLoad": True,
                           "StandardOutPath": "/dev/console", "StandardErrorPath": "/dev/console", **more})


def own_jobs(wanted):
    """--own-job NAME=COMMAND: a service of the own tree. launchd starts it again when it ends, not more than every ten seconds."""
    jobs = {}
    for entry in wanted:
        name, _, command = entry.partition("=")
        if not re.fullmatch("[a-z][a-z0-9-]*", name) or not command.startswith("/") or name in jobs:
            raise SystemExit(f"--own-job {entry}: not NAME=/PROGRAM ARGUMENTS")
        jobs[name] = shlex.split(command)
    return {f"/System/Library/LaunchDaemons/org.route-a.{name}.plist": job(name, arguments, KeepAlive=True)
            for name, arguments in jobs.items()}


def shell_job():
    """An interactive bash on the console, started again when it exits."""
    return job("shell", ["/bin/bash", "--noprofile", "--norc", "-i"], StandardInPath="/dev/console",
               KeepAlive=True, WorkingDirectory="/", ProcessType="Interactive",
               EnvironmentVariables={"PS1": "route-a# ", "TERM": "dumb", "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"})


def protected(rules, name):
    """Whether Apple's list protects this path. The longest matching path decides.

    A line is an optional class and a path. "*" as the class takes a path out again; another
    class names the one program group that may still write there, which this root does not need."""
    decision, length = False, -1
    for line in rules.splitlines():
        fields = line.split()
        if not fields or fields[0].startswith("#"):
            continue
        group, path = ("", line.strip()) if line[0].isspace() else line.split(None, 1)
        path = path.strip().removesuffix("/*")
        if len(path) >= length and (name == path or name.startswith(path + "/")):
            decision, length = group == "", len(path)
    return decision


def protect(volume, rules, names):
    """Set the "restricted" file flag where Apple's list asks for it, as Apple's installer does.

    The volume has no Apple seal, so nothing else tells the kernel's sandbox that these files are
    protected. It then refuses writes to them, and launchd asks it exactly that before it treats a
    job as a system service. Files written here are never passed in, so they stay ordinary jobs."""
    chosen = sorted(name for name in names if protected(rules, name))
    for name in chosen:
        done = volume.run("chflags", "restricted", name)
        if done.returncode:
            raise SystemExit(f"cannot protect {name}: {done.stderr.decode()}")
    return chosen


def own_tree(directory):
    """Our own files by their path in the root. Code is plain arm64: that is what dyld asks for in these processes,
    whose own code is converted to plain pointers. It gets an ad hoc signature with 4 KiB pages."""
    files, records = {}, []
    for path in sorted(directory.rglob("*")):
        if not path.is_file():
            continue
        name, data = "/" + str(path.relative_to(directory)), path.read_bytes()
        if data[:4] == b"\xcf\xfa\xed\xfe":
            source = sha(data)
            data, signature = resign_macho_bytes(data)
            records.append({"path": name, "bytes": len(data), "sha256": sha(data), "cdhash": signature["cdhash"],
                            "own_source_sha256": source})
        files[name] = data
    return files, records


ACCOUNTS = "private/var/db/dslocal"
ACCOUNT_CACHE = "private/var/db/caches/opendirectory"


def account_index(plain):
    """opendirectoryd's index of the account records. It makes one beside them, but they are on the read-only root: without this link it
    reads and parses every record again for each question, which kept all CPUs busy for minutes. Its sandbox lets it write in the caches."""
    node = DATA_TEMPLATE + ACCOUNTS + "/nodes/Default/"
    return {node + "sqlindex": f"/{ACCOUNT_CACHE}/sqlindex"} if any(name.startswith(node) for name in plain) else {}


def home_list(plain):
    """The home directories of the services' accounts, for ufs_volumes.sh: user, group and path a line. A service may stop without its own."""
    node, homes = DATA_TEMPLATE + ACCOUNTS + "/nodes/Default/users/", set()
    for name, data in plain.items():
        if name.startswith(node):
            account = plistlib.loads(data)
            home, user, group = (account.get(key, [""])[0] for key in ("home", "uid", "gid"))
            if re.fullmatch(r"/var/[\w./-]+", home) and home not in ("/var/empty", "/var/root") and user.isdigit() and group.isdigit():
                homes.add((home, int(user), int(group)))
    return "".join(f"{user} {group} {home.removeprefix('/var/')}\n" for home, user, group in sorted(homes)).encode()


def data_list(names):
    """What the kernel copies to the data volume before launchd (ram_root.c): a mode and a path a line.

    The account records stay on the root and dslocal on the data volume is a link to them: opendirectoryd wants their directory on APFS.
    It makes no SecureToken context on tmpfs, and then ends with SIGSEGV as soon as a password is right.
    """
    lines = {"private/var/empty/": 0o555}  # the home directory of many services, WindowServer for one
    for name in sorted(name for name in names if name.startswith(DATA_TEMPLATE)):
        path = PurePosixPath(name[len(DATA_TEMPLATE):])
        if path.is_relative_to(ACCOUNTS):
            lines["private/var/db/"] = 0o755
            lines[ACCOUNTS] = 0o120755
            lines["private/var/db/caches/"] = lines[ACCOUNT_CACHE + "/"] = 0o755
            continue
        for parent in list(path.parents)[-2::-1]:
            if str(parent) not in ("private", "private/var", "Library", "Users", "Volumes"):  # the mounts are there already
                lines[f"{parent}/"] = 0o755
        lines[str(path)] = 0o644
    return "".join(f"{mode:o} {path}\n" for path, mode in lines.items()).encode()


def language_directories(names, taken, languages):
    """Those of the *.lproj directories `names` that belong beside the files `taken`, without the other languages.

    Most are empty in macOS: the texts are in *.loctable, and CoreFoundation learns from the directory that there is a
    language at all. Without en.lproj a bundle whose development region is "English" finds none of its texts."""
    present = {str(parent) for name in taken for parent in PurePosixPath(name).parents}
    return sorted(name for name in names if name.endswith(".lproj") and str(PurePosixPath(name).parent) in present and
                  not (languages and other_language(PurePosixPath(name).stem, languages)))


def root_tar(files, links, plain, scripts=None, empty=()):
    """A tar whose directories and files are all owned by root; no Apple metadata is copied."""
    directories = {"private": 0o755, **DIRECTORIES, **{name[1:]: 0o755 for name in empty}}
    scripts = scripts or {}
    for name in (*files, *links, *plain, *scripts):
        for parent in PurePosixPath(name[1:]).parents:
            directories.setdefault(str(parent), 0o755)
    for name in DIRECTORIES:
        for parent in PurePosixPath(name).parents:
            directories.setdefault(str(parent), 0o755)
    directories.pop(".")
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.PAX_FORMAT) as tar:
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
            add(name[1:], tarfile.REGTYPE, 0o4755 if name in SET_USER_ID else 0o755, data)
        for name, data in sorted(scripts.items()):
            add(name[1:], tarfile.REGTYPE, 0o755, data)
        for name, data in sorted(plain.items()):
            add(name[1:], tarfile.REGTYPE, 0o600 if name.startswith(DATA_TEMPLATE + ACCOUNTS)
                else 0o755 if data[:2] == b"#!" else 0o644, data)
    return stream.getvalue()


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--image", type=Path, required=True,
                        help="RestoreRamDisk member, already checked against the BuildManifest")
    parser.add_argument("--image-sha256", required=True)
    parser.add_argument("--no-restore-scratch", action="store_true",
                        help="read the original restore image directly when scratch space is limited")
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
    parser.add_argument("--tree", action="append", default=[], metavar="PATH",
                        help="also take this directory of the overlay: programs and bundles like --program, "
                             "the rest like --copy")
    parser.add_argument("--language", action="append", default=[],
                        help="keep only the texts of these languages (en, zh_CN) in the copied files; default: all")
    parser.add_argument("--language-directories", type=Path, metavar="FILE",
                        help="the paths of all *.lproj directories of the image, one per line: also make those of the copied bundles")
    parser.add_argument("--link", action="append", default=[], metavar="PATH",
                        help="also make this symbolic link of the overlay, for a path that a library opens by itself")
    parser.add_argument("--apple-job", action="append", default=[], metavar="LABEL",
                        help="also take this LaunchDaemons plist unchanged, with its program")
    parser.add_argument("--job-environment", action="append", default=[], metavar="LABEL:NAME=VALUE",
                        help="add this environment variable to the --apple-job LABEL; nothing else of the job changes")
    parser.add_argument("--job-argument", action="append", default=[], metavar="LABEL:ARGUMENT",
                        help="add this argument at the end of the --apple-job LABEL's command")
    parser.add_argument("--service-cache", action="store_true",
                        help="also take launchd's service cache, with only the --apple-job entries")
    parser.add_argument("--overlay", type=Path, metavar="DIR",
                        help="files of the installed system of the same build, by their path; used first")
    parser.add_argument("--own-tree", type=Path, metavar="DIR",
                        help="our own files by their path in the root, for example the Metal bundle of build_metal_bundle.sh")
    parser.add_argument("--own-job", action="append", default=[], metavar="NAME=COMMAND",
                        help="run this program of the --own-tree as a service, with its output on the console")
    parser.add_argument("--script", type=Path,
                        help="a bash script to run as one more launchd job, with its output on the console")
    parser.add_argument("--shell", action="store_true",
                        help="an interactive bash on /dev/console; it needs a console with input")
    parser.add_argument("--normal-boot", action="store_true",
                        help="what launchd requires outside its restore environment (RAM, UFS or SDCC2): Apple's fsck, mount, "
                             "dirs_cleaner and cc_fips_test, our fsck/volume scripts for --root-medium, and the restricted flag "
                             "on Apple's files as rootless.conf lists them (needs --overlay)")
    parser.add_argument("--root-medium", choices=("ram", "ufs", "sdcc2"), default="ram",
                        help="target root block medium for --normal-boot scripts and manifest sizing (default: ram)")
    parser.add_argument("--shared-cache", type=Path, metavar="DIR",
                        help="output of sosetta cache-seal; libraries in it are not taken as files")
    parser.add_argument("--shared-cache-report", type=Path, help="the report of the same command")
    parser.add_argument("--mib", type=int, default=64)
    parser.add_argument("--data-mib", type=int, default=1024, help="size of the writable Data volume in memory (roots on a block device)")
    parser.add_argument("--output", type=Path, required=True, help="new directory outside the repository")
    args = parser.parse_args()
    if args.root_medium == "sdcc2" and (not args.normal_boot or args.mib <= 0 or args.mib % 4):
        parser.error("SDCC2 needs --normal-boot and a positive --mib multiple of 4")
    out = args.output.resolve()
    if out.is_relative_to(HERE.parents[1]):
        raise SystemExit("the root contains Apple code; build it outside the repository")
    out.parent.mkdir(parents=True, exist_ok=True)
    tool = args.apfs_tool.resolve(strict=True)
    scratch = None if args.no_restore_scratch else out.parent
    with source_image(tool, args.image.resolve(strict=True), args.image_sha256, scratch) as image:
        out.mkdir()
        out.chmod(0o700)
        if args.overlay:
            image = Overlay(image, args.overlay)
            builds = [plistlib.loads(source.read(VERSION))["ProductBuildVersion"] for source in (image, image.image)]
            if builds[0] != builds[1]:
                raise SystemExit("the overlay is not from the build of the restore image")
        for name in args.tree:
            for file in image.tree(name):
                code = image.read(file)[:4] in (b"\xca\xfe\xba\xbe", b"\xcf\xfa\xed\xfe")
                (args.program if code else args.copy).append(file)
        programs = PROGRAMS[:3] if args.no_jobs else PROGRAMS
        apple = [found for label in args.apple_job for found in apple_job(image, label)]
        programs = [*programs, *args.program, *(program for _, _, program in apple)]
        if args.script or args.shell:
            programs.append("/bin/bash")
        if args.normal_boot:
            programs += RAM_ROOT_PROGRAMS
        if apple:
            programs.append(SANDBOX_LIBRARY)
        shared = json.loads(args.shared_cache_report.read_text()) if args.shared_cache else {"files": [], "images": [],
                                                                                             "delayed_images": []}
        cached = {*shared["images"], *shared["delayed_images"]}
        files, links, records, absent = closure(image, args.sosetta.resolve(strict=True),
                                                args.pacga_kernel.resolve(strict=True),
                                                [name for name in programs if name not in cached], cached)
        links.update(cached_links(cached, [*files, *args.copy]))
        for name in args.link:
            found = image.links(name)
            if not found or name not in found[0]:
                raise SystemExit(f"{name} is not a symbolic link to something in the overlay or the image")
            links.update(found[0])
        own, own_records = own_tree(args.own_tree) if args.own_tree else ({}, [])
        if own.keys() & files.keys():
            raise SystemExit("--own-tree would replace a file of Apple's")
        records += own_records
        files.update((record["path"], own.pop(record["path"])) for record in own_records)
        jobs = {} if args.no_jobs else dict(JOBS)
        if args.script:
            jobs["script"] = ["/bin/bash", "-c", args.script.read_text()]
        plain = {f"/System/Library/LaunchDaemons/org.route-a.{name}.plist": job(name, arguments)
                 for name, arguments in jobs.items()}
        if args.shell:
            plain["/System/Library/LaunchDaemons/org.route-a.shell.plist"] = shell_job()
        plain.update(own_jobs(args.own_job))
        plain.update((name, data) for name, data, _ in apple)
        changed = job_arguments(apple, job_environment(apple, args.job_environment), args.job_argument)
        plain.update((name, plistlib.dumps(value)) for name, value in changed.items())
        # a program that is also in a list of copies stays the lowered one
        plain.update((name, image.read(name)) for name in args.copy if name not in files)
        if args.language:
            keep_languages(plain, [name for name in dict.fromkeys(args.copy) if name in plain], args.language)
        plain.update(own)
        if args.service_cache:
            plain[SERVICE_CACHE] = service_cache(image, [name for name, _, _ in apple], changed, [*files, *plain])
        if image.links(VERSION) is not None:
            plain[VERSION] = image.read(VERSION)
        rules = image.read(PROTECTED_PATHS).decode() if args.normal_boot else None
    links.update(account_index(plain))
    # Drop the source scratch container before allocating either output image.
    here = Path(__file__).resolve().parent
    scripts = {name: (here / source).read_bytes() for name, source in root_scripts_for_medium(args.root_medium).items()} if args.normal_boot else {}
    if args.normal_boot:
        homes = home_list(plain)
        if args.root_medium != "ram":
            accounts = [(int(user), int(group), home) for user, group, home in (line.split(" ", 2) for line in homes.decode().splitlines())]
            seed = data_seed.build(tool, out / "data.raw", args.data_mib, data_seed.data_tar(files, links, plain, DATA_TEMPLATE, ACCOUNTS, accounts))
            plain["/usr/libexec/route-a/data.seed"], plain["/usr/libexec/route-a/firmlinks"] = seed, data_seed.firmlinks()
        plain["/usr/libexec/route-a/data.list"], plain["/usr/libexec/route-a/home.list"] = data_list(plain), homes
    empty = language_directories(args.language_directories.read_text().splitlines(), [*files, *plain],
                                 args.language) if args.language_directories else []
    (out / "root.tar").write_bytes(root_tar(files, links, plain, scripts, empty))
    volume = Image(tool, out / "root.raw")
    for command in (("create", f"{args.mib}m", "-n", VOLUME), ("untar", out / "root.tar", "/"), ("verify",)):
        done = volume.run(*command)
        if done.returncode:
            raise SystemExit(f"apfs-tool {command[0]} failed: {done.stderr.decode()}")
    for item in shared["files"]:
        for command in (("mkdir", "-p", SHARED_CACHE), ("add", "-s", "-m", "644", args.shared_cache / item["file"],
                                                        f"{SHARED_CACHE}/{item['file']}"),
                        ("chown", "0:0", f"{SHARED_CACHE}/{item['file']}")):
            done = volume.run(*command)
            if done.returncode:
                raise SystemExit(f"apfs-tool {command[0]} failed: {done.stderr.decode()}")
    restricted = []
    if args.normal_boot:
        apple_files = {*files, *(f"{SHARED_CACHE}/{item['file']}" for item in shared["files"]), *(name for name in plain if not PurePosixPath(name).name.startswith("org.route-a."))}
        directories = {str(parent) for name in apple_files for parent in PurePosixPath(name).parents} - {"/"}
        restricted = protect(volume, rules, apple_files | directories)
        if volume.run("verify").returncode:
            raise SystemExit("the volume does not verify after its file flags were set")
    for name, data in {**files, **plain, **scripts}.items():
        if volume.read(name) != data:
            raise SystemExit(f"{name} read back from the volume differs")
    cache = bundle_trustcaches([build_trustcache_v1([r["cdhash"] for r in (*records, *shared["files"])], cache_uuid=CACHE_UUID)])
    (out / "TrustCache.bin").write_bytes(cache)
    root_hash, root_bytes = digest_and_size(out / "root.raw")
    report = {"schema": "route-a-tb371fc-hw-loader-launchd-root-v1", "apple_files": True, "private": True,
              "source_image": {"name": args.image.name, "sha256": args.image_sha256},
              "programs": records, "absent_weak_libraries": absent,
              "jobs": {name: value for name, value in jobs.items()}, "shell": args.shell,
              "own_scripts": {name: sha(data) for name, data in scripts.items()},
              "apple_jobs": {name: sha(data) for name, data, _ in apple},
              "shared_cache": shared["files"], "shared_cache_images": len(shared["images"]),
              "restricted_paths": len(restricted),
              "service_cache": sha(plain[SERVICE_CACHE]) if args.service_cache else None,
              "root_medium": args.root_medium,
              "owner_manifest_bytes": 544 + (root_bytes // 4096) * 32,
              "languages": args.language or "all",
              "copied": {name: sha(plain[name]) for name in args.copy if name in plain},
              "root": {"filesystem": "APFS, unsealed, one volume", "bytes": root_bytes, "sha256": root_hash,
                       "writer_sha256": sha(tool.read_bytes())},
              "trust_cache": {"sha256": sha(cache), "bytes": len(cache), "modules": 1,
                              "entries": len({r["cdhash"] for r in (*records, *shared["files"])}), "slot": "static, in place of Apple's"},
              "sosetta_sha256": sha(args.sosetta.read_bytes()),
              "pacga_kernel_sha256": sha(args.pacga_kernel.read_bytes()), "guest_executed": False}
    (out / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({**report, "programs": len(records)}, indent=2))


if __name__ == "__main__":
    main()
