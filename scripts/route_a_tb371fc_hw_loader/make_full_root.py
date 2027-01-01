#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""The whole of macOS as the card's root: Apple's system volume with its programs converted in place.

make_launchd_root.py picks files and makes a small volume of them. This one starts from the system volume of the restore image (an APFS
image, decrypted) and keeps everything in it: owners, flags, attributes and the files that stay compressed. Three steps, each of which can
be repeated alone. They keep to disk what they make; a step uses what the one before left in --work.

    code    convert every arm64 and arm64e program of --tree (the volume, unpacked) in parallel
    data    data.tar for card_data.py: what Apple's installer puts on a new Mac's Data volume, and our own files there
    image   copy the volume, unseal it, write the programs, the shared cache and our own files, and make the trust cache

The results contain Apple code. Keep them outside the repository and private.
"""
import argparse
import io
import json
from multiprocessing import Pool
import os
from pathlib import Path, PurePosixPath
import plistlib
import re
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
from xml.parsers.expat import ExpatError

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import data_seed  # noqa: E402
import make_launchd_root as small  # noqa: E402
from route_a_macos_resign_4k import build_trustcache_v1, bundle_trustcaches, resign_macho_bytes  # noqa: E402

TEMPLATE = small.DATA_TEMPLATE
# Kernel code is part of the kernel collection, and DriverKit has a shared cache of its own, which this root does not have.
NOT_CONVERTED = ("/System/Library/Extensions/", "/System/Library/DriverExtensions/", "/System/DriverKit/", "/System/Library/Kernels/")
CPU_ARM64 = 0x100000c
# launchd starts these once at each start, and restarts the machine when one of them fails (sysstatuscheck: when it succeeds). They are for
# parts that this tablet or its kernel does not have: the Secure Enclave's data protection, exclaves, the EndpointSecurity extension, and the
# eraser of a Mac that is to be wiped. launchd goes on when the program is not there.
BOOT_TASKS_LEFT_OUT = ("/usr/libexec/init_data_protection", "/usr/libexec/init_exclavekit", "/usr/libexec/endpointsecurityd",
                       "/usr/libexec/mobile_obliterator", "/usr/libexec/darwinos-boot-task", "/usr/libexec/sysstatuscheck",
                       "/usr/libexec/mantashutdownhelper")
# Where a Mac mounts the second system image of the restore image (WebKit and what goes with it); /System/Cryptexes/OS leads here.
CRYPTEX = "/System/Volumes/Preboot/Cryptexes/OS"


def architectures(path):
    """The CPU types of a Mach-O file, () for another file."""
    with path.open("rb") as file:
        head = file.read(4096)
    if head[:4] == b"\xcf\xfa\xed\xfe":
        return (struct.unpack_from("<I", head, 4)[0],)
    if head[:4] == b"\xca\xfe\xba\xbe" and len(head) >= 8:
        count = struct.unpack_from(">I", head, 4)[0]
        if count <= 30:     # a Java class has its version here
            return tuple(struct.unpack_from(">I", head, 8 + 20 * i)[0] for i in range(count))
    return ()


def programs(tree):
    """Every file of the unpacked volume with arm64 code, by its path in the volume."""
    for directory, names, files in os.walk(tree):
        names.sort()
        for name in files:
            path = Path(directory, name)
            if not path.is_symlink() and path.stat().st_size >= 4096:
                inside = "/" + str(path.relative_to(tree))
                if not inside.startswith(NOT_CONVERTED) and CPU_ARM64 in architectures(path):
                    yield inside


def convert(job):
    """One program to work/code. What Sosetta does not take and has no pointer authentication gets a signature only."""
    name, file, work, sosetta, kernel = job
    target = work / "code" / name[1:]
    note = target.with_name(target.name + ".route-a.json")
    if note.exists():
        return json.loads(note.read_text())
    data = file.read_bytes()
    thin = small.thin(data)
    plain = struct.unpack_from("<I", thin, 8)[0] & 0xff != 2
    record = {"path": name, "original_sha256": small.sha(data)}
    scratch = work / "scratch" / str(os.getpid())
    scratch.mkdir(parents=True, exist_ok=True)
    try:
        if plain:
            program, signature = resign_macho_bytes(small.one_directory(thin))
            record.update(cdhash=signature["cdhash"], converted=False)
        else:
            program, cdhash, _ = small.lower(sosetta, kernel, data, scratch)
            record.update(cdhash=cdhash, converted=True)
    except (subprocess.CalledProcessError, SystemExit, ValueError, struct.error) as error:
        record["failed"] = f"{type(error).__name__}: {str(error)[-300:]}"
    else:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(program)
        record.update(bytes=len(program), sha256=small.sha(program))
    shutil.rmtree(scratch)      # the translator leaves a directory there when it refuses a program
    note.parent.mkdir(parents=True, exist_ok=True)
    note.write_text(json.dumps(record))
    return record


def code(args):
    jobs = [(name, args.tree / name[1:], args.work, args.sosetta, args.pacga_kernel) for name in programs(args.tree)]
    if args.cryptex:
        jobs += [(CRYPTEX + name, args.cryptex / name[1:], args.work, args.sosetta, args.pacga_kernel) for name in programs(args.cryptex)]
    print(f"{len(jobs)} programs", flush=True)
    records = []
    with Pool(args.jobs) as pool:
        for record in pool.imap_unordered(convert, jobs, chunksize=4):
            records.append(record)
            if len(records) % 500 == 0:
                print(len(records), flush=True)
    records.sort(key=lambda record: record["path"])
    (args.work / "code.json").write_text(json.dumps(records, indent=1))
    failed = [record for record in records if "failed" in record]
    print(f"{len(records)} programs, {sum(r.get('converted', False) for r in records)} converted, {len(failed)} failed")


def listing(text, top):
    """(path, mode, user, group, link target) of every line of `apfs-tool IMAGE ls -R TOP`."""
    directory = None
    for line in text.splitlines():
        found = re.fullmatch(r"([0-7]{6}) +(\d+) +(\d+) +\d+ \S+ \S+ (.*)", line)
        if found:
            name, _, target = found[4].partition(" -> ") if found[1].startswith("12") else (found[4], "", "")
            yield f"{directory}/{name}", int(found[1], 8), int(found[2]), int(found[3]), target
        elif line.startswith(top.rstrip("/")) and line.rstrip().endswith(":"):
            directory = line.rstrip()[:-1].rstrip("/")


def files(text):
    """{path: size} of every regular file in `apfs-tool IMAGE ls -R /`."""
    found, directory = {}, ""
    for line in text.splitlines():
        item = re.fullmatch(r"10\d{4} +\d+ +\d+ +(\d+) \S+ \S+ (.*)", line)
        if item:
            found[f"{directory}/{item[2]}"] = int(item[1])
        elif line.rstrip().endswith(":") and not re.match(r"\d{6} ", line):
            directory = ("/" + line.rstrip()[:-1].strip("/")).rstrip("/")
    return found


def lost(source, root, changed, prefix=""):
    """Files of Apple's image that the root lacks, or has in another size though nothing here changed them. An unpacker that cannot read
    a file can leave it out, or leave it empty without a word (the further names of a hard link)."""
    return sorted(prefix + name for name, size in source.items() if prefix + name not in changed and root.get(prefix + name) != size)


def cryptex_links(text):
    """{path: link target} for what the cryptex has and the system volume beside it has not, in an `ls -R /` of the finished root. dyld
    asks libignition for the cryptex, which finds it only with a Preboot volume and grafts. Apple's own root already links the frameworks
    of the cryptex this way; the loose libraries of /usr/lib are left to dyld (loginwindow needs libLaunchServicesSupport)."""
    kinds, children, directory = {}, {}, ""
    for line in text.splitlines():
        item = re.fullmatch(r"(\d\d)\d{4} +\d+ +\d+ +\d+ \S+ \S+ (.*)", line)
        if item:
            path = f"{directory}/{item[2].split(' -> ')[0] if item[1] == '12' else item[2]}"
            kinds[path] = item[1]
            children.setdefault(directory, []).append(path)
        elif line.rstrip().endswith(":"):
            directory = ("/" + line.rstrip()[:-1].strip("/")).rstrip("/")
    links, todo = {}, [CRYPTEX]
    while todo:
        for path in children.get(todo.pop(), []):
            name = path[len(CRYPTEX):]
            if name not in kinds:
                links[name] = "../" * (name.count("/") - 1) + "System/Cryptexes/OS" + name
            elif kinds[path] == kinds[name] == "04":
                todo.append(path)
    # a cache for DriverKit in Apple's page size and pointer form would only make its programs fail later
    return {name: target for name, target in sorted(links.items()) if name != "/System/DriverKit" + small.SHARED_CACHE}


def volume_files(args, image):
    return files(subprocess.run([args.apfs_tool, image, "ls", "-R", "/"], capture_output=True, check=True).stdout.decode(errors="surrogateescape"))


def there(args, name):
    return subprocess.run([args.apfs_tool, args.image, "stat", name], capture_output=True, check=False).returncode == 0


def firmlinks(args):
    """Apple's list without what this system volume does not have (/AppleInternal): the kernel stops at the first link that it cannot set.
    /usr/local stays on the root, because drivers read firmware there before Data is mounted."""
    pairs = [line.split("\t") for line in (args.tree / "usr/share/firmlinks").read_text().splitlines()]
    return [(name, path) for name, path in pairs if name != "/usr/local" and there(args, name)]


def protected_own(files):
    """Our bundles among Apple's extensions, with their directories. Metal loads a GPU's bundle only if the Sandbox refuses to write
    there, which it does for this flag. Without it WindowServer finds no Metal device, waits 30 s and ends."""
    place, chosen = "/System/Library/Extensions", set()
    for name in files:
        while name.startswith(place + "/"):
            chosen.add(name)
            name = name.rpartition("/")[0]
    return sorted(chosen)


def own_files(args):
    """Our own files: {path: bytes} for the system volume and for Data. A file of Apple's at the same place stays Apple's."""
    system, data = {}, {}
    files, records = small.own_tree(args.own_tree)
    for name, content in files.items():
        if name.startswith(TEMPLATE):
            data[name[len(TEMPLATE):]] = content
        elif data_seed.on_data(name[1:]):
            if not there(args, TEMPLATE + name[1:]):
                data[name[1:]] = content
        elif not there(args, name):
            system[name] = content
    used = {"/" + name for name in data} | set(system)
    return system, data, [record for record in records if record["path"] in used]


def data(args):
    """Apple's Templates/Data with its owners and modes, the directories services do not make themselves, and our own files."""
    _, own, _ = own_files(args)
    code_of = {record["path"] for record in json.loads((args.work / "code.json").read_text()) if "failed" not in record}
    text = subprocess.run([args.apfs_tool, args.image, "ls", "-R", TEMPLATE.rstrip("/")], capture_output=True, check=True).stdout.decode()
    args.output.mkdir(exist_ok=True)
    with tarfile.open(args.output / "data.tar", "w", format=tarfile.PAX_FORMAT) as tar:
        def add(name, kind, mode, uid, gid, content=None, target=""):
            item = tarfile.TarInfo(name)
            item.type, item.mode, item.uid, item.gid, item.linkname = kind, mode & 0o7777, uid, gid, target
            if content is None:
                tar.addfile(item)
            else:
                item.size = os.fstat(content.fileno()).st_size
                tar.addfile(item, content)
        made = set()
        add("./", tarfile.DIRTYPE, 0o755, 0, 0)
        for name, mode, uid, gid, target in listing(text, TEMPLATE):
            path = name[len(TEMPLATE):]
            if path in own:
                continue
            made.add(path)
            if stat.S_ISDIR(mode):
                add(path, tarfile.DIRTYPE, mode, uid, gid)
            elif stat.S_ISLNK(mode):
                add(path, tarfile.SYMTYPE, mode, uid, gid, target=target)
            elif stat.S_ISREG(mode):
                with ((args.work / "code" if name in code_of else args.tree) / name[1:]).open("rb") as content:
                    add(path, tarfile.REGTYPE, mode, uid, gid, content)
        more = [*args.data_directory, *(path for _, path in firmlinks(args))]
        directories = {**{path.strip("/"): (0o755, 0, 0) for path in more}, **data_seed.DIRECTORIES}
        for path in [*own, *directories]:
            for parent in list(PurePosixPath(path).parents)[:-1]:
                directories.setdefault(str(parent), (0o755, 0, 0))
        for path in sorted(directories.keys() - made):
            add(path, tarfile.DIRTYPE, *directories[path])
        for path, content in sorted(own.items()):
            item = tarfile.TarInfo(path)
            item.size, item.mode = len(content), 0o755 if content[:2] == b"#!" or content[:4] == b"\xcf\xfa\xed\xfe" else 0o644
            tar.addfile(item, io.BytesIO(content))
    print(f"data.tar: {len(made)} of Apple's, {len(own)} of our own")


def launchd_files(args):
    """Our jobs, Apple's jobs with one argument or variable more, and launchd's cache of all of them."""
    jobs = dict(small.own_jobs(args.own_job))
    if args.shell:
        jobs["/System/Library/LaunchDaemons/org.route-a.shell.plist"] = small.shell_job()
    apple = []
    for directory in ("LaunchDaemons", "LaunchAgents"):
        for file in sorted((args.tree / "System/Library" / directory).glob("*.plist")):
            try:
                plistlib.loads(file.read_bytes())
            except (ValueError, ExpatError):
                print(f"{file.name}: not read, launchd's cache decides")
                continue
            apple.append((f"/System/Library/{directory}/{file.name}", file.read_bytes(), ""))
    changed = small.job_arguments(apple, small.job_environment(apple, args.job_environment), args.job_argument)
    cache = plistlib.loads((args.tree / small.SERVICE_CACHE[1:]).read_bytes())
    for path, value in changed.items():
        if path in cache["LaunchDaemons"]:
            cache["LaunchDaemons"][path] = value
    for path in args.without_job:
        if cache["LaunchDaemons"].pop(path, None) is None:
            raise SystemExit(f"--without-job {path}: no such job in the service cache")
    # the state of Apple's own directories: launchd would read all files again when it differs, and ours always does
    cache.update(SystemLibraryTreeState={}, Symlinks={})
    return {**jobs, **{name: plistlib.dumps(value) for name, value in changed.items()},
            small.SERVICE_CACHE: plistlib.dumps(cache, fmt=plistlib.FMT_BINARY)}, set(jobs)


def image(args):
    tool = args.apfs_tool
    system, own_data, own_records = own_files(args)
    every = json.loads((args.work / "code.json").read_text())
    records = [record for record in every if "failed" not in record]
    if bool(args.cryptex) != bool(args.cryptex_image):
        raise SystemExit("--cryptex and --cryptex-image go together")
    shared = json.loads(args.shared_cache_report.read_text())
    plain, ours = launchd_files(args)
    for entry in args.replace:
        name, _, source = entry.partition("=")
        plain[name] = Path(source).read_bytes()
    scripts = {name: (HERE / source).read_bytes() for name, source in small.UFS_ROOT_SCRIPTS.items()}
    links = firmlinks(args)
    empty = data_seed.data_tar({}, {}, {}, TEMPLATE, small.ACCOUNTS, [], [path for _, path in links])
    system["/usr/libexec/route-a/data.seed"] = data_seed.build(tool, args.work / "seed.raw", 64, empty)
    system["/usr/libexec/route-a/firmlinks"] = "".join(f"{name}\t{path}\n" for name, path in links).encode()
    raw = args.output / "root.raw"
    if raw.exists():
        raise SystemExit(f"{raw} is there already")

    def run(*command, **more):
        done = subprocess.run([tool, raw, *command], capture_output=True, check=False, **more)
        if done.returncode:
            raise SystemExit(f"apfs-tool {command[0]} failed: {done.stderr.decode()[-500:]}")
        return done.stdout
    subprocess.run(["cp", "--reflink=auto", args.image, raw], check=True)
    raw.chmod(0o600)
    print("copied", flush=True)
    run("unseal")
    run("volume", "role", "none")       # a system volume has a seal and a snapshot to start from; this one has the owner's signature
    run("grow", str(args.mib << 20))
    print("unsealed", flush=True)
    if args.cryptex:
        run("mkdir", "-p", CRYPTEX)
        run("addall", "-c", args.compression, "-P", "-O", "0:0", args.cryptex, CRYPTEX)
        run("symlink", CRYPTEX + small.SHARED_CACHE, small.SHARED_CACHE)   # dyld looks there first
        for name, target in cryptex_links(run("ls", "-R", "/").decode(errors="surrogateescape")).items():
            run("symlink", name, target)
        print("cryptex written", flush=True)
    missing = [name for name in BOOT_TASKS_LEFT_OUT if there(args, name)]     # one of them is a link
    for name in missing:
        run("rm", name)
    replaced = {*system, *plain, *scripts, *missing}
    records = [record for record in records if record["path"] not in replaced]
    archive = args.work / "root.tar"
    with tarfile.open(archive, "w", format=tarfile.PAX_FORMAT) as tar:
        def add(name, content, mode):
            item = tarfile.TarInfo(name[1:])
            item.size, item.mode = len(content), mode
            tar.addfile(item, io.BytesIO(content))
        for record in records:      # owner, mode, flags and attributes come from the file it replaces (APFS_UNTAR_KEEP)
            add(record["path"], (args.work / "code" / record["path"][1:]).read_bytes(), 0o755)
        for name, content in sorted({**system, **plain, **scripts}.items()):
            add(name, content, 0o755 if content[:2] == b"#!" or content[:4] == b"\xcf\xfa\xed\xfe" else 0o644)
    print("archive", archive.stat().st_size, flush=True)
    run("untar", "-c", args.compression, archive, "/", env={**os.environ, "APFS_UNTAR_KEEP": "1"})
    archive.unlink()
    print("programs written", flush=True)
    for item in shared["files"]:
        name = f"{small.SHARED_CACHE}/{item['file']}"
        run("mkdir", "-p", small.SHARED_CACHE)
        run("add", "-s", "-m", "644", args.shared_cache / item["file"], name)
        run("chown", "0:0", name)
        run("chflags", "restricted", name)
    run("chflags", "restricted", small.SHARED_CACHE)
    for name in protected_own(system):
        run("chflags", "restricted", name)
    run("verify")
    changed = {*replaced, *(record["path"] for record in records)}
    root = volume_files(args, raw)
    gone = lost(volume_files(args, args.image), root, changed)
    if args.cryptex:
        gone += lost(volume_files(args, args.cryptex_image), root, changed, CRYPTEX)
        gone = [name for name in gone if not name.startswith(CRYPTEX + small.SHARED_CACHE + "/")]     # the converted cache stands in
    refused = {record["path"]: record["failed"] for record in every if "failed" in record}
    (args.output / "lost.json").write_text(json.dumps({"lost": gone, "not_converted": refused}, indent=1) + "\n")
    print(f"{len(gone)} files of Apple's are lost, {len(refused)} programs are not converted: lost.json", flush=True)
    if len(gone) != args.expect_lost or len(refused) != args.expect_refused:
        raise SystemExit(f"expected {args.expect_lost} and {args.expect_refused}: look at lost.json before you accept other numbers")
    for name, content in [*system.items(), *plain.items(), *scripts.items()]:
        if run("cat", name) != content:
            raise SystemExit(f"{name} read back from the volume differs")
    for record in records[::max(1, len(records) // 300)]:
        if small.sha(run("cat", record["path"])) != record["sha256"]:
            raise SystemExit(f"{record['path']} read back from the volume differs")
    hashes = sorted({record["cdhash"] for record in (*records, *own_records, *shared["files"])})
    cache = bundle_trustcaches([build_trustcache_v1(hashes, cache_uuid=small.CACHE_UUID)])
    (args.output / "TrustCache.bin").write_bytes(cache)
    report = {"schema": "route-a-tb371fc-full-root-v1", "apple_files": True, "private": True, "programs": len(records),
              "converted": sum(record["converted"] for record in records), "own_jobs": sorted(ours), "own_files": sorted(system),
              "own_data": sorted(own_data), "removed_jobs": args.without_job, "removed_programs": missing, "lost_files": len(gone), "programs_not_converted": len(refused), "trust_cache_entries": len(hashes),
              "shared_cache_images": len(shared["images"]), "bytes": raw.stat().st_size, "guest_executed": False}
    (args.output / "report.json").write_text(json.dumps(report, indent=1) + "\n")
    print(json.dumps({key: value for key, value in report.items() if not isinstance(value, list)}, indent=1))


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("step", choices=("code", "data", "image"))
    path = lambda text: Path(text).resolve()
    parser.add_argument("--tree", type=path, required=True, help="the system volume, unpacked: at least its programs, launchd's files, usr/share/firmlinks and Templates/Data")
    parser.add_argument("--cryptex", type=path, help="the OS cryptex, unpacked, without its System/Library/dyld")
    parser.add_argument("--cryptex-image", type=path, help="the same as an APFS image, to count what the unpacker lost")
    parser.add_argument("--expect-lost", type=int, default=0, help="files of Apple's that are known to be missing; any other number stops the build")
    parser.add_argument("--expect-refused", type=int, default=0, help="programs that Sosetta is known to refuse")
    parser.add_argument("--image", type=path, help="the system volume as an APFS image")
    parser.add_argument("--apfs-tool", type=path)
    parser.add_argument("--sosetta", type=path)
    parser.add_argument("--pacga-kernel", type=path)
    parser.add_argument("--work", type=path, required=True)
    parser.add_argument("--output", type=path, required=True)
    parser.add_argument("--own-tree", type=path)
    parser.add_argument("--shared-cache", type=path)
    parser.add_argument("--shared-cache-report", type=path)
    parser.add_argument("--mib", type=int, default=24 << 10)
    parser.add_argument("--compression", choices=("lzvn", "lzfse", "zlib"), default="lzvn")
    parser.add_argument("--jobs", type=int, default=os.cpu_count())
    parser.add_argument("--shell", action="store_true")
    parser.add_argument("--own-job", action="append", default=[], metavar="NAME=COMMAND")
    parser.add_argument("--job-environment", action="append", default=[], metavar="LABEL:NAME=VALUE")
    parser.add_argument("--job-argument", action="append", default=[], metavar="LABEL:ARGUMENT")
    parser.add_argument("--without-job", action="append", default=[], metavar="PATH", help="leave this plist of Apple's out of launchd's cache")
    parser.add_argument("--replace", action="append", default=[], metavar="PATH=FILE", help="our version of a file that is not a program")
    parser.add_argument("--data-directory", action="append", default=[], metavar="PATH", help="an empty directory on Data")
    args = parser.parse_args()
    for directory in (args.work, args.output):
        if directory.is_relative_to(HERE.parents[1]):
            raise SystemExit("the root contains Apple code; build it outside the repository")
        directory.mkdir(parents=True, exist_ok=True)
        directory.chmod(0o700)
    {"code": code, "data": data, "image": image}[args.step](args)


if __name__ == "__main__":
    main()
