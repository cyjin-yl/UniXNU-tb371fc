#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""The first contents of macOS's Data volume: an APFS image made with apfs-tool, packed for data_disk.cpp.

On macOS /private, /Library, /Users and others are firmlinks: directories of the read-only system volume that lead to the writable Data
volume. Everything the root builder has for such a path must therefore be on Data too.
"""
import io
import struct
import subprocess
import tarfile
from pathlib import PurePosixPath

MAGIC, BLOCK = b"TBDATA01", 4096
# Apple's list is /usr/share/firmlinks. /usr/local stays on the root: drivers read firmware there before Data is mounted.
FIRMLINKS = ("Applications", "Library", "System/Library/AssetsV2", "System/Library/Caches", "Users", "Volumes", "cores", "private")
# What an installed Mac has there and services do not make themselves: mode, user, group.
DIRECTORIES = {
    "Applications": (0o775, 0, 80), "Library": (0o755, 0, 0), "Library/Caches": (0o1777, 0, 0), "Library/Preferences": (0o755, 0, 0),
    "Library/Application Support": (0o755, 0, 80), "Library/Keychains": (0o755, 0, 0), "Library/Caches/ColorSync": (0o755, 0, 0),
    "Library/ColorSync/Profiles": (0o755, 0, 0), "Library/Logs": (0o755, 0, 0), "System/Library/AssetsV2": (0o755, 0, 0),
    "System/Library/Caches": (0o755, 0, 0), "Users": (0o755, 0, 80), "Users/Shared": (0o1777, 0, 0), "Volumes": (0o755, 0, 0),
    "cores": (0o755, 0, 80), "private": (0o755, 0, 0), "private/etc": (0o755, 0, 0), "private/tmp": (0o1777, 0, 0),
    "private/var": (0o755, 0, 0), "private/var/tmp": (0o1777, 0, 0), "private/var/empty": (0o555, 0, 3), "private/var/root": (0o750, 0, 0),
    "private/var/root/Library/Preferences": (0o755, 0, 0), "private/var/run": (0o775, 0, 1), "private/var/db": (0o755, 0, 0),
    "private/var/db/CoreDuet/Knowledge": (0o755, 0, 0), "private/var/db/diagnostics": (0o750, 0, 80), "private/var/db/uuidtext": (0o755, 0, 0),
    "private/var/db/dslocal": (0o700, 0, 0), "private/var/db/launchd.db": (0o755, 0, 0), "private/var/db/mds/system": (0o755, 0, 0), "private/var/db/mds/messages": (0o755, 0, 0),
    "private/var/db/caches/opendirectory": (0o755, 0, 0), "private/var/boot": (0o755, 0, 0), "private/var/folders": (0o755, 0, 0),
    "private/var/install": (0o755, 0, 0), "private/var/log/asl": (0o755, 0, 0), "private/var/ma": (0o755, 0, 0),
    "private/var/protected": (0o755, 0, 0), "private/var/protected/trustd": (0o755, 282, 282), "private/var/spool": (0o755, 0, 0), "private/var/vm": (0o755, 0, 0),
}
HOME = ("Desktop", "Documents", "Downloads", "Library/Application Support", "Library/Caches", "Library/Preferences")
USER = (501, 20)


def on_data(path):
    return any(PurePosixPath(path).is_relative_to(link) for link in FIRMLINKS)


def data_tar(files, links, plain, template, accounts, homes, more=()):
    """`files` (programs), `links` and `plain` are the root's, by absolute path; `homes`: (user, group, path below /var);
    `more`: other directories, root's own."""
    directories, entries = {**dict.fromkeys(more, (0o755, 0, 0)), **DIRECTORIES}, {}
    for name, target in links.items():
        if on_data(name[1:]):
            entries[name[1:]] = ("link", target)
    for kind, mode, group in (("file", 0o755, files), ("file", 0o644, plain)):
        for name, data in group.items():
            path = name.removeprefix(template) if name.startswith(template) else name[1:]
            if on_data(path):
                entries[path] = (kind, 0o600 if path.startswith(accounts) else mode, data)
    for user, group, path in homes:
        directories[f"private/var/{path}"] = (0o700, user, group)
    for name in {PurePosixPath(path).parts[1] for path in entries if path.startswith("Users/")} - {"Shared"}:
        directories[f"Users/{name}"] = (0o700, *USER)
        directories.update({f"Users/{name}/{part}": (0o700, *USER) for part in HOME})
    owner = lambda path: USER if path.startswith("Users/") and not path.startswith("Users/Shared") else (0, 0)
    for path in [*entries, *directories]:
        for parent in list(PurePosixPath(path).parents)[:-1]:
            directories.setdefault(str(parent), (0o755, *owner(str(parent))))
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.PAX_FORMAT) as tar:
        def add(name, kind, mode, uid, gid, data=b"", target=""):
            item = tarfile.TarInfo(name)
            item.type, item.mode, item.uid, item.gid, item.size, item.linkname = kind, mode, uid, gid, len(data), target
            tar.addfile(item, io.BytesIO(data))
        add("./", tarfile.DIRTYPE, 0o755, 0, 0)
        for path in sorted(directories):
            add(path, tarfile.DIRTYPE, *directories[path])
        for path, entry in sorted(entries.items()):
            if entry[0] == "link":
                add(path, tarfile.SYMTYPE, 0o755, *owner(path), target=entry[1])
            else:
                add(path, tarfile.REGTYPE, entry[1], *owner(path), data=entry[2])
    return stream.getvalue()


def pack(image):
    """The blocks of the image that are not zero."""
    numbers, blocks, count, zero = [], [], 0, bytes(BLOCK)
    while data := image.read(BLOCK):
        if len(data) != BLOCK:
            raise ValueError("the image is not a multiple of 4 KiB")
        if data != zero:
            numbers.append(count)
            blocks.append(data)
        count += 1
    head = MAGIC + struct.pack(f"<2I{len(numbers)}I", count, len(numbers), *numbers)
    return head + bytes(-len(head) % BLOCK) + b"".join(blocks)


def build(tool, image, mib, archive):
    tar = image.with_suffix(".tar")
    tar.write_bytes(archive)
    for command in (("create", f"{mib}m", "-n", "Data", "-r", "data", "-i"), ("untar", tar, "/"), ("verify",)):
        done = subprocess.run([tool, image, *command], capture_output=True, check=False)
        if done.returncode:
            raise SystemExit(f"apfs-tool {command[0]} failed for Data: {done.stderr.decode()}")
    with image.open("rb") as raw:
        return pack(raw)


def firmlinks():
    return "".join(f"/{path}\t{path}\n" for path in FIRMLINKS).encode()
