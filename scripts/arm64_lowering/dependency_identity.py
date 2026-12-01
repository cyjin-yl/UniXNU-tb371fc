"""Content identities shared by Route A standalone and whole-root recovery.

The package inventory is the bounded implementation qualified by the standalone
batch entry point. Keep system-package symlinks and wheel external libraries in
both recovery contracts rather than relying on distribution version labels.
"""
from __future__ import annotations

import errno
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import sys

MAX_PACKAGE_ENTRIES = 20_000
MAX_PACKAGE_BYTES = 512 * 1024 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def file_identity(path):
    with path.open("rb") as handle:
        before = os.fstat(handle.fileno())
        sha = hashlib.sha256()
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            sha.update(block)
        after = os.fstat(handle.fileno())
    require((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
            == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns),
            f"input changed while hashing: {path}")
    return dict(bytes=after.st_size, sha256=sha.hexdigest())



def package_identity(name):
    """Bind the imported package even when a system install has no RECORD."""
    module = importlib.import_module(name)
    dist = importlib.metadata.distribution(name)
    links = {}

    def resolve(path):
        path = Path(path).absolute()
        target = os.readlink(path) if path.is_symlink() else None
        try:
            resolved = path.resolve(strict=True)
        except RuntimeError as error:
            raise ValueError(f"cyclic package symlink: {path}") from error
        except OSError as error:
            if error.errno == errno.ELOOP:
                raise ValueError(f"cyclic package symlink: {path}") from error
            raise
        if target is not None:
            require(path.is_symlink() and os.readlink(path) == target,
                    f"package symlink changed while resolving: {path}")
            links[str(path)] = dict(target=target, resolved=str(resolved))
        return resolved

    entry = resolve(module.__file__)
    roots = sorted({resolve(path) for path in module.__path__})
    require(bool(roots) and all(path.is_dir() for path in roots), f"invalid package roots: {name}")

    def relevant(path):
        return path.suffix in (".py", ".dll", ".dylib") or ".so" in path.name

    paths, seen, visited = {entry}, 0, set()
    pending = [(root, frozenset()) for root in roots]
    while pending:
        folder, ancestors = pending.pop()
        stat = folder.stat()
        identity = (stat.st_dev, stat.st_ino)
        require(identity not in ancestors, f"cyclic package directory: {folder}")
        if identity in visited:
            continue  # Multiple aliases bind their links but scan one target.
        visited.add(identity)
        with os.scandir(folder) as entries:
            for child in entries:
                if child.name == "__pycache__" and child.is_dir(follow_symlinks=False):
                    continue
                seen += 1
                require(seen <= MAX_PACKAGE_ENTRIES, f"package inventory exceeds entry budget: {name}")
                path = resolve(child.path)
                if path.is_dir():
                    pending.append((path, ancestors | {identity}))
                elif relevant(Path(child.name)):
                    paths.add(path)
    # Wheels can keep runtime libraries beside their import root (numpy.libs).
    # Preserve that inventory in addition to the files actually being imported.
    inventory = dist.files
    if inventory is not None:
        require(len(inventory) <= MAX_PACKAGE_ENTRIES, f"distribution inventory exceeds entry budget: {name}")
        paths.update(resolve(dist.locate_file(path)) for path in inventory
                     if relevant(Path(path)))
    require(bool(paths) and len(paths) <= MAX_PACKAGE_ENTRIES, f"empty or oversized package identity: {name}")
    files, total = {}, 0
    for path in sorted(paths):
        require(path.is_file(), f"package dependency is not a regular file: {path}")
        total += path.stat().st_size
        require(total <= MAX_PACKAGE_BYTES, f"package identity exceeds byte budget: {name}")
        files[str(path)] = file_identity(path)
    return dict(version=dist.version, imported_version=getattr(module, "__version__", None),
                imported_file=str(entry), package_roots=[str(path) for path in roots],
                symlinks=links,
                inventory_source="distribution-and-imported-roots" if inventory is not None else "imported-roots",
                files_sha256=digest(canonical(files)), file_count=len(files), file_bytes=total)



def python_identity():
    """Bind the interpreter bytes, including rebuilds with the same version."""
    return dict(version=sys.version, executable=file_identity(Path(sys.executable)))
