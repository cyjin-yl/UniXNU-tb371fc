#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Build the owned RAM disk root and trust cache for the hardware loader.

The root is one unsealed APFS volume holding /dev, /tmp and, at /sbin/launchd,
the project's own static init (scripts/route_a_userspace_init). It contains no
Apple file. It is a few MiB so that the packed file still ends below the panel.

The trust cache has one module with one entry, the init's own CDHash. XNU loads
the first module as the static trust cache, so this file takes the place of
Apple's; no Apple executable would be trusted by it.

--init puts another owned program in the init's place, as one relocation-free
Mach-O object (drivers/a650-pm4/guest/build.sh makes one).
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import uuid

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent), str(HERE.parent / "route_a_userspace_init")]
from build_static_macho import PLATFORMS, build  # noqa: E402
from route_a_macos_resign_4k import build_trustcache_v1, bundle_trustcaches  # noqa: E402
from verify_static_macho import verify  # noqa: E402

SOURCE = HERE.parent / "route_a_userspace_init/route_a_init.S"
IDENTIFIER = "org.route-a.owner.init.macos27"
VOLUME = "RouteATestRoot"
# Fixed, so that the same init gives the same trust cache.
CACHE_UUID = uuid.UUID("5c2f4f0e-2b8c-5a34-9b9c-7a0d3f3f27a3")


def root_tar(program):
    """Root-owned /dev (devfs mount point), /sbin, /tmp and the init."""
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, mode in (("./", 0o755), ("dev", 0o755), ("sbin", 0o755), ("tmp", 0o1777)):
            item = tarfile.TarInfo(name)
            item.type, item.mode = tarfile.DIRTYPE, mode
            tar.addfile(item)
        item = tarfile.TarInfo("sbin/launchd")
        item.size, item.mode = len(program), 0o755
        tar.addfile(item, io.BytesIO(program))
    return stream.getvalue()


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--apfs-tool", type=Path, required=True,
                        help="patched writer, see scripts/route_a_apfs_writer/README.md")
    parser.add_argument("--clang", default="clang", help="a clang that can assemble arm64-apple targets")
    parser.add_argument("--init", type=Path, help="Mach-O object to use in place of the project's init")
    parser.add_argument("--mib", type=int, default=3)
    parser.add_argument("--output", type=Path, required=True, help="new directory")
    args = parser.parse_args()
    args.output.mkdir(parents=True)
    out = args.output
    run = lambda *argv: subprocess.run([str(a) for a in argv], check=True, capture_output=True).stdout
    if args.init:
        (out / "init.o").write_bytes(args.init.read_bytes())
    else:
        run(args.clang, "--target=arm64-apple-macos27.3", "-mcpu=generic", "-c", SOURCE, "-o", out / "init.o")
    program, artifact = build((out / "init.o").read_bytes(), IDENTIFIER, "macos27.3")
    checked = verify(program, PLATFORMS["macos27.3"], IDENTIFIER)
    (out / "launchd").write_bytes(program)
    (out / "root.tar").write_bytes(root_tar(program))
    image, tool = out / "root.raw", args.apfs_tool.resolve(strict=True)
    run(tool, image, "create", f"{args.mib}m", "-n", VOLUME)
    run(tool, image, "untar", out / "root.tar", "/")
    run(tool, image, "verify")
    if run(tool, image, "cat", "/sbin/launchd") != program:
        raise SystemExit("the init read back from the volume differs")
    cache = bundle_trustcaches([build_trustcache_v1([checked["cdhash"]], cache_uuid=CACHE_UUID)])
    (out / "TrustCache.bin").write_bytes(cache)
    sha = lambda data: hashlib.sha256(data).hexdigest()
    report = {"schema": "route-a-tb371fc-hw-loader-root-v1", "apple_files": False,
              "init": {**artifact, "sha256": sha(program), "bytes": len(program),
                       "build_version": list(PLATFORMS["macos27.3"])},
              "root": {"filesystem": "APFS, unsealed, one volume", "bytes": image.stat().st_size,
                       "sha256": sha(image.read_bytes()), "writer_sha256": sha(tool.read_bytes())},
              "trust_cache": {"sha256": sha(cache), "bytes": len(cache), "modules": struct.unpack_from("<I", cache)[0],
                              "entries": 1, "slot": "static, in place of Apple's"},
              "guest_executed": False}
    (out / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
