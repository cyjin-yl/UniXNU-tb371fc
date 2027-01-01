# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Install a private NativeMetal seed pack and track ownership outside the guest tree."""
import hashlib
from pathlib import Path
import struct
import subprocess
import sys
import tempfile


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def check_entry(path):
    # NativeMetal 232a723 air_cache.cpp. The upstream packer checks magic,
    # size and duplicate keys, but accepts blobs for other chips.
    if path.is_symlink() or not path.is_file() or not 128 <= path.stat().st_size <= 64 << 20:
        raise SystemExit(f"Invalid AIR entry: {path}")
    with path.open("rb") as stream:
        header = stream.read(128)
        magic, version, abi, chip, size = struct.unpack_from("<4s4I", header)
        if (magic, version, abi, chip) != (b"NMAC", 11, 5, 0x06050002):
            raise SystemExit(f"Expected an A650 NMAC v11 ABI 5 entry: {path}")
        checksum = hashlib.sha256(header[:96])
        for chunk in iter(lambda: stream.read(65536), b""):
            checksum.update(chunk)
        if size == 0 or size != stream.tell() - 128 or checksum.digest() != header[96:]:
            raise SystemExit(f"Damaged AIR entry: {path}")


def install(packer, out, pack, stage):
    stamp = out / "air-cache.sha256"
    if pack.parent.is_symlink() or pack.is_symlink() or stamp.is_symlink():
        raise SystemExit("Unexpected symlink in AIR cache output")
    if pack.exists():
        if not pack.is_file() or not stamp.is_file() or stamp.read_text().strip() != digest(pack):
            raise SystemExit(f"Preserving unmanaged AIR pack: {pack}. Move it aside or use a fresh OUT.")
    if not stage:
        pack.unlink(missing_ok=True)
        stamp.unlink(missing_ok=True)
        return
    source = Path(stage)
    if not source.is_dir():
        raise SystemExit(f"Missing AIR_CACHE_DIR: {source}")
    for path in source.rglob("*.nmir3"):
        check_entry(path)
    # The packer writes temporary files. Keep even partial output outside tree/.
    with tempfile.TemporaryDirectory(dir=out) as work:
        candidate = Path(work) / pack.name
        subprocess.run([sys.executable, str(packer), "--stage-dir", stage, "--out", str(candidate)], check=True)
        receipt = Path(work) / stamp.name
        receipt.write_text(digest(candidate) + "\n")
        pack.parent.mkdir(parents=True, exist_ok=True)
        candidate.replace(pack)
        receipt.replace(stamp)


if __name__ == "__main__":
    install(Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4])
