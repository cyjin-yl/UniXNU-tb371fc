#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Make an owner key, and sign a RAM root for rootdev=md0 (UniXNU VerifiedRoot format 1).

    sign_root.py key --private owner.pem --public owner.vrkey
    sign_root.py sign --private owner.pem --image root.raw --volume-uuid UUID --generation 1 --output root.vroot

The manifest names the image size, the volume UUID, a generation and the SHA-256
of every 4 KiB block. The private key belongs to the owner of the machine: keep
it out of the repository. It is not an Apple key and gives no Apple seal.
"""
import argparse
import hashlib
from pathlib import Path
import struct
import subprocess
import uuid

BLOCK, HEADER_BYTES, SIGNATURE_BYTES, KEY_BYTES = 4096, 160, 384, 395
KEY_MAGIC, MAGIC = b"VROOTKEY", b"VROOT01\0"


def openssl(*arguments, data=None):
    return subprocess.run(["openssl", *arguments], input=data, check=True, capture_output=True).stdout


def public_key(private):
    text = openssl("rsa", "-in", str(private), "-noout", "-modulus").decode().strip()
    modulus = bytes.fromhex(text.removeprefix("Modulus="))
    if len(modulus) != 384 or not modulus[0] & 0x80:
        raise SystemExit("the owner key must be RSA-3072")
    return KEY_MAGIC + modulus + b"\x01\x00\x01"


def header(image, volume, generation, key):
    """The 160 signed bytes and the block hashes they cover."""
    if not image or len(image) % BLOCK or generation < 1 or len(key) != KEY_BYTES:
        raise SystemExit("the image must be whole 4 KiB blocks and the generation at least 1")
    hashes = b"".join(hashlib.sha256(image[at:at + BLOCK]).digest() for at in range(0, len(image), BLOCK))
    digest = lambda data: hashlib.sha256(data).digest()
    signed = struct.pack("<8s4I2Q16s32s32s32sQ", MAGIC, 1, HEADER_BYTES, BLOCK, 0, len(image), len(image) // BLOCK,
                         volume.bytes, digest(image), digest(hashes), digest(key), generation)
    assert len(signed) == HEADER_BYTES
    return signed, hashes


def sign(image, volume, generation, private):
    signed, hashes = header(image, volume, generation, public_key(private))
    signature = openssl("dgst", "-sha256", "-sign", str(private), data=signed)  # PKCS#1 v1.5
    assert len(signature) == SIGNATURE_BYTES
    return signed + signature + hashes


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    make = commands.add_parser("key")
    make.add_argument("--public", type=Path, required=True, help="395-byte public key, an input of the kernel build")
    signer = commands.add_parser("sign")
    signer.add_argument("--image", type=Path, required=True)
    signer.add_argument("--volume-uuid", type=uuid.UUID, required=True)
    signer.add_argument("--generation", type=int, default=1)
    signer.add_argument("--output", type=Path, required=True)
    for command in (make, signer):
        command.add_argument("--private", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "key":
        if args.private.exists() or args.public.exists():
            raise SystemExit("refusing to overwrite a key")
        args.private.touch(mode=0o600)
        openssl("genrsa", "-out", str(args.private), "3072")
        args.public.write_bytes(public_key(args.private))
    else:
        args.output.write_bytes(sign(args.image.read_bytes(), args.volume_uuid, args.generation, args.private))


if __name__ == "__main__":
    main()
