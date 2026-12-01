"""Local restart checkpoints for the whole-root Route A rewriter.

A checkpoint avoids repeating CFG analysis after an interrupted batch. It is
local build state, not an authenticated proof supplied by an untrusted party.
Current inputs, conversion rules, decoder identities, signing options and trust
inputs must still agree. Reuse independently rechecks both code signatures.
Every new batch rediscovers its owners and repeats cross-owner admission.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile

from .dependency_identity import package_identity, python_identity

SCHEMA = "route-a-userland-tree-checkpoint-v1"
DIRECTORY = ".route-a-checkpoints"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(value):
    return tuple(getattr(value, field) for field in (
        "st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid",
        "st_size", "st_mtime_ns", "st_ctime_ns"))


def read_stable(path):
    """Read one regular file without following a final-component symlink."""
    path = Path(path)
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode), f"not a regular checkpoint/input file: {path}")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        require(identity(os.fstat(stream.fileno())) == identity(before),
                f"file changed while opening: {path}")
        raw = stream.read()
        require(identity(os.fstat(stream.fileno())) == identity(before),
                f"file changed while reading: {path}")
    require(identity(path.lstat()) == identity(before) and len(raw) == before.st_size,
            f"file changed while reading: {path}")
    return raw, before


def relative_path(value):
    require(isinstance(value, str) and value.startswith("/") and
            value != "/" and "//" not in value,
            "invalid checkpoint image path")
    parts = value[1:].split("/")
    require(all(part not in ("", ".", "..") for part in parts),
            "checkpoint image path escapes its root")
    require(parts[0] != DIRECTORY, "input collides with checkpoint directory")
    return Path(*parts)


def rooted(root, value):
    path = Path(root) / relative_path(value)
    require(path.resolve().is_relative_to(Path(root).resolve()),
            "checkpoint image path escapes its root")
    # Reject even an internal symlink: checkpoints describe actual regular files.
    current = Path(root)
    for part in relative_path(value).parts:
        current = current / part
        require(not current.is_symlink(), f"symlink in checkpoint/input path: {current}")
    return path


def source_snapshot(root, paths):
    require(paths and paths == sorted(set(paths)), "invalid checkpoint hard-link group")
    raw, status = read_stable(rooted(root, paths[0]))
    for name in paths:
        require(identity(rooted(root, name).lstat()) == identity(status),
                "hard-link group changed during image reading")
    source = dict(paths=paths, bytes=len(raw), sha256=digest(raw),
                  uid=status.st_uid, gid=status.st_gid, mode=f"{status.st_mode & 0o7777:o}")
    return raw, source


def make_binding(*, trust_inputs, platform_identifier, hardened_runtime,
                 pacga_policy, pacga_kernel):
    from .proof import rules_manifest

    scripts = Path(__file__).resolve().parents[1]
    rules = rules_manifest(pacga_policy=pacga_policy, pacga_kernel=pacga_kernel)
    # The shared-cache manifest does not include the standalone parser/signer or
    # this driver. Bind all production Python sources in their two packages too.
    standalone = {}
    for name in ("arm64_lowering", "route_a_zeta"):
        for path in sorted((scripts / name).rglob("*.py")):
            require(not path.is_symlink(), "symlinked conversion rule")
            standalone[str(path.relative_to(scripts))] = digest(read_stable(path)[0])
    return dict(schema=SCHEMA, rules=rules, standalone_sources=standalone,
                python=python_identity(),
                packages={name: package_identity(name) for name in ("capstone", "numpy")},
                trust_inputs=trust_inputs,
                signing_policy=dict(platform_identifier=platform_identifier,
                                    hardened_runtime=hardened_runtime))


def atomic_bytes(path, raw):
    """Publish a complete new file; never adopt or replace an existing file."""
    path = Path(path)
    descriptor, name = tempfile.mkstemp(prefix=".route-a-pending-", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, path, follow_symlinks=False)
        parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    finally:
        temporary.unlink()


def atomic_json(path, value):
    atomic_bytes(path, canonical(value) + b"\n")


def entry_name(paths):
    return digest(canonical(paths)) + ".json"


def validate_resume(root, binding):
    if root is None:
        return None
    root = Path(root)
    require(root.is_dir() and not root.is_symlink(), "resume output is not a real directory")
    directory = root / DIRECTORY
    require(directory.is_dir() and not directory.is_symlink(), "resume checkpoints are missing or symlinked")
    manifest = json.loads(read_stable(directory / "manifest.json")[0])
    require(manifest == dict(schema=SCHEMA, binding=binding),
            "resume rules, decoder, signing policy, runtime or trust inputs differ")
    return root.resolve()


def start(output, binding):
    directory = Path(output) / DIRECTORY
    directory.mkdir(mode=0o700)
    atomic_json(directory / "manifest.json", dict(schema=SCHEMA, binding=binding))


def save(output, binding, paths, source, image):
    payload = dict(schema=SCHEMA, binding_sha256=digest(canonical(binding)),
                   source=source, image=image)
    record = dict(payload=payload, sha256=digest(canonical(payload)))
    atomic_json(Path(output) / DIRECTORY / entry_name(paths), record)


def restore(previous, binding, paths, source, original, rewriter, entries):
    if previous is None:
        return None
    checkpoint = Path(previous) / DIRECTORY / entry_name(paths)
    if not checkpoint.exists() and not checkpoint.is_symlink():
        return None
    record = json.loads(read_stable(checkpoint)[0])
    require(type(record) is dict and set(record) == {"payload", "sha256"},
            "invalid image checkpoint envelope")
    payload = record["payload"]
    require(record["sha256"] == digest(canonical(payload)), "image checkpoint checksum differs")
    require(type(payload) is dict and set(payload) == {"schema", "binding_sha256", "source", "image"}
            and payload["schema"] == SCHEMA
            and payload["binding_sha256"] == digest(canonical(binding)),
            "image checkpoint binding differs")
    # A newly changed source is fresh work, not a reason to reuse an old result.
    if payload["source"] != source:
        return None
    image = dict(payload["image"])
    require(image["paths"] == paths and image["output"] == paths[0],
            "image checkpoint paths differ")
    require(image["input_sha256"] == source["sha256"] and
            all(image[key] == source[key] for key in ("uid", "gid", "mode")),
            "image checkpoint input metadata differs")
    require(image["pacga_policy"] == binding["rules"]["pacga_policy"] and
            image["pacga_runtime"] == binding["rules"]["pacga_runtime"],
            "image checkpoint PACGA runtime differs")
    require(image["os_boot_verified"] is False and image["target_isa_audited"] is False
            and image["hardware_tested"] is False,
            "checkpoint overstates its execution scope")
    original_image = rewriter.parse_macho(original)
    original_signature = rewriter.verify_code_pages(original, original_image.code_signature)
    require(original_signature["cdhash"] == image["original_cdhash"],
            "checkpoint original CodeDirectory differs")
    data, _ = read_stable(rooted(previous, image["output"]))
    require(len(data) == len(original) and digest(data) == image["output_sha256"],
            "checkpoint output bytes differ")
    output_image = rewriter.parse_macho(data)
    require(output_image.subtype_raw == 0 and not output_image.blockers and
            output_image.file_type == original_image.file_type,
            "checkpoint output architecture or geometry differs")
    signature = rewriter.verify_code_pages(data, output_image.code_signature)
    require(signature["cdhash"] == image["cdhash"], "checkpoint output CodeDirectory differs")
    attributes = entries.get(bytes.fromhex(original_signature["cdhash"]))
    require(attributes is not None, "checkpoint original image is absent from current trust inputs")
    expected = dict(cdhash=image["cdhash"], hash_type=attributes[0], flags=attributes[1],
                    constraint_category=attributes[2], copied_from_original=True)
    require(image["trust_cache_entry"] == expected, "checkpoint trust attributes differ")
    image["checkpoint_reused"] = True
    return data, image
