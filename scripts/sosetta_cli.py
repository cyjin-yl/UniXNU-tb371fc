"""Client for the standalone pure-Rust Sosetta CLI (https://github.com/cyjin-yl/sosetta).

Every harness and the standalone batch call the Rust binary from the pinned
``cyjin-yl/sosetta`` checkout (see ``upstream/sources.lock.json``). Set
``SOSETTA_ROOT`` to that checkout (or place it alongside this repository at
``../sosetta``), and optionally ``SOSETTA_BIN`` to override the built binary
path (defaults to ``$SOSETTA_ROOT/target/release/sosetta``).

A result that depends on the binary binds it with :func:`binding`: the bytes of
the binary, the pinned upstream commit from ``upstream/sources.lock.json``, and
the digest of every file its build reads, recorded side by side. Nothing here
proves the binary was built from those sources; a stale build is caught only
where its output disagrees with them, for example a target catalog whose digest
differs from the one compiled in.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCES_LOCK = ROOT / "upstream/sources.lock.json"
SOSETTA_REPO_URL = "https://github.com/cyjin-yl/sosetta"
BUILD = (
    "cargo build --release -p sosetta-cli "
    "(in https://github.com/cyjin-yl/sosetta; set SOSETTA_ROOT)"
)
# Fields `sosetta translate` adds for its own files and trust option; the
# translation report itself ends before them.
COMMAND_FIELDS = ("input_name", "output_name", "universal_slice",
                  "owner_trust_bundle_installed", "owner_trust_entry_ready")


class SosettaError(ValueError):
    """The binary is missing, refused its arguments or produced malformed output."""


class TranslationError(SosettaError):
    """The translator refused the input; the message is its own diagnostic."""


def pinned_source() -> dict:
    """Return the pinned ``sosetta`` entry from ``upstream/sources.lock.json``."""
    lock = json.loads(SOURCES_LOCK.read_text(encoding="utf-8"))
    for entry in lock.get("sources", ()):
        if entry.get("name") == "sosetta":
            commit = entry.get("commit", "")
            repo = entry.get("repository", "")
            if not re.fullmatch(r"[0-9a-f]{40}", commit):
                raise SosettaError(f"invalid pinned sosetta commit in {SOURCES_LOCK.relative_to(ROOT)}: {commit!r}")
            if not repo.startswith("https://"):
                raise SosettaError(f"invalid pinned sosetta repository in {SOURCES_LOCK.relative_to(ROOT)}: {repo!r}")
            return dict(entry)
    raise SosettaError(f"no `sosetta` entry found in {SOURCES_LOCK.relative_to(ROOT)}")


def sosetta_root(*, require_exists: bool = True) -> Path:
    """Resolve the standalone ``cyjin-yl/sosetta`` checkout directory.

    Resolution order:
    1. ``SOSETTA_ROOT`` environment variable.
    2. Sibling checkout ``../sosetta`` next to this repository (when present).
    """
    env_root = os.environ.get("SOSETTA_ROOT")
    if env_root:
        candidate = Path(env_root).expanduser().resolve()
    else:
        candidate = (ROOT.parent / "sosetta").resolve()
    if require_exists and not (candidate / "Cargo.toml").is_file():
        pin = pinned_source()
        raise SosettaError(
            f"standalone Sosetta checkout not found at {candidate}; "
            f"clone {pin['repository']} @ {pin['commit']} (see upstream/sources.lock.json) "
            f"and set SOSETTA_ROOT"
        )
    if require_exists and not (candidate / "crates/sosetta-core/Cargo.toml").is_file():
        raise SosettaError(f"SOSETTA_ROOT={candidate} does not contain crates/sosetta-core/Cargo.toml")
    return candidate


def default_binary() -> Path:
    return sosetta_root(require_exists=False) / "target/release/sosetta"


def catalog_path() -> Path:
    """Return the single-source-of-truth target catalog inside ``SOSETTA_ROOT``."""
    path = sosetta_root() / "configs/sosetta-targets.json"
    if not path.is_file():
        raise SosettaError(f"Sosetta target catalog missing at {path}")
    return path


def include_dir() -> Path:
    """Return the single-source-of-truth ``sosetta-rt`` C header directory inside ``SOSETTA_ROOT``."""
    path = sosetta_root() / "crates/sosetta-rt/include"
    if not (path / "sosetta_rt_ffi.h").is_file():
        raise SosettaError(f"sosetta-rt public headers missing at {path}")
    return path


def inspect_macho_object(name: str, data: bytes) -> dict:
    """Audit a plain-arm64 Mach-O relocatable object via ``sosetta build-macho-rt --inspect-object``."""
    with tempfile.TemporaryDirectory(prefix="sosetta-inspect-obj-") as directory:
        obj = Path(directory) / Path(name).name
        obj.write_bytes(data)
        return json.loads(run("build-macho-rt", "--inspect-object", obj, "--name", name))


def binary() -> Path:
    env_bin = os.environ.get("SOSETTA_BIN")
    path = Path(env_bin).expanduser() if env_bin else (sosetta_root() / "target/release/sosetta")
    if not path.is_file() or not os.access(path, os.X_OK):
        raise SosettaError(f"Rust Sosetta CLI not found at {path}; run `{BUILD}` or set SOSETTA_BIN")
    return path


def run(*args, stdin: str | None = None, error=SosettaError, timeout: int = 3600) -> str:
    done = subprocess.run([str(binary()), *map(str, args)], input=stdin, capture_output=True,
                          text=True, timeout=timeout)
    if done.returncode:
        message = done.stderr.strip().removeprefix("sosetta: ")
        raise error(message or f"sosetta {args[0]} exited with status {done.returncode}")
    return done.stdout


def aot_cache_path(cdhash: str, *, target: str = "sm8250-kryo585") -> Path:
    """Resolve the signed-image lookup key. A path alone never authorizes execution."""
    if not re.fullmatch(r"[0-9A-Fa-f]{40}", cdhash):
        raise SosettaError("expected a 20-byte hexadecimal cdhash")
    relative = run("aot-cache-key", "--target", target, "--cdhash", cdhash.lower(), "--raw-path").strip()
    key = Path(relative).stem
    if not re.fullmatch(r"[0-9a-f]{64}", key) or relative != f"{key[:2]}/{key[2:4]}/{key}.aot":
        raise SosettaError("invalid Sosetta AOT cache path")
    return Path("/var/db/sosetta") / relative


def sha256(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def sources() -> list[Path]:
    """Every file the binary's build reads, plus this client and lockfile, in a stable order."""
    sroot = sosetta_root()
    found = [SOURCES_LOCK, Path(__file__).resolve()]
    for directory, folders, files in os.walk(sroot):
        folders[:] = sorted(name for name in folders if name not in ("target", ".git"))
        found.extend(Path(directory) / name for name in sorted(files))
    return sorted(found)


def _source_key(path: Path, sroot: Path) -> str:
    resolved = path.resolve()
    if resolved.is_relative_to(ROOT):
        return resolved.relative_to(ROOT).as_posix()
    if resolved.is_relative_to(sroot):
        return "sosetta/" + resolved.relative_to(sroot).as_posix()
    raise SosettaError(f"unexpected Sosetta source path outside repository and SOSETTA_ROOT: {path}")


def binding() -> dict:
    sroot = sosetta_root()
    pin = pinned_source()
    raw = binary().read_bytes()
    return dict(
        binary=dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest()),
        pinned_source=dict(repository=pin["repository"], commit=pin["commit"]),
        sources_sha256={_source_key(path, sroot): sha256(path) for path in sources()},
    )


@dataclass(frozen=True)
class Target:
    name: str
    summary: dict       # exactly as `sosetta targets` prints it
    record: dict        # the catalog entry the binary validated


def targets() -> dict:
    return json.loads(run("targets"))


def load(name: str) -> Target:
    """A target the binary accepts, with the catalog record its summary digest names."""
    summaries = targets()
    if name not in summaries:
        raise SosettaError(f"unknown Sosetta target {name!r}; known: {', '.join(sorted(summaries))}")
    catalog = catalog_path()
    record = json.loads(catalog.read_text(encoding="utf-8"))["targets"].get(name)
    digest = hashlib.sha256(json.dumps(record, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    if digest != summaries[name]["sha256"]:
        raise SosettaError(f"{catalog} differs from the catalog built into {binary()}; "
                           f"run `{BUILD}`")
    return Target(name, summaries[name], record)


def _words(values) -> tuple[int, ...]:
    return tuple(int(value, 16) for value in values)


def classify(words, *, target: str) -> dict[int, dict]:
    """The whole-ISA verdict of each word: status, name, feature and requires."""
    words = sorted(set(words))
    if not words:
        return {}
    output = run("classify", "--target", target, stdin="".join(f"{word:#010x}\n" for word in words))
    rows = [json.loads(line) for line in output.splitlines()]
    if [row.get("word") for row in rows] != [f"{word:#010x}" for word in words]:
        raise SosettaError("sosetta classify returned rows that do not match its input words")
    return {word: row for word, row in zip(words, rows)}


def lower(words, *, target: str, site_va: int, pool_va: int, pool_bytes: int) -> list[dict]:
    """One row per word: ``reject`` (a reason), or ``lowering`` (None without a rule) and,
    for an island, ``island`` placed for a site at ``site_va`` in an empty pool, and
    ``shared`` when the word has a shared-helper form. Words are integers."""
    words = list(words)
    if not words:
        return []
    output = run("lower", "--target", target, "--site-va", hex(site_va), "--pool-va", hex(pool_va),
                 "--pool-bytes", pool_bytes, stdin="".join(f"{word:#010x}\n" for word in words))
    rows = [json.loads(line) for line in output.splitlines()]
    if [row.get("word") for row in rows] != [f"{word:#010x}" for word in words]:
        raise SosettaError("sosetta lower returned rows that do not match its input words")
    for word, row in zip(words, rows):
        row["word"] = word
        if row.get("lowering"):
            row["lowering"]["words"] = _words(row["lowering"]["words"])
        if "island" in row:
            island = row["island"]
            row["island"] = dict(island_va=int(island["island_va"], 16), site_word=int(island["site_word"], 16),
                                 words=_words(island["words"]))
        if "shared" in row:
            shared = row["shared"]
            row["shared"] = dict(helper_va=int(shared["helper_va"], 16), helper_words=_words(shared["helper_words"]),
                                 trampoline_va=int(shared["trampoline_va"], 16),
                                 site_word=int(shared["site_word"], 16),
                                 trampoline_words=_words(shared["trampoline_words"]))
    return rows


def translate(data: bytes, *, target: str, retained: str = "report", share_helpers: bool = False,
              strip_cms_to_adhoc: bool = False, pacga_policy: str = "reject", pacga_kernel=None,
              platform_identifier: int | None = None, hardened_runtime: bool | None = None) -> tuple[bytes, dict]:
    """``sosetta translate --plain-pointer-abi`` on ``data``: the image and its translation report.

    The report omits the fields the command adds for its own input, output and
    trust-cache files (:data:`COMMAND_FIELDS`); callers add their own.
    """
    with tempfile.TemporaryDirectory(prefix="sosetta-translate-") as directory:
        folder = Path(directory)
        source, output, report = folder / "input", folder / "output", folder / "report.json"
        source.write_bytes(data)
        options = ["--share-helpers"] * share_helpers + ["--strip-cms-to-adhoc"] * strip_cms_to_adhoc
        options += ["--pacga-policy", pacga_policy]
        if pacga_kernel is not None:
            options += ["--pacga-kernel", Path(pacga_kernel)]
        if platform_identifier is not None:
            options += ["--platform-identifier", platform_identifier]
        if hardened_runtime is not None:
            options.append("--hardened-runtime" if hardened_runtime else "--no-hardened-runtime")
        run("translate", "--target", target, "--plain-pointer-abi", "--retained", retained, *options,
            "--input", source, "--output", output, "--report", report, error=TranslationError)
        image, recorded = output.read_bytes(), json.loads(report.read_text(encoding="utf-8"))
    missing = [name for name in COMMAND_FIELDS if name not in recorded]
    if missing:
        raise SosettaError(f"sosetta translate report lacks {missing}")
    for name in COMMAND_FIELDS:
        del recorded[name]
    return image, recorded
