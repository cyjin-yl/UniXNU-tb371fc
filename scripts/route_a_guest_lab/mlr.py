"""Build a launchd root with a private cache of lowered programs."""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile


def file_hash(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").digest()


def stamp(path):
    st = path.stat()
    return path, st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def checksum(key, header, program):
    digest = hashlib.sha256(key + header)
    digest.update(program)
    return digest.digest()


def read_record(path, key):
    try:
        with path.open("rb") as stream:
            expected = stream.read(32)
            header = stream.readline(1024)
            program = stream.read()
    except FileNotFoundError:
        return None
    if not header.endswith(b"\n") or checksum(key, header, program) != expected:
        return None
    cdhash, original = json.loads(header)
    return program, cdhash, original


def write_record(path, key, result):
    # Publish bytes and both hashes together, even with concurrent lab builds.
    program, cdhash, original = result
    header = json.dumps([cdhash, original]).encode() + b"\n"
    stream = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    tmp = Path(stream.name)
    try:
        with stream:
            stream.write(checksum(key, header, program))
            stream.write(header)
            stream.write(program)
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)


def cached_lower(cache, lower, recipe):
    cache.mkdir(mode=0o700, parents=True, exist_ok=True)
    tools = prefix = None

    def run(sosetta, kernel, data, work):
        nonlocal tools, prefix
        # Hash large inputs once per build. Reject changes within a build.
        if tools is None:
            tools = stamp(sosetta), stamp(kernel)
            prefix = b"".join(file_hash(p) for p in (*recipe, sosetta, kernel))
        if tools != (stamp(sosetta), stamp(kernel)):
            raise SystemExit("Sosetta or kernel changed during root build")
        # The translator can receive the entire universal file.
        key = hashlib.sha256(prefix + hashlib.sha256(data).digest()).digest()
        path = cache / key.hex()
        result = read_record(path, key)
        if result is None:
            result = lower(sosetta, kernel, data, work)
            if tools != (stamp(sosetta), stamp(kernel)):
                raise SystemExit("Sosetta or kernel changed during lowering")
            write_record(path, key, result)
        return result

    return run


def main():
    lab = Path(os.environ["LAB"])
    sys.path.insert(0, str(lab / "unixnu/scripts/route_a_tb371fc_hw_loader"))
    import make_launchd_root as root
    import route_a_macos_resign_4k as resign

    if os.environ.get("RCSERVER"):
        root.RAM_ROOT_SCRIPTS["/private/etc/rc.server"] = os.environ["RCSERVER"]
    recipe = Path(__file__), Path(root.__file__), Path(resign.__file__)
    root.lower = cached_lower(lab / "work/lowered/v2", root.lower, recipe)
    root.main()


if __name__ == "__main__":
    main()
