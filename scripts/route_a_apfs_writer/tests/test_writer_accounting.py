#!/usr/bin/env python3
"""Read back fresh APFS images; no guest, existing media, crypto, or key inputs."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import tarfile


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    p = argparse.ArgumentParser()
    for name in ("tool", "baseline", "probe", "out"):
        p.add_argument("--" + name, required=True, type=Path)
    a = p.parse_args()
    tools = {name: getattr(a, name).resolve(strict=True) for name in ("tool", "baseline", "probe")}
    pins = {name: sha(path) for name, path in tools.items()}
    if a.out.exists() or a.out.is_symlink():
        raise ValueError("fixture output must be a fresh directory")
    out = a.out.resolve()
    out.mkdir()
    report = {"schema": "apfs-writer-accounting-readback-v1", "inputs": pins,
              "commands": [], "checks": [], "states": [], "passed": False,
              "guest_executed": False, "existing_media_used": False}

    def check(name, condition, **detail):
        report["checks"].append({"name": name, "passed": bool(condition), **detail})
        if not condition:
            raise AssertionError(name)

    def run(tool, args, *, success=True):
        argv = [str(tools[tool])] + [str(x) for x in args]
        n = len(report["commands"])
        r = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        prefix = f"{n:03d}"
        (out / (prefix + ".stdout")).write_bytes(r.stdout)
        (out / (prefix + ".stderr")).write_bytes(r.stderr)
        report["commands"].append({"argv": argv, "returncode": r.returncode,
                                    "stdout": prefix + ".stdout", "stderr": prefix + ".stderr"})
        if success and r.returncode:
            raise RuntimeError(f"command {n} failed: {r.stderr[-2000:]!r}")
        return r

    def create(path, tool="tool"):
        run(tool, [path, "create", "64m", "-n", "WriterReadback", "-e", "-r", "none",
                   "-O", "0:0", "-m", "0755"])

    def state(path, label, data=None, totals=None, doc="current", snapshot=None, verify=True):
        args = [path, "stats"] + ([snapshot] if snapshot else [])
        s = json.loads(run("probe", args).stdout)
        with path.open("rb") as f:
            f.seek(s["paddr"] * s["block_size"])
            block = f.read(s["block_size"])
        assert block[0x20:0x24] == b"APSB"
        offsets = {"xid": 0x10, "fs_alloc_count": 0x58, "allocated": 0xe0,
                   "freed": 0xe8, "doc_xid": 0x420, "doc_tree": 0x430,
                   "prev_doc_tree": 0x438}
        check(label + ":raw-superblock", all(s[k] == struct.unpack_from("<Q", block, off)[0]
                                            for k, off in offsets.items()))
        s.update(label=label, image=path.name, snapshot=snapshot,
                 superblock_sha256=hashlib.sha256(block).hexdigest())
        report["states"].append(s)
        if data is not None:
            check(label + ":data-count", s["allocated"] >= s["freed"] and
                  s["allocated"] - s["freed"] == data, expected=data,
                  allocated=s["allocated"], freed=s["freed"])
        if totals is not None:
            check(label + ":monotonic-ledger", (s["allocated"], s["freed"]) == tuple(totals),
                  expected=list(totals))
        if doc == "current":
            check(label + ":empty-index-current", s["doc_xid"] == s["xid"] and
                  s["doc_tree"] == s["prev_doc_tree"] == s["doc_flags"] == 0)
        elif doc == "stale":
            check(label + ":unmaintained-index-stale", s["doc_xid"] == 0 and s["xid"] != 0)
        if verify and not snapshot:
            r = run("tool", [path, "verify"], success=False)
            check(label + ":independent-tree-and-extent-walk", r.returncode == 0)
        return s

    try:
        # The old tool's own verifier accepts metadata as user data.  A fresh
        # image reproduces this without opening the historical boot root.
        old = out / "old-empty.raw"
        create(old, "baseline")
        before = sha(old)
        old_s = state(old, "baseline-empty", doc=None, verify=False)
        old_v = run("baseline", [old, "verify"], success=False)
        new_v = run("tool", [old, "verify"], success=False)
        check("baseline-reproduction", old_v.returncode == 0 and new_v.returncode != 0 and
              b"lifetime data counters" in new_v.stderr + new_v.stdout and
              old_s["allocated"] > old_s["freed"] and old_s["doc_xid"] == 0)
        check("baseline-readback-readonly", sha(old) == before)

        image = out / "transactions.raw"
        create(image)
        state(image, "empty", 0, (0, 0))
        run("tool", [image, "mkdir", "/dir"])
        state(image, "metadata-only", 0, (0, 0))
        files = {"a": bytes(range(251)) * 19 + b"a" * 231,
                 "b": bytes(range(249)) * 36 + b"b" * 36,
                 "small": b"r" * 1024}
        assert len(files["a"]) == 5000 and len(files["b"]) == 9000
        for name, data in files.items():
            (out / (name + ".bin")).write_bytes(data)
        run("tool", [image, "add", out / "a.bin", "/dir/a"])
        state(image, "allocate-two", 2, (2, 0))
        run("tool", [image, "ln", "/dir/a", "/hard"])
        state(image, "hardlink-no-allocation", 2, (2, 0))
        run("tool", [image, "add", out / "b.bin", "/b"])
        state(image, "allocate-three", 5, (5, 0))
        run("tool", [image, "snapshot", "create", "first"])
        state(image, "snapshot-live", 5, (5, 0))
        state(image, "snapshot-index", 5, (5, 0), snapshot="first")
        run("tool", [image, "add", out / "small.bin", "/dir/a"])
        state(image, "snapshot-retains-replaced-data", 6, (6, 0))
        check("snapshot-old-content", run("tool", [image, "-S", "first", "cat", "/dir/a"]).stdout == files["a"])
        check("hardlink-new-content", run("tool", [image, "cat", "/hard"]).stdout == files["small"])
        run("tool", [image, "rm", "/dir/a"])
        state(image, "unlink-nonfinal-reference", 6, (6, 0))
        run("tool", [image, "rm", "/hard"])
        state(image, "free-live-last-reference", 5, (6, 1))
        run("tool", [image, "rm", "/b"])
        state(image, "snapshot-retains-deleted-data", 5, (6, 1))
        run("tool", [image, "snapshot", "delete", "first"])
        state(image, "snapshot-last-reference-free", 0, (6, 6))
        run("tool", [image, "rm", "-r", "/dir"])
        state(image, "empty-again", 0, (6, 6))

        # Multiple catalog/extent tree nodes ensure no hard-coded +5 repair.
        bulk = out / "bulk.raw"
        create(bulk)
        payload = out / "payload.tar"
        contents = {f"many/file-{n:03d}": (f"owned-{n:03d}\n".encode() * 43) for n in range(180)}
        contents["many/two-blocks"] = files["a"]
        with tarfile.open(payload, "w", format=tarfile.USTAR_FORMAT) as tar:
            for name, mode in (("./", 0o750), ("many", 0o755)):
                info = tarfile.TarInfo(name)
                info.type, info.mode, info.uid, info.gid = tarfile.DIRTYPE, mode, 123, 45
                info.mtime = 1700000000
                tar.addfile(info)
            for name, data in contents.items():
                info = tarfile.TarInfo(name)
                info.size, info.mode, info.uid, info.gid = len(data), 0o640, 123, 45
                info.mtime = 1700000000
                tar.addfile(info, io.BytesIO(data))
        run("tool", [bulk, "untar", payload, "/"])
        s = state(bulk, "many-tree-nodes", 182, (182, 0))
        metadata = 1 + s["omap_nodes"] + s["fs_nodes"] + s["extref_nodes"] + s["snapmeta_nodes"]
        check("not-a-fixed-metadata-adjustment", s["fs_nodes"] > 1 and
              s["fs_alloc_count"] == 182 + metadata, metadata_blocks=metadata)
        root_stat = run("tool", [bulk, "stat", "/"]).stdout
        check("tar-root-metadata-preserved", b"Mode: 040750  Uid: 123  Gid: 45" in root_stat)
        for name in ("many/file-000", "many/file-090", "many/file-179", "many/two-blocks"):
            check("tar-roundtrip:" + name, run("tool", [bulk, "cat", "/" + name]).stdout == contents[name])
        run("tool", [bulk, "rm", "-r", "/many"])
        state(bulk, "bulk-released", 0, (182, 182))

        # Exercise existing document-ID fields and unknown index states, not
        # merely an image containing only writer-created inodes.
        docs = out / "document-ids.raw"
        create(docs)
        run("probe", [docs, "doc-add-after-flush"])
        state(docs, "existing-document-id", 0, doc="stale")
        run("tool", [docs, "mkdir", "/metadata-change"])
        state(docs, "do-not-recertify-existing-document-id", 0, doc="stale")
        run("probe", [docs, "doc-remove"])
        state(docs, "index-empty-after-removal", 0)
        before = sha(docs)
        check("preserve-unknown-index-state", json.loads(run("probe", [docs, "unknown-index"]).stdout)
              == {"preserved_unknown_index_states": 5})
        check("unknown-state-check-not-committed", sha(docs) == before)
        check("reject-unparseable-inode", json.loads(run("probe", [docs, "malformed-inode"]).stdout)
              == {"rejected_malformed_inode_before_commit": True})
        state(docs, "old-checkpoint-after-rejected-commit", 0)
        report["passed"] = True
    except Exception as exc:
        report["error"] = str(exc)
    finally:
        report["inputs_unchanged"] = all(sha(path) == pins[name] for name, path in tools.items())
        report["passed"] &= report["inputs_unchanged"]
        report["check_count"] = len(report["checks"])
        (out / "result.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({k: report.get(k) for k in ("passed", "check_count", "error", "inputs_unchanged")}))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
