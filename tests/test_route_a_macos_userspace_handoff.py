"""Host preflight and authored GDB transcript checks for macOS userspace handoff.

Exercises offline Mach-O / CodeDirectory / TrustCache auditing and the strict
fail-closed GDB observer covering `_vfs_mountroot` -> `_load_init_program` ->
`_exec_mach_imgact` -> `_load_machfile` -> `_load_dylinker` ->
`_vm_shared_region_enter` -> `_thread_bootstrap_return` / `_unix_syscall` /
`_sleh_synchronous` / `_panic`.

These tests do not execute a real guest kernel, claim AMFI acceptance, or
claim Apple macOS userspace boot.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import time
import unittest
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import probe_route_a_qemu_entry as entry
import route_a_fileset_image as image
import route_a_macos_userspace_handoff as handoff
from test_route_a_fileset_collection import BASE, entry as member_entry, write_header


def _build_code_directory(payload, *, ident="com.apple.xpc.launchd", hash_type=2,
                          version=0x20400, platform=1, page_size=4096,
                          corrupt_page=None, team_id=None):
    page_log2 = page_size.bit_length() - 1
    assert (1 << page_log2) == page_size
    limit = len(payload)
    n_slots = (limit + page_size - 1) // page_size
    if hash_type == 1:
        hasher, hash_size = hashlib.sha1, 20
    elif hash_type == 2:
        hasher, hash_size = hashlib.sha256, 32
    else:
        raise ValueError("test helper only builds SHA-1 or SHA-256")

    ident_bytes = ident.encode("utf-8") + b"\x00"
    team_bytes = (team_id.encode("utf-8") + b"\x00") if team_id else b""
    header_size = 88
    ident_off = header_size
    team_off = (ident_off + len(ident_bytes)) if team_bytes else 0
    hash_off = ident_off + len(ident_bytes) + len(team_bytes)

    hashes = bytearray()
    for page in range(n_slots):
        chunk = payload[page * page_size:min((page + 1) * page_size, limit)]
        digest = bytearray(hasher(chunk).digest()[:hash_size])
        if corrupt_page == page:
            digest[0] ^= 0xFF
        hashes.extend(digest)

    total_len = hash_off + len(hashes)
    hdr = struct.pack(
        ">9I4B4I4Q",
        handoff.CSMAGIC_CODEDIRECTORY,
        total_len,
        version,
        0x2,  # CS_ADHOC
        hash_off,
        ident_off,
        0,  # nSpecialSlots
        n_slots,
        limit,
        hash_size,
        hash_type,
        platform,
        page_log2,
        0,  # spare2
        0,  # scatterOffset
        team_off,
        0,  # spare3
        0,  # codeLimit64
        0,  # execSegBase
        limit,  # execSegLimit
        1,  # execSegFlags
    )
    return hdr + ident_bytes + team_bytes + bytes(hashes)


def _build_superblob(entries):
    count = len(entries)
    index_end = 12 + count * 8
    offsets = []
    pos = index_end
    for _slot, blob in entries:
        offsets.append(pos)
        pos += len(blob)
    header = struct.pack(">3I", handoff.CSMAGIC_EMBEDDED_SIGNATURE, pos, count)
    index = b"".join(struct.pack(">2I", slot, off) for (slot, _), off in zip(entries, offsets))
    return header + index + b"".join(blob for _, blob in entries)


def _build_test_macho(*, cpusubtype=0, filetype=handoff.MH_EXECUTE, dynamic=True,
                      dylinker_path="/usr/lib/dyld", platform=1, include_alt_sha256=False,
                      corrupt_sig_page=None, team_id=None):
    """Build a minimal valid 64-bit Mach-O executable or dylinker with CodeDirectory."""
    text_size = 0x8000
    cmds = bytearray()

    # __PAGEZERO for executables
    if filetype == handoff.MH_EXECUTE:
        cmds.extend(struct.pack("<II16s4Q4I", handoff.LC_SEGMENT_64, 72, b"__PAGEZERO",
                                0, 0x100000000, 0, 0, 0, 0, 0, 0))
    # __TEXT
    cmds.extend(struct.pack("<II16s4Q4I", handoff.LC_SEGMENT_64, 72, b"__TEXT",
                            0x100000000, text_size, 0, text_size, 5, 5, 0, 0))

    if filetype == handoff.MH_DYLINKER:
        raw_id = dylinker_path.encode("utf-8") + b"\x00"
        csize = (12 + len(raw_id) + 7) & ~7
        cmds.extend(struct.pack("<3I", handoff.LC_ID_DYLINKER, csize, 12) + raw_id.ljust(csize - 12, b"\x00"))
    elif dynamic:
        raw_dl = dylinker_path.encode("utf-8") + b"\x00"
        csize = (12 + len(raw_dl) + 7) & ~7
        cmds.extend(struct.pack("<3I", handoff.LC_LOAD_DYLINKER, csize, 12) + raw_dl.ljust(csize - 12, b"\x00"))
        cmds.extend(struct.pack("<2I2Q", handoff.LC_MAIN, 24, 0x4000, 0))
    else:
        regs = [0] * 33
        regs[32] = 0x100004000
        cmds.extend(struct.pack("<4I33Q2I", handoff.LC_UNIXTHREAD, 288,
                                handoff.ARM_THREAD_STATE64, handoff.ARM_THREAD_STATE64_COUNT,
                                *regs, 0, 0))

    cmds.extend(struct.pack("<6I", handoff.LC_BUILD_VERSION, 24, platform, 27 << 16, 27 << 16, 0))

    # Placeholder __LINKEDIT & LC_CODE_SIGNATURE (patched once signature length is known)
    linkedit_pos = len(cmds)
    cmds.extend(struct.pack("<II16s4Q4I", handoff.LC_SEGMENT_64, 72, b"__LINKEDIT",
                            0x100000000 + text_size, 0x4000, text_size, 0, 1, 1, 0, 0))
    sig_cmd_pos = len(cmds)
    cmds.extend(struct.pack("<4I", handoff.LC_CODE_SIGNATURE, 16, text_size, 0))

    ncmds = 5 + (1 if filetype == handoff.MH_EXECUTE else 0) + (1 if (filetype == handoff.MH_EXECUTE and dynamic) else 0)

    def assemble_with_siglen(siglen):
        patched = bytearray(cmds)
        struct.pack_into("<Q", patched, linkedit_pos + 48, siglen)
        struct.pack_into("<2I", patched, sig_cmd_pos + 8, text_size, siglen)
        hdr = struct.pack("<8I", handoff.MH_MAGIC_64, handoff.CPU_TYPE_ARM64,
                          cpusubtype, filetype, ncmds, len(patched), 0x200001, 0)
        body = bytearray(text_size)
        body[:len(hdr)] = hdr
        body[len(hdr):len(hdr) + len(patched)] = patched
        # Place a valid NOP at entry offset 0x4000
        struct.pack_into("<I", body, 0x4000, 0xD503201F)
        return bytes(body)

    # First pass computes signature size (constant because payload length is fixed text_size).
    probe_body = assemble_with_siglen(0)
    if include_alt_sha256:
        cd_sha1 = _build_code_directory(probe_body, hash_type=1, platform=platform, team_id=team_id)
        cd_sha256 = _build_code_directory(probe_body, hash_type=2, platform=platform,
                                          corrupt_page=corrupt_sig_page, team_id=team_id)
        probe_blob = _build_superblob([(0, cd_sha1), (0x1000, cd_sha256)])
    else:
        cd_sha256 = _build_code_directory(probe_body, hash_type=2, platform=platform,
                                          corrupt_page=corrupt_sig_page, team_id=team_id)
        probe_blob = _build_superblob([(0, cd_sha256)])

    final_body = assemble_with_siglen(len(probe_blob))
    if include_alt_sha256:
        cd_sha1 = _build_code_directory(final_body, hash_type=1, platform=platform, team_id=team_id)
        cd_sha256 = _build_code_directory(final_body, hash_type=2, platform=platform,
                                          corrupt_page=corrupt_sig_page, team_id=team_id)
        final_blob = _build_superblob([(0, cd_sha1), (0x1000, cd_sha256)])
    else:
        cd_sha256 = _build_code_directory(final_body, hash_type=2, platform=platform,
                                          corrupt_page=corrupt_sig_page, team_id=team_id)
        final_blob = _build_superblob([(0, cd_sha256)])
    assert len(final_blob) == len(probe_blob)
    return final_body + final_blob


def _build_trustcache_module(cdhashes, *, version=1, unsorted=False):
    items = list(cdhashes) if unsorted else sorted(cdhashes)
    raw = bytearray(struct.pack("<I16sI", version, uuid.uuid4().bytes, len(items)))
    for h in items:
        assert len(h) == 20
        if version == 0:
            raw.extend(h)
        elif version == 1:
            raw.extend(h + struct.pack("<BB", 2, 0))
        elif version == 2:
            raw.extend(h + struct.pack("<BBBB", 2, 0, 1, 0))
    return bytes(raw)


def _build_collection():
    """Build a synthetic MH_FILESET with com.apple.kernel __TEXT_EXEC and __DATA."""
    data = bytearray(0x6000)

    def _seg(name, off, size, prot, section=None):
        raw = struct.pack("<II16s4Q4I", 0x19, 152 if section else 72, name,
                          BASE + off, size, off, size, prot, prot, int(bool(section)), 0)
        if section:
            flags = 0x80000400 if section == b"__text" else 0
            raw += struct.pack("<16s16s2Q8I", section, name, BASE + off, size,
                               off, 3, 0, 0, flags, 0, 0, 0)
        return raw

    # Fill __TEXT_EXEC (0x2000..0x4000) with NOPs
    for off in range(0x2000, 0x4000, 4):
        struct.pack_into("<I", data, off, 0xD503201F)

    kernel_cmds = [
        _seg(b"__TEXT", 0x1000, 0x1000, 1),
        _seg(b"__TEXT_EXEC", 0x2000, 0x2000, 5, b"__text"),
        _seg(b"__DATA", 0x4000, 0x2000, 3, b"__data"),
    ]
    write_header(data, 0x1000, 0x2, kernel_cmds)

    root_cmds = [
        _seg(b"__PRELINK_TEXT", 0x0000, 0x2000, 1),
        _seg(b"__TEXT_EXEC", 0x2000, 0x2000, 5),
        _seg(b"__DATA", 0x4000, 0x2000, 3),
        member_entry("com.apple.kernel", 0x1000),
    ]
    write_header(data, 0x0000, 0xC, root_cmds)

    symbols = {
        "_vfs_mountroot": BASE + 0x2100,
        "_load_init_program": BASE + 0x2200,
        "_exec_mach_imgact": BASE + 0x2300,
        "_load_machfile": BASE + 0x2400,
        "_load_dylinker": BASE + 0x2500,
        "_vm_shared_region_enter": BASE + 0x2600,
        "_thread_bootstrap_return": BASE + 0x2700,
        "_unix_syscall": BASE + 0x2800,
        "_sleh_synchronous": BASE + 0x2900,
        "_panic": BASE + 0x2A00,
    }
    records = [
        {"name": name, "value": addr, "n_type": 0x0F, "n_sect": 1}
        for name, addr in symbols.items()
    ]
    raw = bytes(data)
    root = image.header(raw)
    native = image.member(raw, root, handoff.NATIVE)
    return raw, root, native, records, symbols


def _make_saved_state64(*, flavor=handoff.ARM_SAVED_STATE64_FLAVOR, count=72,
                        x0=0x11, x1=0x22, x2=0x33, x3=0x44, x16=20,
                        pc=0x100004010, sp=0x16FDFF000, cpsr=0x0,
                        far=0, esr=0x56000080):
    buf = bytearray(handoff.ARM_SAVED_STATE64_BYTES)
    struct.pack_into("<2I", buf, 0, flavor, count)
    x = [0] * 29
    x[0], x[1], x[2], x[3], x[16] = x0, x1, x2, x3, x16
    struct.pack_into("<29Q", buf, 0x008, *x)
    struct.pack_into("<4Q", buf, 0x0F0, 0x16FDFF080, 0x100004004, sp, pc)
    struct.pack_into("<2I2Q", buf, 0x110, cpsr, 0, far, esr)
    return bytes(buf)


class _MockRemote:
    def __init__(self, memory=None):
        self.regs = {name: 0 for name in handoff.REGISTERS}
        self.regs["sp"] = BASE + 0x5800
        self.regs["cpsr"] = 0x05  # EL1h while in kernel
        for idx in range(19, 30):
            self.regs[f"x{idx}"] = 0x1000 + idx
        self.memory = dict(memory or {})
        self.breakpoints = set()
        self.deadline = time.monotonic() + 30.0

    def request(self, cmd):
        if cmd.startswith(("Z0,", "Z1,")):
            addr = int(cmd.split(",")[1], 16)
            self.breakpoints.add(addr)
            return "OK"
        if cmd.startswith(("z0,", "z1,")):
            addr = int(cmd.split(",")[1], 16)
            self.breakpoints.discard(addr)
            return "OK"
        if cmd == "s":
            return "T05"
        if cmd.startswith("p"):
            reg_num = int(cmd[1:], 16)
            for name, (num, size) in handoff.REGISTERS.items():
                if num == reg_num:
                    return self.regs[name].to_bytes(size, "little").hex()
            raise AssertionError("unexpected register read: " + cmd)
        raise AssertionError("unexpected gdb request: " + cmd)

    def read_memory(self, _remote, address, size, _window):
        for base, blob in self.memory.items():
            if base <= address and address + size <= base + len(blob):
                off = address - base
                return blob[off:off + size]
        raise entry.EntryError("unmapped mock guest memory read at " + hex(address))


class MacOSUserspaceHandoffTests(unittest.TestCase):
    def test_audit_dynamic_macos_launchd_and_trustcache(self):
        raw = _build_test_macho(dynamic=True, platform=1, include_alt_sha256=True, team_id="APPLE00001")
        report = handoff.audit_macho_binary(raw, expected_role="launchd")
        self.assertTrue(report["ordinary_arm64"])
        self.assertEqual(report["classification"], "dynamic_macos_launchd_candidate")
        self.assertEqual(report["dylinker_path"], "/usr/lib/dyld")
        self.assertEqual(report["lc_main"]["entryoff"], "0x4000")
        self.assertEqual(report["code_signature"]["code_directory_count"], 2)
        # Must prefer SHA-256 alternate CD over SHA-1 slot 0.
        self.assertEqual(report["code_signature"]["chosen"]["hash_type"], handoff.CS_HASHTYPE_SHA256)
        self.assertEqual(report["code_signature"]["chosen"]["team_id"], "APPLE00001")
        self.assertFalse(report["amfi_trust_verified"])
        self.assertFalse(report["apple_userspace_verified"])

        cdhash_bytes = bytes.fromhex(report["code_signature"]["chosen"]["cdhash"])
        other = hashlib.sha256(b"other").digest()[:20]
        mod0 = _build_trustcache_module([other], version=1)
        mod1 = _build_trustcache_module([other, cdhash_bytes], version=2)
        first = 16
        second = (first + len(mod0) + 15) & ~15
        container = struct.pack("<3I", 2, first, second).ljust(first, b"\x00") + mod0
        container = container.ljust(second, b"\x00") + mod1

        found = handoff.verify_cdhash_in_trust_cache(container, cdhash_bytes.hex())
        self.assertTrue(found["found"])
        self.assertTrue(found["container"])
        self.assertEqual(found["module_count"], 2)
        self.assertEqual(found["matches"][0]["module_index"], 1)
        self.assertEqual(found["matches"][0]["module_version"], 2)
        self.assertFalse(found["amfi_runtime_verified"])

        miss = handoff.verify_cdhash_in_trust_cache(container, ("aa" * 20))
        self.assertFalse(miss["found"])

    def test_audit_rejects_arm64e_bad_page_hash_and_unsorted_trustcache(self):
        arm64e = _build_test_macho(cpusubtype=handoff.CPU_SUBTYPE_ARM64E, dynamic=True)
        with self.assertRaisesRegex(ValueError, "ordinary ARM64 subtype 0"):
            handoff.audit_macho_binary(arm64e, expected_role="launchd", require_ordinary=True)
        # Diagnostic flag allows inspection while keeping ordinary_arm64=False.
        diag = handoff.audit_macho_binary(arm64e, expected_role="launchd", require_ordinary=False)
        self.assertFalse(diag["ordinary_arm64"])

        bad_sig = _build_test_macho(dynamic=True, corrupt_sig_page=1)
        with self.assertRaisesRegex(ValueError, "page 1 hash mismatch"):
            handoff.audit_macho_binary(bad_sig, expected_role="launchd")

        dyld = _build_test_macho(filetype=handoff.MH_DYLINKER, dylinker_path="/usr/lib/dyld")
        dyld_rep = handoff.audit_macho_binary(dyld, expected_role="dyld")
        self.assertEqual(dyld_rep["classification"], "dylinker")
        with self.assertRaisesRegex(ValueError, "MH_EXECUTE"):
            handoff.audit_macho_binary(dyld, expected_role="launchd")

        h_hi = b"\xff" * 20
        h_lo = b"\x01" * 20
        unsorted_tc = _build_trustcache_module([h_hi, h_lo], version=1, unsorted=True)
        with self.assertRaisesRegex(ValueError, "not strictly sorted"):
            handoff.parse_trust_cache_container(unsorted_tc)

    def test_static_owner_init_never_classified_as_apple_dynamic_launchd(self):
        static_raw = _build_test_macho(dynamic=False, platform=2)
        rep = handoff.audit_macho_binary(static_raw, expected_role="launchd")
        self.assertEqual(rep["classification"], "static_unixthread_executable")
        self.assertEqual(rep["unixthread_pc"], "0x100004000")
        self.assertIsNone(rep["dylinker_path"])

    def test_observer_dynamic_apple_handoff_to_first_el0_syscall(self):
        raw, root, native, records, syms = _build_collection()
        contract = handoff.UserspaceHandoffContract(raw, root, native, records, require_dylinker=True)
        saved_ptr = BASE + 0x4800
        saved_blob = _make_saved_state64(x16=20, pc=0x100004010, sp=0x16FDFF000, cpsr=0x0)
        remote = _MockRemote(memory={saved_ptr: saved_blob})
        record = {}
        obs = handoff.UserspaceHandoffObserver(contract, None, record, read=remote.read_memory)
        obs.install(remote)

        def call_and_return(fn_name, ret_pc, ret_val=0):
            remote.regs["x30"] = ret_pc
            self.assertTrue(obs.consume(remote, syms[fn_name]))
            remote.regs["x0"] = ret_val
            self.assertTrue(obs.consume(remote, ret_pc))

        call_and_return("_vfs_mountroot", BASE + 0x3100, 0)
        remote.regs["x0"] = BASE + 0x4100  # proc_t
        remote.regs["x30"] = BASE + 0x3200
        self.assertTrue(obs.consume(remote, syms["_load_init_program"]))

        remote.regs["x0"] = BASE + 0x4200  # imgp
        remote.regs["x30"] = BASE + 0x3300
        self.assertTrue(obs.consume(remote, syms["_exec_mach_imgact"]))

        remote.regs["x30"] = BASE + 0x3400
        self.assertTrue(obs.consume(remote, syms["_load_machfile"]))
        call_and_return("_load_dylinker", BASE + 0x3500, 0)
        remote.regs["x0"] = 0
        self.assertTrue(obs.consume(remote, BASE + 0x3400))  # _load_machfile.return
        remote.regs["x0"] = 0
        self.assertTrue(obs.consume(remote, BASE + 0x3300))  # _exec_mach_imgact.return

        call_and_return("_vm_shared_region_enter", BASE + 0x3600, 0)
        self.assertTrue(obs.consume(remote, syms["_thread_bootstrap_return"]))
        remote.regs["x0"] = saved_ptr
        self.assertTrue(obs.consume(remote, syms["_unix_syscall"]))

        obs.cleanup(remote)
        self.assertTrue(record["vfs_mountroot_succeeded"])
        self.assertTrue(record["dynamic_dylinker_loaded"])
        self.assertTrue(record["dynamic_dylinker_handoff_observed"])
        self.assertFalse(record["static_init_handoff_observed"])
        self.assertTrue(record["vm_shared_region_succeeded"])
        self.assertTrue(record["thread_bootstrap_return_observed"])
        self.assertTrue(record["first_el0_syscall_observed"])
        self.assertEqual(record["first_el0_syscall"]["x16"], 20)
        self.assertTrue(record["breakpoints_removed"])
        # Strict honesty: even after first syscall, full OS boot stays False.
        self.assertFalse(record["os_boot_verified"])
        self.assertFalse(record["apple_userspace_verified"])
        self.assertFalse(record["physical_device_boot_verified"])

    def test_observer_fails_closed_on_mountroot_error_frame_mismatch_and_panic(self):
        raw, root, native, records, syms = _build_collection()

        # 1. _vfs_mountroot returns ENOENT (2)
        c1 = handoff.UserspaceHandoffContract(raw, root, native, records, require_dylinker=True)
        r1 = _MockRemote()
        rec1 = {}
        o1 = handoff.UserspaceHandoffObserver(c1, None, rec1, read=r1.read_memory)
        o1.install(r1)
        r1.regs["x30"] = BASE + 0x3100
        o1.consume(r1, syms["_vfs_mountroot"])
        r1.regs["x0"] = 2  # ENOENT
        with self.assertRaisesRegex(entry.EntryError, "ENOENT"):
            o1.consume(r1, BASE + 0x3100)
        self.assertFalse(rec1["vfs_mountroot_succeeded"])

        # 2. Frame mismatch across _vfs_mountroot return
        r2 = _MockRemote()
        rec2 = {}
        o2 = handoff.UserspaceHandoffObserver(c1, None, rec2, read=r2.read_memory)
        o2.install(r2)
        r2.regs["x30"] = BASE + 0x3100
        o2.consume(r2, syms["_vfs_mountroot"])
        r2.regs["x19"] ^= 0xDEAD  # Corrupt callee-saved register
        r2.regs["x0"] = 0
        with self.assertRaisesRegex(entry.EntryError, "callee-saved frame"):
            o2.consume(r2, BASE + 0x3100)

        # 3. _panic captures bounded panic string and fails closed
        panic_ptr = BASE + 0x4A00
        r3 = _MockRemote(memory={panic_ptr: b"AMFI: code signature invalid\x00".ljust(128, b"\x00")})
        rec3 = {}
        o3 = handoff.UserspaceHandoffObserver(c1, None, rec3, read=r3.read_memory)
        o3.install(r3)
        r3.regs["x0"] = panic_ptr
        with self.assertRaisesRegex(entry.EntryError, "AMFI: code signature invalid"):
            o3.consume(r3, syms["_panic"])
        self.assertTrue(rec3["panic_observed"])
        self.assertEqual(rec3["panic_preview"], "AMFI: code signature invalid")

    def test_observer_captures_el0_synchronous_exception_and_rejects_el1_syscall(self):
        raw, root, native, records, syms = _build_collection()
        contract = handoff.UserspaceHandoffContract(raw, root, native, records, require_dylinker=False)
        el0_fault_ptr = BASE + 0x4800
        el1_state_ptr = BASE + 0x4C00
        # EC=0x1C (FPAC) from EL0t
        el0_fault = _make_saved_state64(pc=0x100004088, cpsr=0x0, far=0x0, esr=(0x1C << 26) | 0x1)
        el1_state = _make_saved_state64(pc=BASE + 0x2000, cpsr=0x5)  # EL1h
        remote = _MockRemote(memory={el0_fault_ptr: el0_fault, el1_state_ptr: el1_state})
        rec = {}
        obs = handoff.UserspaceHandoffObserver(contract, None, rec, read=remote.read_memory)
        obs.install(remote)

        # Static owner init completes without _load_dylinker when require_dylinker=False.
        for fn, ret in (("_vfs_mountroot", BASE + 0x3100), ("_load_init_program", BASE + 0x3200),
                        ("_exec_mach_imgact", BASE + 0x3300)):
            remote.regs["x30"] = ret
            obs.consume(remote, syms[fn])
            remote.regs["x0"] = 0
            if fn != "_load_init_program":
                obs.consume(remote, ret)
        self.assertTrue(rec["static_init_handoff_observed"])
        self.assertFalse(rec["dynamic_dylinker_handoff_observed"])

        # Observe EL0 FPAC exception
        remote.regs["x0"] = el0_fault_ptr
        remote.regs["x1"] = (0x1C << 26) | 0x1
        remote.regs["x2"] = 0x0
        obs.consume(remote, syms["_sleh_synchronous"])
        self.assertTrue(rec["first_el0_exception_observed"])
        self.assertEqual(rec["first_el0_exception"]["ec_name"], "FPAC")

        # Reject EL1h CPSR at _unix_syscall
        remote.regs["x0"] = el1_state_ptr
        with self.assertRaisesRegex(entry.EntryError, "not EL0t"):
            obs.consume(remote, syms["_unix_syscall"])

    def test_observer_live_xnu_dict_readback_el1_skip_and_z1_hardware_bp(self):
        raw, root, native, records, syms = _build_collection()
        contract = handoff.UserspaceHandoffContract(raw, root, native, records, require_dylinker=False)
        stack_el1_ptr = 0xFFFFFFF320BCD000
        stack_el0_ptr = 0xFFFFFFF320BCD4F0
        el1_state = _make_saved_state64(cpsr=0x05, pc=BASE + 0x2200)
        el0_state = _make_saved_state64(cpsr=0x0, x16=5, pc=0x100EBB02C)
        remote = _MockRemote(memory={stack_el1_ptr: el1_state, stack_el0_ptr: el0_state})

        def dict_read(rem, address, size, window):
            self.assertEqual(window, (address, address + size))
            blob = rem.read_memory(rem, address, size, window)
            return {"status": "complete", "address": hex(address), "bytes_read": size, "data_hex": blob.hex()}

        rec = {}
        obs = handoff.UserspaceHandoffObserver(
            contract, (BASE, BASE + 0x10000), rec, read=dict_read, breakpoint_kind="Z1"
        )
        obs.install(remote)

        # Early EL1 synchronous exception before root mount must be skipped and re-armed.
        remote.regs["x0"] = stack_el1_ptr
        remote.regs["x1"] = (0x25 << 26) | 0x4F
        remote.regs["x2"] = 0x1000
        self.assertTrue(obs.consume(remote, syms["_sleh_synchronous"]))
        self.assertEqual(rec["el1_synchronous_skipped"], 1)
        self.assertFalse(rec["first_el0_exception_observed"])
        self.assertIn(syms["_sleh_synchronous"], obs.watches)
        self.assertIn(syms["_sleh_synchronous"], remote.breakpoints)

        # Real XNU 12377.121.6 ordering: _vfs_mountroot -> _thread_bootstrap_return ->
        # _load_init_program -> _exec_mach_imgact -> _load_machfile -> _unix_syscall.
        remote.regs["x30"] = BASE + 0x3100
        obs.consume(remote, syms["_vfs_mountroot"])
        remote.regs["x0"] = 0
        obs.consume(remote, BASE + 0x3100)

        self.assertTrue(obs.consume(remote, syms["_thread_bootstrap_return"]))
        self.assertTrue(rec["thread_bootstrap_return_observed"])

        remote.regs["x30"] = BASE + 0x3200
        obs.consume(remote, syms["_load_init_program"])
        remote.regs["x30"] = BASE + 0x3300
        obs.consume(remote, syms["_exec_mach_imgact"])
        remote.regs["x30"] = BASE + 0x3400
        obs.consume(remote, syms["_load_machfile"])
        remote.regs["x0"] = 0
        obs.consume(remote, BASE + 0x3400)
        remote.regs["x0"] = 0
        obs.consume(remote, BASE + 0x3300)

        # Stack-resident arm_saved_state64 outside kernel window via bounded_memory_read dict.
        remote.regs["x0"] = stack_el0_ptr
        self.assertTrue(obs.consume(remote, syms["_unix_syscall"]))
        self.assertTrue(rec["first_el0_syscall_observed"])
        self.assertEqual(rec["first_el0_syscall"]["x16"], 5)
        self.assertEqual(rec["first_el0_syscall"]["pc"], "0x100ebb02c")
        obs.cleanup(remote)
        self.assertTrue(rec["breakpoints_removed"])

    def test_unowned_stop_keeps_paused_state_for_breakpoint_cleanup(self):
        raw, root, native, records, _syms = _build_collection()
        contract = handoff.UserspaceHandoffContract(raw, root, native, records)
        remote = _MockRemote()
        record = {}
        observer = handoff.UserspaceHandoffObserver(
            contract, None, record, read=remote.read_memory, breakpoint_kind="Z1")
        observer.install(remote)

        # The surrounding dispatcher has a real stopped reply, but the stop
        # belongs to its existing DebuggerTrap observer, not this helper.
        self.assertFalse(observer.consume(remote, BASE + 0x2B00))
        self.assertTrue(observer.paused)
        self.assertEqual(record["events"], [])
        observer.cleanup(remote)
        self.assertEqual(remote.breakpoints, set())
        self.assertTrue(record["breakpoints_removed"])
        self.assertFalse(record["os_boot_verified"])
        self.assertFalse(record["apple_userspace_verified"])

    def test_repeated_el1_observations_are_bounded_and_keep_failure_cleanup(self):
        raw, root, native, records, syms = _build_collection()
        contract = handoff.UserspaceHandoffContract(raw, root, native, records)
        saved = BASE + 0x4800
        remote = _MockRemote(memory={
            saved: _make_saved_state64(cpsr=0x05, pc=BASE + 0x2200)})
        remote.regs.update(x0=saved, x1=(0x25 << 26) | 0x4F, x2=0x1000)
        record = {}
        observer = handoff.UserspaceHandoffObserver(
            contract, None, record, read=remote.read_memory, breakpoint_kind="Z1")
        observer.install(remote)

        for _ in range(256):
            self.assertTrue(observer.consume(remote, syms["_sleh_synchronous"]))
        with self.assertRaisesRegex(entry.EntryError, "too many userspace handoff observations"):
            observer.consume(remote, syms["_sleh_synchronous"])
        self.assertEqual(len(record["events"]), 257)  # Last event retains the refusal.
        self.assertEqual(record["el1_synchronous_skipped"], 256)
        self.assertEqual(record["status"], "observation_failed")
        self.assertIn("too many userspace handoff observations", record["error"])
        observer.cleanup(remote)
        self.assertEqual(remote.breakpoints, set())
        self.assertTrue(record["breakpoints_removed"])
        self.assertFalse(record["os_boot_verified"])
        self.assertFalse(record["apple_userspace_verified"])

    def test_cli_audit_macho_with_trustcache(self):
        raw = _build_test_macho(dynamic=True, platform=1)
        rep = handoff.audit_macho_binary(raw, expected_role="launchd")
        cdhash_bytes = bytes.fromhex(rep["code_signature"]["chosen"]["cdhash"])
        tc = _build_trustcache_module([cdhash_bytes], version=1)
        with tempfile.TemporaryDirectory() as tmp:
            bpath = Path(tmp) / "launchd"
            tpath = Path(tmp) / "tc.bin"
            out = Path(tmp) / "out.json"
            bpath.write_bytes(raw)
            tpath.write_bytes(tc)
            rc = handoff.main(["audit-macho", "--binary", str(bpath),
                               "--trustcache", str(tpath), "--output", str(out)])
            self.assertEqual(rc, 0)
            parsed = json.loads(out.read_text())
            self.assertTrue(parsed["trustcache_check"]["found"])


if __name__ == "__main__":
    unittest.main()
