#!/usr/bin/env python3
"""Read-only macOS pthread kext ABI/chain verifier and BSD QEMU observer.

Verifies the LP64 `struct pthread_functions_s` layout against the pinned
`xnu-12377.121.6/bsd/sys/pthread_shims.h` contract, decodes its format-8
chained fixups in an ordinary kernel collection, and observes the runtime
lifecycle:

  _pthread_kext_register (entry -> LR/SP/x19-x29-bound return)
    -> _bsd_init (entry, verifying _pthread_functions persistence)
    -> _pthread_init (entry, reading runtime table+0x8, matching static chain)
    -> decoded com.apple.kec.pthread __TEXT_EXEC target entry
    -> _pthread_init (LR/SP/x19-x29-bound return)
    -> optional downstream BSD milestones (_vfs_mountroot, _bsd_init return)

This module is strictly read-only on the guest and collection. It never
manufactures providers, modifies version fields, relaxes chain checks, or
claims OS boot / userspace execution from early kernel milestones.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
import time

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import probe_route_a_qemu_entry as entry
import route_a_fileset_image as image


PTHREAD = "com.apple.kec.pthread"
NATIVE = "com.apple.kernel"
PTHREAD_SHIMS_SHA256 = "4b6854381c5543cfa290fa53ac4a8b855fff5d60b32859ecedcdd743ba481206"
PTHREAD_TABLE_SIZE = 0x3f8
PTHREAD_CALLBACKS_MIN_VERSION = 1

# Exact LP64 offsets verified against xnu-12377.121.6/bsd/sys/pthread_shims.h
# (26 named function pointer slots; int version at +0x000, _pad[83] at +0x160).
NAMED_SLOTS = (
    (0x008, "pthread_init"),
    (0x040, "pth_proc_hashinit"),
    (0x048, "pth_proc_hashdelete"),
    (0x050, "bsdthread_create"),
    (0x058, "bsdthread_register"),
    (0x060, "bsdthread_terminate"),
    (0x068, "thread_selfid"),
    (0x080, "psynch_mutexwait"),
    (0x088, "psynch_mutexdrop"),
    (0x090, "psynch_cvbroad"),
    (0x098, "psynch_cvsignal"),
    (0x0a0, "psynch_cvwait"),
    (0x0a8, "psynch_cvclrprepost"),
    (0x0b0, "psynch_rw_longrdlock"),
    (0x0b8, "psynch_rw_rdlock"),
    (0x0c0, "psynch_rw_unlock"),
    (0x0c8, "psynch_rw_wrlock"),
    (0x0d0, "psynch_rw_yieldwrlock"),
    (0x0e0, "bsdthread_register2"),
    (0x120, "pthread_find_owner"),
    (0x128, "pthread_get_thread_kwq"),
    (0x138, "workq_handle_stack_events"),
    (0x140, "workq_create_threadstack"),
    (0x148, "workq_destroy_threadstack"),
    (0x150, "workq_setup_thread"),
    (0x158, "workq_markfree_threadstack"),
)
NAMED_SLOT_OFFSETS = {name: offset for offset, name in NAMED_SLOTS}
OPTIONAL_V0_SLOTS = frozenset({"bsdthread_register2"})
EARLY_SLOTS = ("pthread_init", "pth_proc_hashinit", "pth_proc_hashdelete")

FUNCTIONS = ("_pthread_kext_register", "_bsd_init", "_pthread_init")
OPTIONAL_MILESTONES = ("_vfs_mountroot",)
CELLS = ("_pthread_functions",)

# Full AArch64 callee-saved frame + argument/control registers for exact return binding.
CALLEE_SAVED = tuple(f"x{n}" for n in range(19, 30))
REGISTERS = {
    "x0": (0, 8),
    "x1": (1, 8),
    **{f"x{n}": (n, 8) for n in range(19, 30)},
    "x30": (30, 8),
    "sp": (31, 8),
    "pc": (32, 8),
    "cpsr": (33, 4),
}


def register(remote, name):
    """Read a single validated AArch64 register using the GDB remote p<N> packet."""
    entry.require(name in REGISTERS, "unsupported pthread observer register: " + name)
    number, size = REGISTERS[name]
    reply = remote.request(f"p{number:x}")
    entry.require(len(reply) == size * 2 and re.fullmatch(r"[0-9a-fA-F]+", reply),
                  "invalid selected pthread register reply: " + name)
    return int.from_bytes(bytes.fromhex(reply), "little")


def capture_frame(remote):
    """Capture SP and callee-saved x19-x29 to bind a return stop to its entry frame."""
    return {name: register(remote, name) for name in ("sp", *CALLEE_SAVED)}


def verify_shims_header(path):
    """Confirm the supplied bsd/sys/pthread_shims.h matches the pinned XNU header."""
    raw = Path(path).read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    entry.require(digest == PTHREAD_SHIMS_SHA256,
                  f"pthread_shims.h SHA-256 differs: got {digest}, expected {PTHREAD_SHIMS_SHA256}")
    return {"path": str(Path(path).resolve()), "size": len(raw), "sha256": digest}


def _unique_owner(members, address, size, *, code):
    entry.require(address > 0 and 0 < size and address + size <= 1 << 64,
                  "invalid pthread observation pointer")
    owners = [
        (name, item, section)
        for name, item in members.items()
        for section in item.sections
        if section["addr"] <= address
        and address + size <= section["addr"] + section["size"]
        and bool(section["flags"] & 0x80000400) == code
    ]
    entry.require(len(owners) == 1, "pthread pointer has no unique member section: " + hex(address))
    name, item, section = owners[0]
    if code:
        item.offset(address, size)
    return name, item, section


def audit_pthread_table(data, root, table_va, *, ordinary=True, fixups=None, shims_header=None):
    """Audit a collection's pthread_functions_s table and its format-8 pointer chain.

    Proves table ownership, version compatibility, non-authenticated level-0
    fixups, and com.apple.kec.pthread __TEXT_EXEC target ownership. Does not
    prove function semantics, callback ABI completeness, or runtime execution.
    """
    header_identity = verify_shims_header(shims_header) if shims_header is not None else None
    entry.require(table_va > 0 and table_va % 8 == 0 and table_va + PTHREAD_TABLE_SIZE <= 1 << 64,
                  "pthread_functions table VA is unaligned or overflows")
    members = {name: image.member(data, root, name) for name in root.entries}
    entry.require(PTHREAD in members, "pthread table audit requires the actual com.apple.kec.pthread member")
    owner, pthread_member, table_section = _unique_owner(
        members, table_va, PTHREAD_TABLE_SIZE, code=False
    )
    entry.require(owner == PTHREAD, "pthread_functions table is outside com.apple.kec.pthread")
    table_off = pthread_member.offset(table_va, PTHREAD_TABLE_SIZE)
    version, pad = struct.unpack_from("<iI", data, table_off)
    entry.require(version in (0, 1), f"unsupported pthread_functions table version: {version}")
    entry.require(pad == 0, f"nonzero LP64 padding after pthread_functions.version: {hex(pad)}")

    resolved = fixups if fixups is not None else image.kernel_fixups(data, root, ordinary=ordinary)
    named_offsets = {off for off, _ in NAMED_SLOTS}
    populated = []
    empty_optional = []
    early_targets = {}

    for off, slot_name in NAMED_SLOTS:
        slot_va = table_va + off
        raw_word, = struct.unpack_from("<Q", data, table_off + off)
        if raw_word == 0:
            entry.require(slot_va not in resolved,
                          f"zero pthread slot {slot_name} unexpectedly appears on format-8 chain")
            entry.require(version == 0 and slot_name in OPTIONAL_V0_SLOTS,
                          f"required pthread slot {slot_name} (+{hex(off)}) is NULL for version={version}")
            empty_optional.append({"name": slot_name, "offset": hex(off), "slot_va": hex(slot_va)})
            continue

        entry.require(slot_va in resolved,
                      f"nonzero pthread slot {slot_name} (+{hex(off)}) is missing from format-8 chain")
        target, auth, key, diversity, addrdiv = resolved[slot_va]
        if ordinary:
            entry.require((auth, key, diversity, addrdiv) == (0, None, None, None),
                          f"ordinary pthread slot {slot_name} retains PAC authentication metadata")
        entry.require(target % 4 == 0, f"pthread slot {slot_name} target is unaligned: {hex(target)}")
        target_owner, _, target_section = _unique_owner(members, target, 4, code=True)
        entry.require(target_owner == PTHREAD,
                      f"pthread slot {slot_name} target {hex(target)} leaves {PTHREAD} (owned by {target_owner})")
        record = {
            "name": slot_name,
            "offset": hex(off),
            "slot_va": hex(slot_va),
            "raw_word": hex(raw_word),
            "target": hex(target),
            "authenticated": bool(auth),
            "target_member": target_owner,
            "target_section": f"{target_section['segment']},{target_section['name']}",
        }
        populated.append(record)
        if slot_name in EARLY_SLOTS:
            early_targets[slot_name] = record

    entry.require(all(name in early_targets for name in EARLY_SLOTS),
                  "early pthread slots (pthread_init/pth_proc_hashinit/pth_proc_hashdelete) incomplete")

    nonzero_reserved = []
    for off in range(8, PTHREAD_TABLE_SIZE, 8):
        if off in named_offsets:
            continue
        raw_word, = struct.unpack_from("<Q", data, table_off + off)
        if raw_word != 0:
            nonzero_reserved.append({
                "offset": hex(off),
                "slot_va": hex(table_va + off),
                "raw_word": hex(raw_word),
                "on_chain": (table_va + off) in resolved,
            })

    return {
        "schema": "route-a-pthread-table-abi-v1",
        "shims_header": header_identity,
        "pinned_shims_sha256": PTHREAD_SHIMS_SHA256,
        "table_va": hex(table_va),
        "table_size": PTHREAD_TABLE_SIZE,
        "table_owner": owner,
        "table_section": f"{table_section['segment']},{table_section['name']}",
        "version": version,
        "ordinary_pointer_abi": bool(ordinary),
        "named_slot_count": len(NAMED_SLOTS),
        "populated_named_count": len(populated),
        "empty_optional_slots": empty_optional,
        "early_targets": early_targets,
        "populated_slots": populated,
        "nonzero_reserved_slots": nonzero_reserved,
        "scope": "static LP64 slot layout, format-8 chain decode, and com.apple.kec.pthread __TEXT_EXEC ownership; does not prove runtime execution or OS boot",
    }


class Contract:
    def __init__(self, data, root, native, records, *, ordinary=None):
        self.data = data
        self.root = root
        self.ordinary = (root.subtype == 0) if ordinary is None else bool(ordinary)
        self.members = {name: image.member(data, root, name) for name in root.entries}
        entry.require(PTHREAD in self.members,
                      "pthread observation requires the actual com.apple.kec.pthread member")
        self.symbols = {}
        self.milestones = {}

        def bind_symbol(name, *, is_code, required):
            found = [r for r in records if r["name"] == name and r["n_type"] & 0x0e == 0x0e]
            if not found and not required:
                return None
            entry.require(len(found) == 1, "pthread observer symbol absent or ambiguous: " + name)
            symbol = found[0]
            entry.require(0 < symbol["n_sect"] <= len(native.sections),
                          "pthread symbol section is invalid: " + name)
            section = native.sections[symbol["n_sect"] - 1]
            size = 4 if is_code else 8
            address = symbol["value"]
            entry.require(section["addr"] <= address and address + size <= section["addr"] + section["size"],
                          "pthread symbol leaves its declared section: " + name)
            entry.require(bool(section["flags"] & 0x80000400) == is_code,
                          "pthread symbol code/data section differs: " + name)
            entry.require(address % size == 0, "pthread symbol alignment differs: " + name)
            if is_code:
                native.offset(address, size)
            return address

        for name in FUNCTIONS:
            self.symbols[name] = bind_symbol(name, is_code=True, required=True)
        for name in CELLS:
            self.symbols[name] = bind_symbol(name, is_code=False, required=True)
        for name in OPTIONAL_MILESTONES:
            addr = bind_symbol(name, is_code=True, required=False)
            if addr is not None:
                self.milestones[name] = addr

        all_addrs = [*self.symbols.values(), *self.milestones.values()]
        entry.require(len(set(all_addrs)) == len(all_addrs), "pthread observer symbols alias")
        self._fixups = None

    @property
    def fixups(self):
        if self._fixups is None:
            self._fixups = image.kernel_fixups(self.data, self.root, ordinary=self.ordinary)
        return self._fixups

    def owner(self, address, size, *, code):
        name, item, _ = _unique_owner(self.members, address, size, code=code)
        return name, item

    def instruction(self, address):
        entry.require(address % 4 == 0, "pthread watched instruction is unaligned")
        _, item, _ = _unique_owner(self.members, address, 4, code=True)
        at = item.offset(address, 4)
        return self.data[at:at + 4].hex()

    def audit_table(self, table_va):
        return audit_pthread_table(self.data, self.root, table_va,
                                   ordinary=self.ordinary, fixups=self.fixups)

    def receipt(self):
        return {
            "symbols": {name: hex(address) for name, address in self.symbols.items()},
            "optional_milestones": {name: hex(address) for name, address in self.milestones.items()},
            "entry_instructions": {
                name: self.instruction(address)
                for name, address in [*self.symbols.items(), *self.milestones.items()]
                if name in FUNCTIONS or name in OPTIONAL_MILESTONES
            },
            "pthread_provider": PTHREAD,
            "pinned_shims_sha256": PTHREAD_SHIMS_SHA256,
            "ordinary_pointer_abi": self.ordinary,
            "address_source": "actual native nlist definitions, format-8 chain, and fileset member sections",
        }


class Observer:
    def __init__(self, contract, window, record, read=entry.bounded_memory_read):
        self.contract, self.window, self.record, self.read = contract, window, record, read
        self.watches = {contract.symbols[name]: {"name": name} for name in FUNCTIONS}
        for name, addr in contract.milestones.items():
            self.watches[addr] = {"name": name}
        self.installed, self.paused = set(), True
        self.registered_table_va = None
        self.expected_pthread_init_target = None
        record.update(
            schema="route-a-macos-bsd-pthread-observation-v1",
            status="observing",
            contract=contract.receipt(),
            events=[],
            breakpoints_removed=False,
            pthread_registration_verified=False,
            pthread_table_abi_verified=False,
            pthread_table_persisted=False,
            pthread_init_entry_observed=False,
            pthread_init_slot_matched=False,
            pthread_kext_init_entry_observed=False,
            pthread_init_return_observed=False,
            vfs_mountroot_entry_observed=False,
            bsd_init_return_observed=False,
            os_boot_verified=False,
            apple_userspace_verified=False,
            physical_device_boot_verified=False,
            scope="real pthread kext registration, LP64 table ABI/chain audit, _pthread_init kext dispatch/return, and BSD milestone observation; no root-volume, userspace, or OS-boot qualification",
        )

    def install(self, remote):
        for address in self.watches:
            self._add(remote, address)

    def _add(self, remote, address):
        entry.require(address not in self.installed, "pthread breakpoint already installed")
        entry.require(remote.request(f"Z1,{address:x},4") == "OK", "pthread breakpoint rejected")
        self.installed.add(address)

    def _remove(self, remote, address):
        entry.require(remote.request(f"z1,{address:x},4") == "OK", "pthread breakpoint removal rejected")
        self.installed.remove(address)

    def _memory(self, remote, address, size, event):
        result = self.read(remote, address, size, self.window, alignment=min(size, 8))
        event.setdefault("reads", []).append(result)
        entry.require(result["status"] == "complete", "pthread observer memory read was incomplete")
        return bytes.fromhex(result["data_hex"])

    def _cell(self, remote, name, event):
        value = int.from_bytes(self._memory(remote, self.contract.symbols[name], 8, event), "little")
        event.setdefault("cells", {})[name] = hex(value)
        return value

    def _verify_frame(self, remote, expected_frame, event, label):
        actual = capture_frame(remote)
        event["frame"] = {k: hex(v) for k, v in actual.items()}
        entry.require(actual == expected_frame, f"{label} return frame (SP/x19-x29) disagreed with entry")

    def consume(self, remote, pc):
        """Consume only owned stops, preserving every event before validation."""
        self.paused = True
        if pc not in self.watches:
            return False
        target = self.watches[pc]
        event = {"entry": target["name"], "pc": hex(pc), "verified": False}
        self.record["events"].append(event)
        try:
            entry.require(len(self.record["events"]) <= 16, "too many pthread/BSD lifecycle observations")
            cpsr = register(remote, "cpsr")
            event["cpsr"] = hex(cpsr)
            entry.require(cpsr & 0x1f in (4, 5), "pthread breakpoint is outside EL1")
            expected = self.contract.instruction(pc)
            instruction = self._memory(remote, pc, 4, event).hex()
            entry.require(instruction == expected, "pthread watched instruction changed")
            name = target["name"]

            if name == "_pthread_kext_register":
                fns = register(remote, "x0")
                callbacks_out = register(remote, "x1")
                returning = register(remote, "x30")
                frame = capture_frame(remote)
                event.update(
                    argument_fns=hex(fns),
                    argument_callbacks_out=hex(callbacks_out),
                    return_address=hex(returning),
                    frame={k: hex(v) for k, v in frame.items()},
                )
                before = self._cell(remote, "_pthread_functions", event)
                entry.require(before == 0, "native _pthread_functions was already nonzero before registration")
                # Validate table statically against the collection's format-8 chain & pthread_shims.h ABI.
                table_audit = self.contract.audit_table(fns)
                self.record["pthread_table_audit"] = table_audit
                self.record["pthread_table_abi_verified"] = True
                # Verify callbacks_out points to 8-byte aligned writable non-code member memory.
                entry.require(callbacks_out > 0 and callbacks_out % 8 == 0,
                              "callbacks_out pointer is NULL or unaligned")
                self.contract.owner(callbacks_out, 8, code=False)
                self.contract.instruction(returning)
                entry.require(returning not in self.watches, "pthread register return breakpoint conflicts")
                self.watches[returning] = {
                    "name": "_pthread_kext_register.return",
                    "fns": fns,
                    "callbacks_out": callbacks_out,
                    "frame": frame,
                    "expected_init_target": int(table_audit["early_targets"]["pthread_init"]["target"], 16),
                }
                self._add(remote, returning)

            elif name == "_pthread_kext_register.return":
                self._verify_frame(remote, target["frame"], event, "_pthread_kext_register")
                published = self._cell(remote, "_pthread_functions", event)
                entry.require(published == target["fns"],
                              "_pthread_kext_register returned without publishing the exact provider table")
                cb_ptr = int.from_bytes(self._memory(remote, target["callbacks_out"], 8, event), "little")
                event["native_callbacks_table"] = hex(cb_ptr)
                entry.require(cb_ptr > 0 and cb_ptr % 8 == 0,
                              "_pthread_kext_register returned without publishing a valid native callback table")
                cb_owner, _ = self.contract.owner(cb_ptr, 8, code=False)
                entry.require(cb_owner == NATIVE,
                              f"published native callback table is outside {NATIVE} (owned by {cb_owner})")
                cb_ver, = struct.unpack("<i", self._memory(remote, cb_ptr, 4, event))
                event["native_callbacks_version"] = cb_ver
                entry.require(cb_ver >= PTHREAD_CALLBACKS_MIN_VERSION,
                              f"unexpected native callback table version: {cb_ver}")
                self.registered_table_va = published
                self.expected_pthread_init_target = target["expected_init_target"]
                self.record.update(
                    pthread_registration_verified=True,
                    status="pthread_registered",
                )

            elif name == "_bsd_init":
                entry.require(self.registered_table_va is not None,
                              "_bsd_init entered before _pthread_kext_register completed")
                current = self._cell(remote, "_pthread_functions", event)
                entry.require(current == self.registered_table_va,
                              "_pthread_functions did not persist into _bsd_init")
                returning = register(remote, "x30")
                frame = capture_frame(remote)
                event.update(return_address=hex(returning), frame={k: hex(v) for k, v in frame.items()})
                self.contract.instruction(returning)
                if returning not in self.watches:
                    self.watches[returning] = {"name": "_bsd_init.return", "frame": frame}
                    self._add(remote, returning)
                self.record.update(pthread_table_persisted=True, status="bsd_init_entered")

            elif name == "_pthread_init":
                entry.require(self.registered_table_va is not None and self.expected_pthread_init_target is not None,
                              "_pthread_init entered without verified pthread registration")
                current = self._cell(remote, "_pthread_functions", event)
                entry.require(current == self.registered_table_va,
                              "_pthread_functions changed before _pthread_init")
                slot_va = current + NAMED_SLOT_OFFSETS["pthread_init"]
                runtime_target = int.from_bytes(self._memory(remote, slot_va, 8, event), "little")
                event["runtime_pthread_init_slot"] = hex(slot_va)
                event["runtime_pthread_init_target"] = hex(runtime_target)
                entry.require(runtime_target == self.expected_pthread_init_target,
                              f"runtime pthread_init slot {hex(runtime_target)} disagrees with static format-8 target {hex(self.expected_pthread_init_target)}")
                tgt_owner, _ = self.contract.owner(runtime_target, 4, code=True)
                entry.require(tgt_owner == PTHREAD, "runtime pthread_init target leaves com.apple.kec.pthread")
                returning = register(remote, "x30")
                frame = capture_frame(remote)
                event.update(return_address=hex(returning), frame={k: hex(v) for k, v in frame.items()})
                self.contract.instruction(returning)
                entry.require(runtime_target not in self.watches and returning not in self.watches and runtime_target != returning,
                              "pthread_init target or return breakpoint conflicts")
                self.watches[runtime_target] = {"name": "pthread_kext_init"}
                self._add(remote, runtime_target)
                self.watches[returning] = {"name": "_pthread_init.return", "frame": frame}
                self._add(remote, returning)
                self.record.update(
                    pthread_init_entry_observed=True,
                    pthread_init_slot_matched=True,
                    status="pthread_init_entered",
                )

            elif name == "pthread_kext_init":
                entry.require(pc == self.expected_pthread_init_target,
                              "pthread_kext_init stop did not match decoded target")
                self.record.update(
                    pthread_kext_init_entry_observed=True,
                    status="pthread_kext_init_entered",
                )

            elif name == "_pthread_init.return":
                self._verify_frame(remote, target["frame"], event, "_pthread_init")
                entry.require(self.record["pthread_kext_init_entry_observed"],
                              "_pthread_init returned without observing com.apple.kec.pthread init target entry")
                self.record.update(
                    pthread_init_return_observed=True,
                    status="pthread_init_returned",
                )

            elif name == "_vfs_mountroot":
                self.record.update(
                    vfs_mountroot_entry_observed=True,
                    status="vfs_mountroot_entered",
                )

            elif name == "_bsd_init.return":
                self._verify_frame(remote, target["frame"], event, "_bsd_init")
                entry.require(self.record["pthread_init_return_observed"],
                              "_bsd_init returned without observing _pthread_init return")
                self.record.update(
                    bsd_init_return_observed=True,
                    status="bsd_init_returned",
                )
            else:
                raise entry.EntryError("unknown pthread/BSD lifecycle event: " + name)

            event["verified"] = True
            self._remove(remote, pc)
            del self.watches[pc]
            self.paused = False
            stopped = remote.request("s")
            self.paused = stopped.startswith(("T05", "S05"))
            entry.require(self.paused, "pthread/BSD lifecycle instruction step failed")
            return True
        except (entry.EntryError, OSError, ValueError) as exc:
            event["error"] = f"{type(exc).__name__}: {exc}"
            self.record.update(status="observation_failed", error=event["error"])
            raise

    def cleanup(self, remote):
        errors = []
        if self.paused and time.monotonic() < remote.deadline:
            for address in sorted(self.installed):
                try:
                    self._remove(remote, address)
                except (entry.EntryError, OSError, ValueError) as exc:
                    errors.append(f"{type(exc).__name__}: {exc}")
        self.record["breakpoints_removed"] = not self.installed
        if errors:
            self.record["cleanup_errors"] = errors
            raise entry.EntryError("pthread breakpoint cleanup was incomplete")


def _parse_int(value):
    return int(value, 0)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    audit = sub.add_parser("audit-table", help="Audit pthread_functions_s LP64 ABI and format-8 chain in a collection")
    audit.add_argument("--collection", type=Path, required=True)
    audit.add_argument("--table", type=_parse_int, required=True, help="Virtual address of pthread_functions_s")
    audit.add_argument("--shims-header", type=Path, help="Optional pinned bsd/sys/pthread_shims.h to verify SHA-256")
    audit.add_argument("--allow-authenticated", action="store_true",
                       help="Audit an unconverted arm64e collection instead of requiring ordinary plain pointers")
    audit.add_argument("--output", type=Path, help="Optional JSON report path")
    args = parser.parse_args(argv)

    if args.command == "audit-table":
        raw = args.collection.read_bytes()
        root = image.header(raw)
        report = audit_pthread_table(
            raw, root, args.table,
            ordinary=not args.allow_authenticated,
            shims_header=args.shims_header,
        )
        report["collection"] = {
            "path": str(args.collection.resolve()),
            "size": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
        }
        rendered = json.dumps(report, indent=2) + "\n"
        if args.output:
            args.output.write_text(rendered)
        print(rendered, end="")
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
