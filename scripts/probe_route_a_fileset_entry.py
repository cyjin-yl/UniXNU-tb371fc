#!/usr/bin/env python3
"""Execute a verified ordinary collection using the existing entry observer.

This adapter keeps the collection and its embedded kernel distinct. The
production C loader's RAM image is unchanged, and XNU owns chain application.
"""
from pathlib import Path
from types import SimpleNamespace
import argparse
import hashlib
import json
import re
import struct
import sys
import time

import route_a_qemu_platform as platforms

# XNU bsd/sys/msgbuf.h: struct msgbuf { int magic, size, bufx, bufr; char *bufc; }.
MSGBUF_MAGIC = 0x063061
MSGBUF_LIMIT = 1 << 20  # MAX_MSG_BSIZE
MSGBUF_CHUNK = 0x400


def read_message_buffer(remote, pointer_address, require):
    """Read XNU's kernel message buffer through GDB at a stop.

    The buffer is read whole, in page-bounded chunks, and returned oldest byte
    first; bytes not yet written (zero) are dropped from the front. Every
    chunk must come back complete, and the header must match struct msgbuf.
    """
    def read(address, size):
        require(address % 8 == 0 and 0 < address and address + size <= 1 << 64,
                "message buffer address is unaligned or overflows")
        data = bytearray()
        while len(data) < size:
            require(time.monotonic() < remote.deadline, "message buffer read timed out")
            at = address + len(data)
            count = min(MSGBUF_CHUNK, size - len(data), 0x1000 - at % 0x1000)
            reply = remote.request(f"m{at:x},{count:x}")
            require(len(reply) == 2 * count and re.fullmatch("[0-9a-fA-F]*", reply) is not None,
                    "GDB message buffer read returned an error or wrong byte count")
            data += bytes.fromhex(reply)
        return bytes(data)

    pointer = int.from_bytes(read(pointer_address, 8), "little")
    magic, size, write, read_index, buffer = struct.unpack("<iiiiQ", read(pointer, 24))
    require(magic == MSGBUF_MAGIC and 0 < size <= MSGBUF_LIMIT and 0 <= write < size,
            "message buffer header differs from XNU's struct msgbuf")
    ring = read(buffer, size)
    text = (ring[write:] + ring[:write]).lstrip(b"\0")
    return text, dict(msgbufp=hex(pointer_address), header=hex(pointer), buffer=hex(buffer),
                      size=size, write_index=write, read_index=read_index, bytes=len(text),
                      sha256=hashlib.sha256(text).hexdigest())


def parse_args(argv=None):
    from probe_route_a_qemu_entry import HOST_TOOL_TIMEOUT_DEFAULT, host_tool_timeout_argument

    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("kernel", "loaded-image", "loader-report", "seed-file", "output"):
        parser.add_argument("--" + option, type=Path, required=True)
    parser.add_argument("--observe-lifecycle", action="store_true")
    parser.add_argument("--observe-vm-finalize", action="store_true")
    parser.add_argument("--read-msgbuf", action="store_true",
                        help="at the debugger stop, save XNU's kernel message buffer to msgbuf.txt")
    parser.add_argument("--observe-security-registration", action="store_true",
                        help="observe real Image4/AMFI registration and trust-cache initialization without changing the guest")
    parser.add_argument("--observe-pthread-registration", action="store_true",
                        help="observe the actual pthread provider table, init dispatch/return and BSD milestones")
    parser.add_argument("--observe-userspace-handoff", action="store_true",
                        help="observe dynamic init handoff and continue to the existing diagnostic stop/deadline; no boot-success claim")
    parser.add_argument("--launchd-session", action="store_true",
                        help="wait for one complete sessioncheck console sample on a native UFS root")
    parser.add_argument("--require-syslog-reply", action="store_true",
                        help="reject a launchd sample without a syslogd config reply")
    parser.add_argument("--session-scanout", action="store_true",
                        help="sample the paused 896m-fb firmware display at entry and after sessioncheck")
    parser.add_argument("--ramdisk", type=Path)
    parser.add_argument("--ufs-lun0", type=Path)
    parser.add_argument("--trust-cache", type=Path)
    parser.add_argument("--owner-root-manifest", type=Path,
                        help="explicit VROOT01 envelope; native TB371FC UFS only, never a firmware public key")
    parser.add_argument("--machine", choices=platforms.MACHINES, default="virt")
    parser.add_argument("--tb371fc-memory-profile", choices=platforms.TB371FC_PROFILES,
                        help="896m-fb adds a reserved firmware display outside the 896 MiB ADT")
    parser.add_argument("--native-gicv3", action="store_true")
    parser.add_argument("--tb371fc-native-devices", action="store_true",
                        help="opt into native GIC, GENI console and absent-CTRR firmware; requires matching kernel drivers")
    parser.add_argument("--tb371fc-board-references", action="store_true",
                        help="attach the QEMU reference devices a board-hardware kernel probes (Stage 6B-6F)")
    parser.add_argument("--paravirt-pcie", action="store_true",
                        help="QEMU-only paravirtual PCIe lane and its /pv-io ADT node; needs --native-gicv3")
    parser.add_argument("--paravirt-pcie-endpoint", dest="pcie_endpoint", choices=sorted(platforms.PCIE_ENDPOINTS),
                        help="attach this PCI endpoint to the paravirt PCIe lane; needs --paravirt-pcie")
    windows = parser.add_mutually_exclusive_group()
    windows.add_argument("--userspace-window", action="store_true",
                         help="permit an explicit timeout up to 300 seconds for filesystem/userspace startup")
    windows.add_argument("--heartbeat-window", action="store_true",
                         help="permit an explicit timeout up to 720 seconds for owned-init heartbeats")
    parser.add_argument("--cpu", choices=platforms.VIRT_CPUS,
                        help="virt only; default cortex-a76; TB371FC fixes its CPUs")
    parser.add_argument("--clock-mode", choices=("host-virtual", "instruction-1ns", "instruction-4ns"),
                        default="instruction-1ns")
    parser.add_argument("--timeout", type=float, default=55)
    parser.add_argument("--host-tool-timeout", type=host_tool_timeout_argument, default=HOST_TOOL_TIMEOUT_DEFAULT,
                        help="per host version/entry compile/link/objcopy command, 0.5–600 seconds (default 30); separate from guest observation")
    parser.add_argument("--command-line", default="-v serial=3 debug=0x14e")
    parser.add_argument("--clang", default="clang")
    parser.add_argument("--linker", default="ld.lld")
    parser.add_argument("--objcopy", default="llvm-objcopy")
    parser.add_argument("--qemu", default="qemu-system-aarch64")
    args = parser.parse_args(argv)
    if args.require_syslog_reply and not args.launchd_session:
        parser.error("--require-syslog-reply requires --launchd-session")
    if args.session_scanout and not (args.launchd_session and args.tb371fc_memory_profile == "896m-fb"):
        parser.error("--session-scanout requires --launchd-session and --tb371fc-memory-profile=896m-fb")
    if args.launchd_session:
        if not (args.userspace_window and args.machine == "tb371fc" and args.tb371fc_native_devices
                and args.ufs_lun0 and args.owner_root_manifest and not args.ramdisk and not args.paravirt_pcie):
            parser.error("--launchd-session needs --userspace-window and native TB371FC UFS with --owner-root-manifest")
        if any((args.observe_lifecycle, args.observe_vm_finalize, args.observe_security_registration,
                args.observe_pthread_registration, args.observe_userspace_handoff, args.read_msgbuf)):
            parser.error("--launchd-session cannot share a debugger observer")
    if args.observe_pthread_registration and any((args.observe_lifecycle,
            args.observe_vm_finalize, args.observe_security_registration)):
        parser.error("--observe-pthread-registration cannot share breakpoint/return ownership with another observer")
    if args.observe_userspace_handoff:
        if not args.userspace_window:
            parser.error("--observe-userspace-handoff requires --userspace-window")
        if any((args.observe_lifecycle, args.observe_vm_finalize,
                args.observe_security_registration, args.observe_pthread_registration)):
            parser.error("--observe-userspace-handoff cannot share breakpoint/return ownership with another observer")
    return args


def runtime_options(args, contract):
    """Select the fileset geometry without changing the original virt layout."""
    import probe_route_a_qemu_entry as entry

    profile = platforms.select(args.machine, cpu=args.cpu,
                               native_gicv3=args.native_gicv3,
                               memory_profile=args.tb371fc_memory_profile,
                               native_devices=getattr(args, "tb371fc_native_devices", False),
                               board_references=getattr(args, "tb371fc_board_references", False),
                               paravirt_pcie=getattr(args, "paravirt_pcie", False),
                               pcie_endpoint=getattr(args, "pcie_endpoint", None))
    if profile["fixed_layout"]:
        physical, boot_args = platforms.boot_addresses(profile, contract["memory_span"])
    else:
        physical = (profile["physical_base"] & -entry.BLOCK) + (
            contract["virtual_base"] & (entry.BLOCK - 1))
        boot_args = (physical + contract["memory_span"] + entry.BLOCK - 1) & -entry.BLOCK
    result = dict(machine=profile["machine"], native_gicv3=profile["native_gicv3"],
                native_devices=profile["native_devices"],
                cpu=profile["cpu"] if profile["machine"] == "virt" else None,
                physical_base=physical, boot_args_pa=boot_args, adt=profile["adt_kind"],
                clock_mode=args.clock_mode,
                command_line=platforms.boot_command_line(profile, args.command_line))
    if args.tb371fc_memory_profile is not None:
        result["tb371fc_memory_profile"] = args.tb371fc_memory_profile
    for option in ("board_references", "paravirt_pcie"):
        if profile.get(option):
            result[option] = True
    if profile.get("pcie_endpoint") is not None:
        result["pcie_endpoint"] = profile["pcie_endpoint"]
    return result


def main():
    args = parse_args()
    scripts = Path(__file__).resolve().parent
    sys.path.insert(0, str(scripts))
    import probe_route_a_qemu_entry as entry
    import load_route_a_fileset as fileset_loader
    import route_a_fileset_image as fileset_image
    import route_a_fileset_native as fileset_native
    import build_route_a_corecrypto as crypto
    import route_a_vm_snapshot as vm_snapshot
    import route_a_qemu_platform as platforms
    import route_a_security_registration as security_registration
    if args.observe_pthread_registration:
        import route_a_pthread_registration as pthread_registration
    if args.observe_userspace_handoff:
        import route_a_macos_userspace_handoff as userspace_handoff
    collection = fileset_loader.collection
    header, member = fileset_image.header, fileset_image.member
    candidate = args.kernel
    protected_adapters = [entry.identity(Path(module.__file__).resolve()) for module in
                          (fileset_loader, fileset_image, fileset_native, crypto, vm_snapshot, platforms,
                           security_registration)]
    if args.observe_pthread_registration:
        protected_adapters.append(entry.identity(Path(pthread_registration.__file__).resolve()))
    if args.observe_userspace_handoff:
        protected_adapters.append(entry.identity(Path(userspace_handoff.__file__).resolve()))
    # The firmware helpers of the selected machine, as the ordinary entry binds them.
    protected_adapters += [entry.identity(path) for path in platforms.source_files(args.machine)
                           if path != Path(platforms.__file__).resolve()]
    before = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    actual_debugger_target = entry.debugger_target
    runtime_symbols = {}
    vm_geometry = {}
    vm_code_ranges = []
    security_contract = None
    pthread_contract = None
    userspace_contract = None

    def validate_collection(kernel, image, report, config):
        nonlocal security_contract, pthread_contract, userspace_contract
        strict, facts = collection(kernel)
        require = entry.require
        require(facts["ordinary_arm64"] and
                facts["authenticated_pointer_count"] == 0,
                "execution requires the ordinary pointer collection")
        require(report.get("status") == "fileset_loaded" and
                report.get("input_unchanged") is True,
                "production C loader did not finish with unchanged input")
        require(report["input"]["sha256"] == entry.digest(kernel) and
                report["input"]["size"] == len(kernel),
                "collection identity differs from the loader receipt")
        require(report["collection"] == facts and
                report["load_contract"] == strict["metadata"]["load_contract"],
                "collection geometry differs from the loader receipt")
        recorded = report["byte_load"]["image"]
        require(recorded["size"] == len(image) and
                recorded["sha256"] == entry.digest(image),
                "RAM image differs from the C loader output")
        contract = strict["metadata"]["load_contract"]
        require(len(image) == contract["memory_span"], "RAM span differs")
        expected = bytearray(len(image))
        for segment in strict["segments"]:
            offset = segment["vmaddr"] - contract["virtual_base"]
            size = segment["filesize"]
            expected[offset:offset + size] = kernel[
                segment["fileoff"]:segment["fileoff"] + size]
        require(image == expected, "RAM segment bytes or zero fill differ")

        root = header(kernel)
        native = member(kernel, root, "com.apple.kernel")
        command, _ = native.commands[2][0]
        symoff, count, stroff, strsize = struct.unpack_from("<4I", kernel, command + 8)
        records = []
        strings = kernel[stroff:stroff + strsize]
        for index in range(count):
            string, kind, section, description, value = struct.unpack_from(
                "<IBBHQ", kernel, symoff + index * 16)
            if kind & 0xe0:  # N_STAB records are debug metadata, not definitions.
                continue
            require(string < strsize, "symbol string leaves the member table")
            end = strings.find(b"\0", string)
            require(end >= 0, "symbol name is unterminated")
            records.append(dict(name=strings[string:end].decode("utf-8"),
                                n_type=kind, n_sect=section,
                                n_desc=description, value=value))
        strict["metadata"].update(symbols=dict(records=records),
                                  sections=native.sections)
        if args.observe_security_registration:
            security_contract = security_registration.Contract(kernel, root, native, records)
        if args.observe_pthread_registration:
            pthread_contract = pthread_registration.Contract(kernel, root, native, records)
        if args.observe_userspace_handoff:
            userspace_contract = userspace_handoff.UserspaceHandoffContract(
                kernel, root, native, records, require_dylinker=True)
            require({"_panic", "_sleh_synchronous", "_unix_syscall"} <=
                    userspace_contract.symbols.keys(),
                    "userspace handoff requires panic, exception and syscall observation symbols")
        observer_names = ("_register_and_init_prng", "_prng_ready",
                          "_source_corecrypto14_start_once", "_source_corecrypto14_original_kmod",
                          "_source_corecrypto14_original_state", "_source_corecrypto14_status") if args.observe_lifecycle else ()
        if args.observe_vm_finalize:
            observer_names += ("_arm_vm_prot_finalize", "_arm_kva_to_tte", *vm_snapshot.GLOBALS)
        if args.read_msgbuf:
            observer_names += ("_msgbufp",)
        for name in observer_names:
            found = [r for r in records if r["name"] == name]
            require(len(found) == 1, "PRNG observer symbol absent or ambiguous")
            runtime_symbols[name] = hex(found[0]["value"])
        if args.observe_vm_finalize:
            require(int(runtime_symbols["_gPhysBase"], 16) - int(runtime_symbols["_ptov_table"], 16) == 192,
                    "VM observer requires the reviewed eight-entry physical aperture")
            start = int(runtime_symbols["_arm_kva_to_tte"], 16)
            end = min(x for x in fileset_image.function_starts(kernel, native) if x > start)
            offset = native.offset(start, end - start)
            words = struct.unpack("<" + "I" * ((end - start) // 4), kernel[offset:offset + end - start])
            fields = {((w >> 16) & 63, (w >> 10) & 63) for w in words if w & 0xffc00000 == 0xd3400000}
            require({(30, 37), (21, 29)} <= fields, "VM observer root/table index contract differs")
            prelink = next(s for s in root.segments if s["name"] == "__PRELINK_TEXT")
            text = next(s for s in native.segments if s["name"] == "__TEXT")
            vm_geometry.update(start=prelink["va"], end=prelink["va"] + prelink["size"],
                               native_start=text["va"], native_end=text["va"] + text["size"])
            vm_code_ranges.extend((s["va"], s["va"] + s["filesize"]) for s in native.segments if s["initprot"] & 4)
        # The existing observer resolves names and decodes the actual B word;
        # neither its physical entry nor its successor is supplied manually.
        symbols = entry.loader.check_entry_symbols(strict, config, kernel)
        strict["native_segments"] = [dict(name=s["name"], vmaddr=s["va"],
            vmsize=s["size"], fileoff=s["fileoff"], filesize=s["filesize"],
            initprot=s["initprot"], maxprot=s["maxprot"], flags=s["flags"])
            for s in native.segments if s["size"]]
        if "com.apple.kec.corecrypto" in root.entries and any(
                r["name"] == "_source_corecrypto14_bootstrap" for r in records):
            runtime_symbols["retained_owner_gate"] = crypto.retained_startup_kernel_calls(
                dict(strict, segments=strict["native_segments"]), kernel)
        return strict, symbols

    def debugger_target(strict, kernel):
        member_view = dict(strict, segments=strict["native_segments"])
        return actual_debugger_target(member_view, kernel)

    actual_observe_debugger = entry.observe_debugger
    actual_bounded_read = entry.bounded_memory_read
    dynamic_stack = None

    def diagnostic_read(remote, address, limit, window, **options):
        # The stopped CPU's actual SP supplies a second, fixed 4 KiB diagnostic
        # window. GDB translates each virtual read and every byte must succeed.
        # This does not widen the image's declared linear RAM mapping.
        selected = window
        if dynamic_stack and not (window[0] <= address < window[1]):
            if dynamic_stack[0] <= address and address + limit <= dynamic_stack[1]:
                selected = dynamic_stack
        result = actual_bounded_read(remote, address, limit, selected, **options)
        if selected is dynamic_stack:
            result["read_scope"] = "fixed 4 KiB window above actual stopped CPU SP"
        return result

    def observe_lifecycle(remote, target, window, record):
        nonlocal dynamic_stack
        symbols = record["lifecycle_symbols"] = dict(runtime_symbols)
        watches = {int(symbols[name], 16): name for name in
                   ("_source_corecrypto14_start_once", "_register_and_init_prng")} if args.observe_lifecycle else {}
        if args.observe_vm_finalize:
            watches[int(symbols["_arm_vm_prot_finalize"], 16)] = "_arm_vm_prot_finalize"
        panic = int(target["va"], 16)
        events = record["lifecycle_events"] = []
        installed = set()
        security = security_registration.Observer(security_contract, window,
            record.setdefault("security_registration", {}), actual_bounded_read) if args.observe_security_registration else None
        pthread = pthread_registration.Observer(pthread_contract, window,
            record.setdefault("pthread_registration", {}), actual_bounded_read) if args.observe_pthread_registration else None
        userspace = userspace_handoff.UserspaceHandoffObserver(userspace_contract, window,
            record.setdefault("userspace_handoff", {}), actual_bounded_read,
            breakpoint_kind="Z1", reserved=(panic,)) if args.observe_userspace_handoff else None
        if userspace is not None:
            entry.require(panic not in userspace.watches,
                          "userspace handoff watch aliases the existing debugger stop")

        def vm_readback(stage):
            evidence = record.setdefault("vm_finalization", {}).setdefault(stage, {"reads": []})
            def read(address, size, reason):
                result = actual_bounded_read(remote, address, size, (address, address + size), alignment=8)
                result["read_scope"] = reason + "; fixed-size observed pointer read, not an expanded linear mapping"
                evidence["reads"].append(result)
                entry.require(result["status"] == "complete", "VM page-table readback was incomplete")
                return bytes.fromhex(result["data_hex"])
            evidence["snapshot"] = vm_snapshot.snapshot(read,
                {name: int(symbols[name], 16) for name in vm_snapshot.GLOBALS}, vm_geometry)

        class WatchingRemote:
            paused = True

            def __getattr__(self, name):
                return getattr(remote, name)

            def core_registers(self, evidence):
                nonlocal dynamic_stack
                registers = remote.core_registers(evidence)
                if registers["pc"] == panic:
                    sp = registers["sp"]
                    entry.require(sp % 16 == 0 and sp + 4096 < 1 << 64,
                                  "invalid actual diagnostic stack pointer")
                    dynamic_stack = (sp, sp + 4096)
                    record["additional_read_window"] = {
                        "start": hex(sp), "end_exclusive": hex(sp + 4096),
                        "source": "actual stopped CPU SP; GDB virtual reads must succeed"}
                return registers

            def request(self, command):
                if command != "c":
                    return remote.request(command)
                while True:
                    self.paused = False
                    stopped = remote.request("c")
                    self.paused = stopped.startswith(("T05", "S05"))
                    if not self.paused:
                        return stopped
                    if security is not None:
                        pc = security_registration.register(remote, "pc")
                        try:
                            handled = security.consume(remote, pc)
                        finally:
                            self.paused = security.paused
                        if handled:
                            continue
                    if pthread is not None:
                        pc = pthread_registration.register(remote, "pc")
                        try:
                            handled = pthread.consume(remote, pc)
                        finally:
                            self.paused = pthread.paused
                        if handled:
                            continue
                    if userspace is not None:
                        pc = userspace_handoff.register(remote, "pc")
                        try:
                            handled = userspace.consume(remote, pc)
                        finally:
                            self.paused = userspace.paused
                        if handled:
                            continue
                    registers = remote.core_registers({})
                    pc = registers["pc"]
                    if pc not in watches:
                        return stopped
                    entry.require(len(events) < 16, "too many lifecycle observations")
                    event = {"entry": watches[pc], "registers":
                             {name: hex(value) for name, value in registers.items()}}
                    is_vm = watches[pc] in ("_arm_vm_prot_finalize", "_arm_vm_prot_finalize.return")
                    if watches[pc] == "_arm_vm_prot_finalize":
                        vm_readback("before")
                        returning = registers["x30"]
                        entry.require(any(start <= returning < end for start, end in vm_code_ranges)
                                      and returning % 4 == 0, "VM finalizer return address leaves native code")
                        entry.require(returning not in watches and returning != panic,
                                      "VM finalizer return watch conflicts")
                        entry.require(remote.request(f"Z1,{returning:x},4") == "OK", "VM return breakpoint rejected")
                        watches[returning] = "_arm_vm_prot_finalize.return"
                        installed.add(returning)
                    elif watches[pc] == "_arm_vm_prot_finalize.return":
                        vm_readback("after")
                        evidence = record["vm_finalization"]
                        evidence["verification"] = vm_snapshot.verify_final(
                            evidence["before"]["snapshot"], evidence["after"]["snapshot"])
                        evidence["return_observed"] = True
                    for name, size in (() if is_vm else (("_prng_ready", 4),
                                       ("_source_corecrypto14_original_kmod", 8),
                                       ("_source_corecrypto14_original_state", 4),
                                       ("_source_corecrypto14_status", 4))):
                        event[name] = actual_bounded_read(remote, int(symbols[name], 16),
                                                         size, window, alignment=size)
                    if watches[pc] == "_source_corecrypto14_start_once":
                        event["module_record"] = actual_bounded_read(
                            remote, registers["x0"], 196, window, alignment=4)
                    events.append(event)
                    entry.require(remote.request(f"z1,{pc:x},4") == "OK",
                                  "lifecycle breakpoint removal failed")
                    installed.remove(pc)
                    self.paused = False
                    step = remote.request("s")
                    self.paused = step.startswith(("T05", "S05"))
                    entry.require(self.paused, "lifecycle instruction step failed")
                    if is_vm:
                        del watches[pc]
                    else:
                        entry.require(remote.request(f"Z1,{pc:x},4") == "OK",
                                      "lifecycle breakpoint reinstall failed")
                        installed.add(pc)

        proxy = WatchingRemote()
        try:
            if security is not None:
                security.install(remote)
            if pthread is not None:
                pthread.install(remote)
            if userspace is not None:
                userspace.install(remote)
            for address in watches:
                entry.require(remote.request(f"Z1,{address:x},4") == "OK",
                              "lifecycle breakpoint rejected")
                installed.add(address)
            entry.bounded_memory_read = diagnostic_read
            actual_observe_debugger(proxy, target, window, record)
            slots = record.get("memory", {}).get("va_list_slots", {})
            if proxy.paused and slots.get("status") == "complete":
                raw = bytes.fromhex(slots["data_hex"])
                # The long synchronous-exception format's fourth slot is the
                # saved state pointer. Retain raw bytes; do not assume a layout.
                fmt = record["memory"]["panic_format"].get("text_utf8", "")
                if fmt.startswith("%s at pc 0x%016llx, lr 0x%016llx (saved state: %p") and len(raw) >= 32:
                    saved = int.from_bytes(raw[24:32], "little")
                    record["exception_saved_state"] = diagnostic_read(
                        remote, saved, 384, window, alignment=16)
            if args.read_msgbuf and proxy.paused and not (userspace is not None and record.get("error")):
                # Kernel log text, not proof of any device state: it is what
                # XNU printed before the stop, read once at the stop.
                text, evidence = read_message_buffer(remote, int(symbols["_msgbufp"], 16), entry.require)
                (args.output / "msgbuf.txt").write_bytes(text)
                record["message_buffer"] = dict(evidence, path="msgbuf.txt")
        finally:
            entry.bounded_memory_read = actual_bounded_read
            # An owned stop can fail inside request("c"), before the inner
            # observer learns that the proxy is paused. Keep its failed receipt.
            if ((pthread is not None or userspace is not None) and proxy.paused
                    and record.get("breakpoint_installed")
                    and not record.get("breakpoint_removed")
                    and "cleanup_error" not in record
                    and time.monotonic() < remote.deadline):
                try:
                    reply = remote.request(f"z1,{panic:x},4")
                    record["breakpoint_remove_response"] = reply[:64]
                    entry.require(reply == "OK", "QEMU could not remove debugger breakpoint")
                    record["breakpoint_removed"] = True
                except (entry.EntryError, OSError, ValueError) as exc:
                    record["cleanup_error"] = f"{type(exc).__name__}: {exc}"
            try:
                if security is not None:
                    security.paused = proxy.paused
                    security.cleanup(remote)
                if pthread is not None:
                    pthread.paused = proxy.paused
                    pthread.cleanup(remote)
                if userspace is not None:
                    userspace.paused = proxy.paused
                    primary_error = sys.exc_info()[1]
                    try:
                        userspace.cleanup(remote)
                    except (entry.EntryError, OSError, ValueError) as exc:
                        record["userspace_cleanup_error"] = f"{type(exc).__name__}: {exc}"
                        if primary_error is None and not record.get("error"):
                            raise
            finally:
                if proxy.paused and time.monotonic() < remote.deadline:
                    for address in sorted(installed):
                        entry.require(remote.request(f"z1,{address:x},4") == "OK",
                                      "lifecycle final breakpoint removal failed")
                        installed.remove(address)
                record["lifecycle_breakpoints_removed"] = not installed

    entry.validate_inputs = validate_collection
    entry.debugger_target = debugger_target
    entry.STRING_LIMIT = 1024  # Fixed bound including the complete synchronous-exception register format.
    entry.observe_debugger = observe_lifecycle
    strict, _ = collection(candidate.read_bytes())
    runtime = runtime_options(args, strict["metadata"]["load_contract"])
    invocation = SimpleNamespace(output=args.output, kernel=candidate,
        loaded_image=args.loaded_image, loader_report=args.loader_report,
        timeout=args.timeout, host_tool_timeout=args.host_tool_timeout,
        seed_file=args.seed_file, debugger_snapshot=not args.launchd_session,
        launchd_session=args.launchd_session, session_scanout=args.session_scanout,
        defer_report=args.launchd_session, require_syslog_reply=args.require_syslog_reply,
        ramdisk=args.ramdisk, trust_cache=args.trust_cache, ufs_lun0=args.ufs_lun0,
        owner_root_manifest=args.owner_root_manifest,
        clang=args.clang, linker=args.linker, objcopy=args.objcopy, qemu=args.qemu,
        **runtime)
    budget = 300 if args.userspace_window else 720 if args.heartbeat_window else 60
    report = entry.run(invocation, timeout_limit=budget)
    report["schema"] = "route-a-fileset-runtime-v1"
    report["scope"] = f"ordinary MH_FILESET execution in QEMU {runtime['machine']} with synthetic firmware inputs"
    report["adapter"] = dict(path=str(Path(__file__).resolve()), sha256=before, unchanged=False)
    report["adapter_inputs"] = protected_adapters
    report["adapter_inputs_unchanged"] = False
    try:
        report["adapter"]["unchanged"] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest() == before
        report["adapter_inputs_unchanged"] = all(entry.identity(Path(record["path"])) == record
                                                  for record in protected_adapters)
    except OSError as exc:
        report["adapter_recheck_error"] = type(exc).__name__
    if not report["adapter"]["unchanged"] or not report["adapter_inputs_unchanged"]:
        report.update(status="failed", error="collection adapter inputs changed during observation")
        report.pop("launchd_session", None)
    report["kernel_executed"] = report.get("qemu_kernel_entry_executed", False)
    if args.observe_security_registration:
        observed = report.get("debugger_snapshot", {}).get("security_registration", {})
        observed["input_identity_valid"] = bool(report.get("input_recheck", {}).get("unchanged")
            and report["adapter"]["unchanged"] and report["adapter_inputs_unchanged"])
        report["security_registration"] = observed
    if args.observe_pthread_registration:
        observed = report.get("debugger_snapshot", {}).get("pthread_registration", {})
        observed["input_identity_valid"] = bool(report.get("input_recheck", {}).get("unchanged")
            and report["adapter"]["unchanged"] and report["adapter_inputs_unchanged"])
        report["pthread_registration"] = observed
    if args.observe_userspace_handoff:
        observed = report.get("debugger_snapshot", {}).get("userspace_handoff", {})
        observed["input_identity_valid"] = bool(report.get("input_recheck", {}).get("unchanged")
            and report["adapter"]["unchanged"] and report["adapter_inputs_unchanged"])
        report["userspace_handoff"] = observed
    report["os_boot_verified"] = False
    report["userland_execution_observed"] = False
    (args.output / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({key: report.get(key) for key in
        ("status", "error", "kernel_executed", "debugger_snapshot", "exception", "launchd_session")}, indent=2))
    return int(report["status"] == "failed")


if __name__ == "__main__":
    raise SystemExit(main())
