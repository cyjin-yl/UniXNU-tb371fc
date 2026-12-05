"""Read-only Image4/AMFI registration observations for an actual collection.

Addresses come from the embedded native symbol table and member sections. A
registration is observed only after its real call returns and publishes the
interface. This module does not validate signatures or manufacture providers.
"""
import re
import time

import probe_route_a_qemu_entry as entry
import route_a_fileset_image as image


IMAGE4 = "com.apple.security.AppleImage4"
AMFI = "com.apple.driver.AppleMobileFileIntegrity"
NATIVE = "com.apple.kernel"
FUNCTIONS = ("_img4_interface_register", "_amfi_interface_register",
             "_trust_cache_runtime_init")
CELLS = ("_img4if", "_amfi")
REGISTERS = {"x0": (0, 8), "x30": (30, 8), "pc": (32, 8), "cpsr": (33, 4)}


def register(remote, name):
    """Use the core layout already checked by the shared entry observer."""
    entry.require(name in REGISTERS, "unsupported security observer register")
    number, size = REGISTERS[name]
    reply = remote.request(f"p{number:x}")
    entry.require(len(reply) == size * 2 and re.fullmatch(r"[0-9a-fA-F]+", reply),
                  "invalid selected security register reply: " + name)
    return int.from_bytes(bytes.fromhex(reply), "little")


class Contract:
    def __init__(self, data, root, native, records):
        self.data = data
        self.members = {name: image.member(data, root, name) for name in root.entries}
        entry.require(IMAGE4 in self.members, "security observation requires the actual AppleImage4 member")
        self.symbols = {}
        for name in (*FUNCTIONS, *CELLS):
            found = [r for r in records if r["name"] == name and r["n_type"] & 0x0e == 0x0e]
            entry.require(len(found) == 1, "security observer symbol absent or ambiguous: " + name)
            symbol = found[0]
            entry.require(0 < symbol["n_sect"] <= len(native.sections), "security symbol section is invalid")
            section = native.sections[symbol["n_sect"] - 1]
            size = 4 if name in FUNCTIONS else 8
            address = symbol["value"]
            entry.require(section["addr"] <= address and address + size <= section["addr"] + section["size"],
                          "security symbol leaves its declared section")
            entry.require(bool(section["flags"] & 0x80000400) == (name in FUNCTIONS),
                          "security symbol code/data section differs")
            entry.require(address % size == 0, "security symbol alignment differs")
            if name in FUNCTIONS:
                native.offset(address, size)
            self.symbols[name] = address
        entry.require(len(set(self.symbols.values())) == len(self.symbols), "security observer symbols alias")

    def owner(self, address, size, *, code):
        entry.require(address > 0 and 0 < size and address + size <= 1 << 64,
                      "invalid security observation pointer")
        owners = [(name, item) for name, item in self.members.items()
                  if any(s["addr"] <= address and address + size <= s["addr"] + s["size"]
                         and bool(s["flags"] & 0x80000400) == code for s in item.sections)]
        entry.require(len(owners) == 1, "security pointer has no unique member section")
        name, item = owners[0]
        # Published native interface copies may live in declared zero-fill
        # data. Code still needs bytes in the input for instruction comparison.
        if code:
            item.offset(address, size)
        return name, item

    def instruction(self, address):
        entry.require(address % 4 == 0, "security return address is unaligned")
        _, item = self.owner(address, 4, code=True)
        at = item.offset(address, 4)
        return self.data[at:at + 4].hex()

    def receipt(self):
        return {"symbols": {name: hex(address) for name, address in self.symbols.items()},
                "entry_instructions": {name: self.instruction(self.symbols[name]) for name in FUNCTIONS},
                "image4_provider": IMAGE4, "amfi_provider_present": AMFI in self.members,
                "address_source": "actual native nlist definitions and fileset member sections"}


class Observer:
    def __init__(self, contract, window, record, read=entry.bounded_memory_read):
        self.contract, self.window, self.record, self.read = contract, window, record, read
        self.watches = {contract.symbols[name]: {"name": name} for name in FUNCTIONS}
        self.installed, self.paused = set(), True
        record.update(schema="route-a-security-registration-observation-v1", status="observing",
                      contract=contract.receipt(), events=[], breakpoints_removed=False,
                      image4_registration_observed=False, amfi_registration_return_observed=False,
                      interfaces_available_at_trust_cache=False,
                      trust_cache_runtime_init_return_observed=False,
                      scope="real interface publication and initialization control flow; no signature-validation or OS-boot qualification")

    def install(self, remote):
        for address in self.watches:
            self._add(remote, address)

    def _add(self, remote, address):
        entry.require(address not in self.installed, "security breakpoint already installed")
        entry.require(remote.request(f"Z1,{address:x},4") == "OK", "security breakpoint rejected")
        self.installed.add(address)

    def _remove(self, remote, address):
        entry.require(remote.request(f"z1,{address:x},4") == "OK", "security breakpoint removal rejected")
        self.installed.remove(address)

    def _memory(self, remote, address, size, event):
        result = self.read(remote, address, size, self.window, alignment=min(size, 8))
        event.setdefault("reads", []).append(result)
        entry.require(result["status"] == "complete", "security interface read was incomplete")
        return bytes.fromhex(result["data_hex"])

    def _cell(self, remote, name, event):
        value = int.from_bytes(self._memory(remote, self.contract.symbols[name], 8, event), "little")
        event.setdefault("interfaces", {})[name] = hex(value)
        return value

    def _table(self, remote, address, event, expected=None):
        entry.require(address % 8 == 0, "security interface table is unaligned")
        owner, _ = self.contract.owner(address, 8, code=False)
        if expected is not None:
            entry.require(owner == expected, "interface argument is outside its actual provider")
        prefix = self._memory(remote, address, 8, event).hex()
        result = {"address": hex(address), "member": owner, "prefix_8_bytes": prefix,
                  "scope": "bounded table identity; does not infer a complete ABI from the prefix"}
        event.setdefault("tables", []).append(result)
        return result

    def _interfaces(self, remote, event):
        values = {name: self._cell(remote, name, event) for name in CELLS}
        if values["_img4if"]:
            self._table(remote, values["_img4if"], event, IMAGE4)
        if values["_amfi"]:
            # The native AMFI registration implementation can copy the incoming
            # table. Its published pointer need not equal the provider argument.
            self._table(remote, values["_amfi"], event)
        return values

    def consume(self, remote, pc):
        """Consume only owned stops, preserving every event before validation."""
        self.paused = True
        if pc not in self.watches:
            return False
        target = self.watches[pc]
        event = {"entry": target["name"], "pc": hex(pc), "verified": False}
        self.record["events"].append(event)
        try:
            entry.require(len(self.record["events"]) <= 6, "too many security lifecycle observations")
            cpsr = register(remote, "cpsr")
            event["cpsr"] = hex(cpsr)
            entry.require(cpsr & 0x1f in (4, 5), "security breakpoint is outside EL1")
            expected = self.contract.instruction(pc)
            instruction = self._memory(remote, pc, 4, event).hex()
            entry.require(instruction == expected, "security watched instruction changed")
            name = target["name"]
            if name in FUNCTIONS:
                returning = register(remote, "x30")
                event["return_address"] = hex(returning)
                self.contract.instruction(returning)
                entry.require(returning not in self.watches, "security return breakpoint conflicts")
                next_target = {"name": name + ".return", "entry_event": event}
                if name != "_trust_cache_runtime_init":
                    argument = register(remote, "x0")
                    event["argument"] = hex(argument)
                    provider = IMAGE4 if name == "_img4_interface_register" else AMFI
                    next_target["table"] = self._table(remote, argument, event, provider)
                    cell = "_img4if" if provider == IMAGE4 else "_amfi"
                    next_target.update(argument=argument, before=self._cell(remote, cell, event))
                else:
                    values = self._interfaces(remote, event)
                    self.record["interfaces_available_at_trust_cache"] = all(values.values())
                    if all(values.values()):
                        self.record["status"] = "interfaces_available_at_trust_cache"
                self.watches[returning] = next_target
                self._add(remote, returning)
            elif name == "_img4_interface_register.return":
                published = self._cell(remote, "_img4if", event)
                entry.require(target["before"] == 0 and published == target["argument"],
                              "Image4 did not publish the actual registration argument")
                table = self._table(remote, published, event, IMAGE4)
                entry.require(table == target["table"], "Image4 table identity changed during registration")
                self.record.update(image4_registration_observed=True, status="image4_registered")
            elif name == "_amfi_interface_register.return":
                published = self._cell(remote, "_amfi", event)
                entry.require(published != 0, "AMFI returned without publishing an interface")
                self._table(remote, published, event)
                self.record["amfi_registration_return_observed"] = True
            else:
                entry.require(name == "_trust_cache_runtime_init.return", "unknown security lifecycle event")
                values = self._interfaces(remote, event)
                entry.require(all(values.values()), "trust-cache initializer returned without both interfaces")
                self.record.update(trust_cache_runtime_init_return_observed=True,
                                   status="trust_cache_initializer_returned")
            event["verified"] = True
            self._remove(remote, pc)
            del self.watches[pc]
            self.paused = False
            stopped = remote.request("s")
            self.paused = stopped.startswith(("T05", "S05"))
            entry.require(self.paused, "security lifecycle instruction step failed")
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
            raise entry.EntryError("security breakpoint cleanup was incomplete")
