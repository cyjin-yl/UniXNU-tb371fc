"""Read the observed ordinary 4 KiB XNU page-table contract without writes."""
import struct

GLOBALS = ("_cpu_tte", "_cpu_ttep", "_ptov_table", "_gPhysBase", "_gVirtBase", "_real_phys_size")
PAGE, PA_MASK = 4096, 0x0000fffffffff000
HINT, PXN, UXN = 1 << 52, 1 << 53, 1 << 54


def require(value, message):
    if not value:
        raise ValueError(message)


def snapshot(read, symbols, geometry):
    """read() must retain every bounded GDB reply and return exact bytes."""
    def word(address, reason):
        return struct.unpack("<Q", read(address, 8, reason))[0]

    values = {name: word(symbols[name], "named native global " + name)
              for name in GLOBALS if name != "_ptov_table"}
    rows = struct.unpack("<24Q", read(symbols["_ptov_table"], 192, "actual eight-entry ptov_table"))
    aperture = []
    for i in range(0, len(rows), 3):
        pa, va, size = rows[i:i + 3]
        if not size:
            break
        require(pa + size < 1 << 64 and va + size < 1 << 64, "physical aperture overflows")
        aperture.append((pa, va, size))

    def phystokv(pa):
        for start, va, size in aperture:
            if start <= pa and pa + PAGE <= start + size:
                return va + pa - start
        start, size = values["_gPhysBase"], values["_real_phys_size"]
        require(start <= pa and pa + PAGE <= start + size < 1 << 64,
                "page-table page is outside observed physical apertures")
        return values["_gVirtBase"] + pa - start

    root = values["_cpu_tte"]
    require(root == phystokv(values["_cpu_ttep"]), "virtual and physical page-table roots disagree")
    tables = {}

    def table(va):
        require(va % PAGE == 0, "page-table pointer is unaligned")
        if va not in tables:
            require(len(tables) < 32, "page-table readback exceeds its fixed table bound")
            data = b"".join(read(va + at, 1024, "observed page-table page") for at in range(0, PAGE, 1024))
            tables[va] = struct.unpack("<512Q", data)
        return tables[va]

    def leaf(va):
        l1 = table(root)[(va >> 30) & 0xff]
        require(l1 & 3 == 3, "L1 descriptor is not a present table")
        l2_table = phystokv(l1 & PA_MASK)
        l2_index = (va >> 21) & 0x1ff
        l2 = table(l2_table)[l2_index]
        if l2 & 3 == 1:
            descriptor, level, slot = l2, 2, l2_table + 8 * l2_index
            physical = (l2 & 0x0000ffffffe00000) + (va & 0x1fffff)
        else:
            require(l2 & 3 == 3, "L2 descriptor is not a present block or table")
            l3_table = phystokv(l2 & PA_MASK)
            l3_index = (va >> 12) & 0x1ff
            descriptor, level, slot = table(l3_table)[l3_index], 3, l3_table + 8 * l3_index
            require(descriptor & 3 == 3, "L3 descriptor is not a present page")
            physical = (descriptor & PA_MASK) + (va & 0xfff)
        require(physical == values["_gPhysBase"] + va - values["_gVirtBase"],
                "collection page no longer maps its actual loaded physical bytes")
        return dict(va=hex(va), descriptor=hex(descriptor), level=level, slot=hex(slot),
                    physical=hex(physical), ap=(descriptor >> 6) & 3,
                    pxn=bool(descriptor & PXN), uxn=bool(descriptor & UXN), hint=bool(descriptor & HINT))

    start, end, native_start, native_end = (geometry[k] for k in
                                          ("start", "end", "native_start", "native_end"))
    require(start <= native_start < native_end <= end and
            not (start | end | native_start | native_end) & (PAGE - 1) and
            (end - start) // PAGE <= 8192, "unsupported observed collection text geometry")
    pages = []
    for va in range(start, end, PAGE):
        page = leaf(va)
        page["part"] = "prefix" if va < native_start else "native" if va < native_end else "suffix"
        pages.append(page)
    return dict(globals={k: hex(v) for k, v in values.items()},
                apertures=[dict(physical=hex(p), virtual=hex(v), size=hex(s)) for p, v, s in aperture],
                geometry={k: hex(v) for k, v in geometry.items()}, table_count=len(tables), pages=pages)


def verify_final(before, after):
    require(before["geometry"] == after["geometry"], "finalization changed collection geometry")
    require(len(before["pages"]) == len(after["pages"]), "page readback coverage differs")
    native = hinted = 0
    for old, new in zip(before["pages"], after["pages"]):
        require(old["va"] == new["va"] and old["physical"] == new["physical"],
                "finalization changed physical page ownership")
        require(new["ap"] == 2 and new["pxn"] and new["uxn"], "coalesced page is not RNX after finalization")
        if new["part"] == "native":
            require(old["descriptor"] == new["descriptor"] and old["level"] == new["level"],
                    "native text descriptor changed during finalization")
            native += 1
            hinted += int(new["hint"])
    return dict(all_coalesced_pages_rnx=True, native_descriptors_unchanged=True,
                checked_pages=len(after["pages"]), native_pages=native, preserved_hinted_pages=hinted)
