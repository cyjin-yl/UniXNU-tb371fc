#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Read-only 4 KiB-sector GPT partition-slice validator and synthetic fixture builder.

Used by qemu_check.py --ufs-part-guid (read-only validation of attached UFS LUN0
images before launching QEMU) and host/C unit tests. Never touches physical devices.
"""
from dataclasses import dataclass
from pathlib import Path
import struct
import uuid
import zlib

SECTOR_BYTES = 4096
GPT_MIN_HEADER_BYTES = 92
GPT_ENTRY_BYTES = 128
GPT_MAX_ENTRIES = 1024
GPT_MAX_ENTRY_BYTES = 1024

# Standard Apple APFS GPT partition type GUID and Linux/Android filesystem GUIDs.
APFS_TYPE_GUID = uuid.UUID("7C3457EF-0000-11AA-AA11-00306543ECAC")
LINUX_DATA_TYPE_GUID = uuid.UUID("0FC63DAF-8483-4772-8E79-3D69D8477DE4")


def crc32(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def uuid_to_gpt_bytes(value) -> bytes:
    """Convert a UUID or canonical UUID string into UEFI mixed-endian 16 bytes."""
    parsed = value if isinstance(value, uuid.UUID) else uuid.UUID(str(value))
    if parsed.int == 0:
        raise ValueError("all-zero GPT GUID is not allowed")
    return parsed.bytes_le


def gpt_bytes_to_uuid_str(raw: bytes) -> str:
    if len(raw) != 16:
        raise ValueError("GPT GUID must be 16 bytes")
    return str(uuid.UUID(bytes_le=raw)).upper()


def parse_lba_range(spec: str) -> tuple[int, int]:
    """Parse strict base-10 "<start_lba>:<block_count>" (start >= 2, count >= 1)."""
    if not isinstance(spec, str) or spec.count(":") != 1:
        raise ValueError(f"invalid LBA range {spec!r}: expected <start>:<count>")
    left, right = spec.split(":", 1)
    if not (left.isascii() and left.isdigit() and right.isascii() and right.isdigit()):
        raise ValueError(f"invalid LBA range {spec!r}: non-decimal fields")
    start, count = int(left), int(right)
    if start < 2 or count < 1 or start + count >= (1 << 64):
        raise ValueError(f"invalid LBA range {spec!r}: out of valid GPT LBA bounds")
    return start, count


@dataclass(frozen=True)
class GptPartitionSpec:
    name: str
    unique_guid: uuid.UUID
    first_lba: int
    payload: bytes
    type_guid: uuid.UUID = APFS_TYPE_GUID
    attributes: int = 0

    @property
    def block_count(self) -> int:
        if not self.payload or len(self.payload) % SECTOR_BYTES != 0:
            raise ValueError(f"partition {self.name!r} payload must be non-empty 4 KiB blocks")
        return len(self.payload) // SECTOR_BYTES

    @property
    def last_lba(self) -> int:
        return self.first_lba + self.block_count - 1


def build_gpt_disk_image(
    partitions: list[GptPartitionSpec],
    *,
    total_blocks: int | None = None,
    disk_guid: uuid.UUID | None = None,
    num_entries: int = 128,
) -> bytes:
    """Build a synthetic 4 KiB-sector raw disk image with PMBR + primary/backup GPT."""
    if not (1 <= num_entries <= GPT_MAX_ENTRIES):
        raise ValueError("num_entries out of range")
    entry_array_bytes = num_entries * GPT_ENTRY_BYTES
    entry_sectors = (entry_array_bytes + SECTOR_BYTES - 1) // SECTOR_BYTES
    first_usable_lba = 2 + entry_sectors

    max_end = first_usable_lba
    for part in partitions:
        if part.first_lba < first_usable_lba:
            raise ValueError(f"partition {part.name!r} starts before first_usable_lba={first_usable_lba}")
        if part.last_lba + 1 > max_end:
            max_end = part.last_lba + 1

    min_total = max_end + entry_sectors + 1
    blocks = min_total if total_blocks is None else total_blocks
    if blocks < min_total:
        raise ValueError(f"total_blocks={blocks} too small (need >= {min_total})")

    alternate_lba = blocks - 1
    last_usable_lba = alternate_lba - entry_sectors - 1
    backup_entry_lba = alternate_lba - entry_sectors
    if last_usable_lba < first_usable_lba:
        raise ValueError("no usable LBAs in synthetic GPT image")

    disk = bytearray(blocks * SECTOR_BYTES)

    # LBA 0: Protective MBR (single 0xEE partition starting at LBA 1).
    pmbr_size = min(blocks - 1, 0xFFFFFFFF)
    struct.pack_into(
        "<B3sB3sII",
        disk,
        446,
        0x00,
        b"\x00\x02\x00",
        0xEE,
        b"\xFF\xFF\xFF",
        1,
        pmbr_size,
    )
    disk[510] = 0x55
    disk[511] = 0xAA

    # Partition entry array + partition payloads.
    entries = bytearray(entry_array_bytes)
    for idx, part in enumerate(partitions):
        if part.last_lba > last_usable_lba:
            raise ValueError(f"partition {part.name!r} exceeds last_usable_lba={last_usable_lba}")
        off = idx * GPT_ENTRY_BYTES
        entries[off : off + 16] = uuid_to_gpt_bytes(part.type_guid)
        entries[off + 16 : off + 32] = uuid_to_gpt_bytes(part.unique_guid)
        struct.pack_into("<QQQ", entries, off + 32, part.first_lba, part.last_lba, part.attributes)
        utf16 = part.name.encode("utf-16le")[:72]
        entries[off + 56 : off + 56 + len(utf16)] = utf16
        byte_off = part.first_lba * SECTOR_BYTES
        disk[byte_off : byte_off + len(part.payload)] = part.payload

    array_crc = crc32(bytes(entries))
    disk_guid_bytes = uuid_to_gpt_bytes(
        disk_guid or uuid.UUID("A1B2C3D4-E5F6-4708-9A0B-1C2D3E4F5061")
    )

    def make_header(my_lba: int, alt_lba: int, part_lba: int) -> bytes:
        hdr = bytearray(GPT_MIN_HEADER_BYTES)
        struct.pack_into(
            "<8sIIIIQQQQ16sQIII",
            hdr,
            0,
            b"EFI PART",
            0x00010000,
            GPT_MIN_HEADER_BYTES,
            0,
            0,
            my_lba,
            alt_lba,
            first_usable_lba,
            last_usable_lba,
            disk_guid_bytes,
            part_lba,
            num_entries,
            GPT_ENTRY_BYTES,
            array_crc,
        )
        struct.pack_into("<I", hdr, 16, crc32(bytes(hdr)))
        return bytes(hdr)

    # Primary GPT header (LBA 1) and primary entry array (LBA 2..).
    primary_hdr = make_header(1, alternate_lba, 2)
    disk[SECTOR_BYTES : SECTOR_BYTES + len(primary_hdr)] = primary_hdr
    disk[2 * SECTOR_BYTES : 2 * SECTOR_BYTES + len(entries)] = entries

    # Backup entry array and backup GPT header (alternate_lba).
    disk[backup_entry_lba * SECTOR_BYTES : backup_entry_lba * SECTOR_BYTES + len(entries)] = entries
    backup_hdr = make_header(alternate_lba, 1, backup_entry_lba)
    disk[alternate_lba * SECTOR_BYTES : alternate_lba * SECTOR_BYTES + len(backup_hdr)] = backup_hdr
    return bytes(disk)


def inspect_gpt_partition(image_path: Path, part_guid: str) -> dict:
    """Strictly validate a 4 KiB-sector GPT raw image and locate `part_guid` (read-only)."""
    target_raw = uuid_to_gpt_bytes(part_guid)
    canonical = gpt_bytes_to_uuid_str(target_raw)
    size = image_path.stat().st_size
    if size < 6 * SECTOR_BYTES or size % SECTOR_BYTES != 0:
        raise ValueError("GPT UFS image must be at least 6 whole 4 KiB blocks")
    lun_blocks = size // SECTOR_BYTES

    with image_path.open("rb") as f:
        lba0 = f.read(SECTOR_BYTES)
        if len(lba0) != SECTOR_BYTES or lba0[510:512] != b"\x55\xAA":
            raise ValueError("invalid protective MBR signature")
        ee_count = 0
        for i in range(4):
            rec = lba0[446 + i * 16 : 446 + (i + 1) * 16]
            os_type = rec[4]
            start_lba, size_lba = struct.unpack_from("<II", rec, 8)
            if os_type == 0xEE:
                if ee_count != 0 or start_lba != 1 or size_lba == 0:
                    raise ValueError("invalid protective MBR 0xEE entry")
                if size_lba != 0xFFFFFFFF and size_lba > lun_blocks - 1:
                    raise ValueError("protective MBR size exceeds image length")
                ee_count += 1
            elif os_type == 0:
                if start_lba != 0 or size_lba != 0:
                    raise ValueError("non-empty zero-type MBR entry")
            else:
                raise ValueError("hybrid or non-protective MBR entry rejected")
        if ee_count != 1:
            raise ValueError("missing protective MBR 0xEE entry")

        lba1 = bytearray(f.read(SECTOR_BYTES))
        if len(lba1) != SECTOR_BYTES or bytes(lba1[:8]) != b"EFI PART":
            raise ValueError("invalid GPT header signature")
        revision, header_size, stored_hdr_crc, reserved = struct.unpack_from("<4I", lba1, 8)
        if revision != 0x00010000 or not (GPT_MIN_HEADER_BYTES <= header_size <= SECTOR_BYTES) or reserved != 0:
            raise ValueError("invalid GPT header revision, size, or reserved field")
        lba1[16:20] = b"\x00\x00\x00\x00"
        if crc32(bytes(lba1[:header_size])) != stored_hdr_crc:
            raise ValueError("GPT header CRC32 mismatch")

        my_lba, alt_lba, first_usable, last_usable = struct.unpack_from("<4Q", lba1, 24)
        part_entry_lba = struct.unpack_from("<Q", lba1, 72)[0]
        num_entries, entry_size, stored_array_crc = struct.unpack_from("<3I", lba1, 80)
        if (
            my_lba != 1
            or not (1 < alt_lba < lun_blocks)
            or not (2 <= first_usable <= last_usable < alt_lba)
            or not (2 <= part_entry_lba < first_usable)
            or not (1 <= num_entries <= GPT_MAX_ENTRIES)
            or not (GPT_ENTRY_BYTES <= entry_size <= GPT_MAX_ENTRY_BYTES)
            or (entry_size & (entry_size - 1)) != 0
        ):
            raise ValueError("GPT header geometry out of bounds")

        array_bytes = num_entries * entry_size
        array_sectors = (array_bytes + SECTOR_BYTES - 1) // SECTOR_BYTES
        if array_sectors > first_usable - part_entry_lba or part_entry_lba + array_sectors > lun_blocks:
            raise ValueError("GPT partition entry array overlaps usable area or exceeds disk")

        f.seek(part_entry_lba * SECTOR_BYTES)
        raw_array = f.read(array_bytes)
        if len(raw_array) != array_bytes or crc32(raw_array) != stored_array_crc:
            raise ValueError("GPT partition entry array CRC32 mismatch")

    active = []
    matches = []
    for idx in range(num_entries):
        entry = raw_array[idx * entry_size : (idx + 1) * entry_size]
        type_raw = entry[0:16]
        if type_raw == b"\x00" * 16:
            continue
        uniq_raw = entry[16:32]
        if uniq_raw == b"\x00" * 16:
            raise ValueError("active GPT entry has all-zero unique GUID")
        first_lba, last_lba = struct.unpack_from("<2Q", entry, 32)
        if first_lba < first_usable or last_lba > last_usable or first_lba > last_lba:
            raise ValueError("active GPT entry out of usable LBA bounds")
        active.append((idx, uniq_raw, type_raw, first_lba, last_lba))
        if uniq_raw == target_raw:
            matches.append((idx, uniq_raw, type_raw, first_lba, last_lba))

    if len(matches) == 0:
        raise ValueError(f"GPT partition GUID {canonical} not found")
    if len(matches) > 1:
        raise ValueError(f"duplicate GPT partition GUID {canonical}")

    m_idx, _, m_type, m_first, m_last = matches[0]
    for idx, uniq_raw, _, first_lba, last_lba in active:
        if idx == m_idx:
            continue
        if not (last_lba < m_first or first_lba > m_last):
            raise ValueError(f"GPT partition {canonical} overlaps partition index {idx}")
        if uniq_raw == target_raw:
            raise ValueError(f"duplicate GPT partition GUID {canonical}")

    block_count = m_last - m_first + 1
    return {
        "part_guid": canonical,
        "type_guid": gpt_bytes_to_uuid_str(m_type),
        "partition_index": m_idx,
        "start_lba": m_first,
        "block_count": block_count,
        "byte_offset": m_first * SECTOR_BYTES,
        "byte_length": block_count * SECTOR_BYTES,
        "lun_block_count": lun_blocks,
    }
