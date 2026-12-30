"""Search the RAM of the running QEMU guest for a pattern and print the text around each find.

    guest_memory.py REGEX [BYTES AFTER]

It needs no shell in the guest and does not stop it. Log lines, launchd's messages and the answers between two processes stay in memory
for a while. Example: the reason why a sandboxed program stops in libsecinit is in secinitd's answer:

    guest_memory.py 'SECINITD_REPLY_MESSAGE_FAILURE_REASON' 200
"""
import os
import re
import subprocess
import sys

CHUNK = 1 << 26


def printable(data):
    return re.sub(rb"[^\x20-\x7e]+", b"~", data).decode()


def main():
    pattern = re.compile(sys.argv[1].encode())
    after = int(sys.argv[2]) if len(sys.argv) > 2 else 200
    process = int(subprocess.check_output(["pgrep", "-x", "qemu-system-aar"]).split()[0])
    memory = os.open(f"/proc/{process}/mem", os.O_RDONLY)
    seen = set()
    with open(f"/proc/{process}/maps") as maps:
        areas = [line.split()[:2] for line in maps]
    for area, access in areas:
        start, end = (int(x, 16) for x in area.split("-"))
        if end - start < 1 << 30 or "rw" not in access:         # the guest's RAM is one large mapping
            continue
        for at in range(start, end, CHUNK):
            try:
                data = os.pread(memory, min(CHUNK, end - at), at)
            except OSError:
                continue
            for found in pattern.finditer(data):
                text = printable(data[max(0, found.start() - after // 4):found.end() + after])
                key = re.sub(r"[0-9a-fx]{4,}", "#", text)[:120]
                if key not in seen:
                    seen.add(key)
                    print("*", text, flush=True)


if __name__ == "__main__":
    main()
