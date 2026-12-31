#!/usr/bin/env python3
"""List the services that programs asked launchd for in vain, and who offers them in Apple's image.

In the guest:  log show --last 20m --info --style compact --predicate 'eventMessage CONTAINS "activating connection: mach="
                   OR eventMessage CONTAINS "do a bootstrap look-up"' > FILE
Here:          lost_services.py FILE --library EXTRACTED/System/Library

A service of a daemon that launchd reads later can be in the list too: the first programs ask early.
A name without a plist is mostly an XPC service inside a framework (FRAMEWORK/XPCServices/NAME.xpc).
"""
import argparse
from collections import Counter, defaultdict
from pathlib import Path
import plistlib
import re
from xml.parsers.expat import ExpatError

LINE = re.compile(r" ([^ \[]+)\[(\d+):[0-9a-f]+\].*\[(0x[0-9a-f]+)\] (.*)")


def lost_services(lines):
    """{service: Counter of the programs that asked}. A failure names only the connection; its first line has the service."""
    names, lost = {}, defaultdict(Counter)
    for line in lines:
        found = LINE.search(line)
        if not found:
            continue
        program, connection, text = found[1], (found[2], found[3]), found[4]
        opened = re.search(r"activating connection: .*name=(\S+)", text)
        if opened:
            names[connection] = opened[1]
        elif "do a bootstrap look-up" in text:
            lost[names.get(connection, "unknown")][program] += 1
    return dict(lost)


def offers(library):
    """{service: (plist, program)} of the launchd plists below System/Library."""
    found = {}
    for path in sorted(library.glob("Launch*/*.plist")):
        try:
            job = plistlib.loads(path.read_bytes())
        except (plistlib.InvalidFileException, ExpatError, ValueError):
            continue
        program = job.get("Program") or (job.get("ProgramArguments") or ["?"])[0]
        for service in job.get("MachServices", {}):
            found[service] = (f"{path.parent.name}/{path.name}", program)
    return found


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("log", type=Path)
    parser.add_argument("--library", type=Path, required=True, help="System/Library of the extracted image")
    args = parser.parse_args()
    known = offers(args.library)
    with args.log.open(errors="replace") as lines:
        lost = lost_services(lines)
    for service, programs in sorted(lost.items(), key=lambda item: (-item[1].total(), item[0])):
        plist, program = known.get(service, ("-", "-"))
        print(programs.total(), service, plist, program, ",".join(name for name, _ in programs.most_common(4)), sep="\t")


if __name__ == "__main__":
    main()
