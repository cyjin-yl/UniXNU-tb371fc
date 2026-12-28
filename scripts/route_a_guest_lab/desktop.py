"""Optional Finder and Dock inputs for the lab's cache-cut and root builders."""
import argparse
import json
import os
from pathlib import Path, PurePosixPath
import plistlib
import sys

BUNDLE_IDS = ("com.apple.finder", "com.apple.dock")
SERVICES = "System/Library/CoreServices"


def desktop_inputs(overlay):
    """Use the installed bundle metadata, never a guessed executable or extraction directory."""
    services = overlay / SERVICES
    source = services / "SystemVersion.plist"
    if source.resolve() != source or not source.is_file():
        raise SystemExit("missing regular SystemVersion.plist in overlay")
    version = plistlib.loads(source.read_bytes())
    if version.get("ProductBuildVersion") != "26C5035r":  # Same input as dsc/tr.sh
        raise SystemExit("desktop overlay does not match the guest lab build")

    found = {}
    for app in sorted(services.glob("*.app")):
        info = app / "Contents/Info.plist"
        if info.resolve() != info or not info.is_file():
            continue
        meta = plistlib.loads(info.read_bytes())
        identifier = meta.get("CFBundleIdentifier")
        if identifier not in BUNDLE_IDS:
            continue
        if identifier in found:
            raise SystemExit(f"duplicate bundle {identifier}")
        name = meta.get("CFBundleExecutable")
        if not isinstance(name, str) or not name or Path(name).name != name or name == "..":
            raise SystemExit(f"invalid CFBundleExecutable for {identifier}")
        found[identifier] = (app, app / "Contents/MacOS" / name)

    trees, programs = [], {}
    for identifier in BUNDLE_IDS:
        if identifier not in found:
            raise SystemExit(f"missing bundle {identifier} in CoreServices")
        app, main = found[identifier]
        trees.append("/" + str(app.relative_to(overlay)))
        # Match Overlay.tree and the --tree code classification in make_launchd_root.
        # Helpers and plug-ins need their libraries in the cut cache too.
        for path in sorted(app.rglob("*")):
            if path.is_symlink() or not path.is_file():
                continue
            with path.open("rb") as stream:
                if stream.read(4) in (b"\xca\xfe\xba\xbe", b"\xcf\xfa\xed\xfe"):
                    programs["/" + str(path.relative_to(overlay))] = str(path)
        if str(main) not in programs.values():
            raise SystemExit(f"missing regular Mach-O executable for {identifier}")
    return trees, programs


def cache_args(argv, programs):
    # progs2.txt can already name a program (Dock) in another extraction.
    # Read exactly the bytes which --tree will put through the root builder.
    args = []
    it = iter(argv)
    for arg in it:
        if arg == "--program":
            path = next(it)
            if not path.endswith(tuple(programs)):
                args.extend((arg, path))
        else:
            args.append(arg)
    for path in programs.values():
        args.extend(("--program", path))
    return args


def root_args(argv, overlay, trees, programs):
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--overlay", type=Path, required=True)
    parser.add_argument("--shared-cache", required=True)
    parser.add_argument("--shared-cache-report", type=Path, required=True)
    parser.add_argument("--tree", action="append", default=[])
    parser.add_argument("--copy", action="append", default=[])
    options, _ = parser.parse_known_args(argv)
    if options.overlay.resolve() != overlay:
        raise SystemExit("desktop root and cache must use the same overlay")
    if set(options.copy).intersection(programs):
        raise SystemExit("desktop programs require lowering through --tree")
    report = options.shared_cache_report
    plan = json.loads(report.with_name("plan.json").read_text())
    seal = json.loads(report.read_text())
    if (plan["schema"] != "route-a-trimmed-dyld-cache-plan-v1"
            or seal["schema"] != "route-a-trimmed-dyld-cache-v1"
            or not set(programs.values()).issubset(plan["programs"])
            or any(plan[k] != seal[k] for k in ("images", "delayed_images"))):
        raise SystemExit("rebuild the dyld cache with ROUTE_A_DESKTOP=1")
    args = list(argv)
    for tree in trees:
        if not any(PurePosixPath(tree).is_relative_to(path) for path in options.tree):
            args.extend(("--tree", tree))
    return args


def main():
    mode, *argv = sys.argv[1:]
    overlay = (Path(os.environ["LAB"]) / "ext/overlay").resolve(strict=True)
    trees, programs = desktop_inputs(overlay)
    if mode == "cache":
        args = cache_args(argv, programs)
    elif mode == "root":
        args = [sys.executable, *root_args(argv, overlay, trees, programs)]
    else:
        raise SystemExit("expected cache or root")
    os.execv(args[0], args)


if __name__ == "__main__":
    main()
