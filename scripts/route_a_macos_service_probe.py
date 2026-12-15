"""Build a one-shot launchd diagnostic for a disposable Route A test root.

    python3 scripts/route_a_macos_service_probe.py --output /scratch/session.tar

Add the archive at / during *offline* image assembly, before sealing. Require
the target LaunchDaemons directory and an unused job name. Never install on
the host. The root supplies bash, launchctl, ps and (optionally) ioreg from
the same build. No binaries, extra services or session settings are included.

The job brackets one process sample with two system launchctl queries. Its
exit status covers PID 1 and its own job only. Separate service and registry
observations cannot prove executable identity, continuous PID ownership,
WindowServer readiness, scanout or interactive input. An early sample may
precede login or service activation. There is no retry or automatic restart.
"""
import argparse
import io
from pathlib import Path
import plistlib
import tarfile

ROOT = Path(__file__).resolve().parents[1]
LABEL = "com.tb371fc.routea.sessioncheck"
MEMBER = f"System/Library/LaunchDaemons/{LABEL}.plist"

# Bash 3.2 builtins only for parsing. Never send process listings, unrelated
# job names, registry properties or command arguments to the serial console.
PROGRAM = r'''
set -f
export LC_ALL=C
fail() {
    printf 'ROUTE_A_SESSION_V1 probe=error step=%s\n' "$1"
    exit 1
}

# Use fixed column names and exact labels. Preserve ambiguous and inactive
# observations rather than taking the first match or guessing a PID.
job_pid() {
    local row wanted="$2" found=absent
    local IFS=$'\n'
    for row in $1; do
        IFS=$' \t'
        set -- $row
        [ "$3" = "$wanted" ] || continue
        [ "$found" = absent ] || { echo duplicate; return; }
        [ "$#" = 3 ] || { echo malformed; return; }
        # The middle column describes the last exit, not the sampled process.
        [[ "$2" =~ ^-?[0-9]+$ || "$2" = - ]] || { echo malformed; return; }
        case "$1" in
            -) found=inactive ;;
            ''|0*|*[!0-9]*) found=malformed ;;
            *) found="$1" ;;
        esac
    done
    echo "$found"
}

process() {
    local row pid="$1" parent="$2" name="$3" found=missing
    local IFS=$'\n'
    for row in $procs; do
        IFS=$' \t'
        set -- $row
        [ "$1" = "$pid" ] || continue
        [ "$found" = missing ] || { echo duplicate; return; }
        if [ "$#" != 3 ] || [ "$2" != "$parent" ]; then
            found=mismatch
        else
            case "$3" in
                "$name"|*/"$name") found=observed ;;
                xpcproxy|*/xpcproxy) found=proxy ;;
                *) found=mismatch ;;
            esac
        fi
    done
    echo "$found"
}

service() {
    local a b
    a=$(job_pid "$before" "$1")
    b=$(job_pid "$after" "$1")
    if [ "$a" != "$b" ]; then
        echo changed
    else
        case "$a" in
            1|"$$") echo mismatch ;;
            [0-9]*) process "$a" 1 "$2" ;;
            *) echo "$a" ;;
        esac
    fi
}

registry() {
    local result
    if ! result=$(/usr/sbin/ioreg -r -c "$1" -d 1 2>/dev/null); then
        echo unavailable
        return
    fi
    case "$result" in
        *'<class '*) echo observed ;;
        '') echo absent ;;
        *) echo unrecognized ;;
    esac
}

before=$(/bin/launchctl list 2>/dev/null) || fail first-list
procs=$(/bin/ps -axww -o pid=,ppid=,comm= 2>/dev/null) || fail ps
after=$(/bin/launchctl list 2>/dev/null) || fail second-list
[ "$(process 1 0 launchd)" = observed ] || fail pid1
[ "$(process "$$" 1 bash)" = observed ] || fail child
[ "$(job_pid "$before" @LABEL@)" = "$$" ] || fail first-job
[ "$(job_pid "$after" @LABEL@)" = "$$" ] || fail second-job
printf 'ROUTE_A_SESSION_V1 probe=observed pid=%s syslogd=%s WindowServer=%s\n' \
    "$$" "$(service com.apple.syslogd syslogd)" "$(service com.apple.WindowServer WindowServer)"
for class in IOFramebuffer IOMobileFramebuffer IOSurfaceRoot IOHIDSystem IOGPU; do
    printf 'ROUTE_A_SESSION_V1 class=%s query=%s\n' "$class" "$(registry "$class")"
done
'''.replace("@LABEL@", LABEL)


def overlay() -> bytes:
    data = plistlib.dumps({
        "Label": LABEL,
        "ProgramArguments": ["/bin/bash", "--noprofile", "--norc", "-c", PROGRAM],
        "RunAtLoad": True,
        "StandardOutPath": "/dev/console",
        "StandardErrorPath": "/dev/console",
    })
    output = io.BytesIO()
    with tarfile.open(mode="w", fileobj=output, format=tarfile.USTAR_FORMAT) as archive:
        info = tarfile.TarInfo(MEMBER)
        info.size, info.mode = len(data), 0o644
        archive.addfile(info, io.BytesIO(data))
    return output.getvalue()


def write_overlay(path: Path) -> None:
    dest = path.parent.resolve(strict=True) / path.name
    if dest.is_relative_to(ROOT):
        raise ValueError("place generated overlays outside the source tree")
    data = overlay()
    with dest.open("xb") as stream:
        stream.write(data)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    write_overlay(parser.parse_args().output)
