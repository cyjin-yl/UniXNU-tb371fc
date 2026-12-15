"""Build a one-shot launchd diagnostic for a disposable Route A test root.

    python3 scripts/route_a_macos_service_probe.py --output /scratch/session.tar

Add the archive at / during *offline* image assembly, before sealing. Require
the target LaunchDaemons directory and an unused job name. Never install on
the host. The root supplies bash, launchctl, ps and (optionally) ioreg from
the same build. No binaries, extra services or session settings are included.

The default job brackets one process sample with two launchctl queries.
The optional --syslog-query also requires a read-only syslog config response
and matching process samples from the guest. Separate service and registry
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
PREAMBLE = r'''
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
'''.replace("@LABEL@", LABEL)

# Apple syslog-406 util.tproj/syslog.c exits zero even if syslog_config()
# fails. Require a structured reply from the no-argument query. Only emit
# the sampled PID and outcome, never the configuration or process rows.
SYSLOG_QUERY = r'''
# service() already checked for a unique row. Compare its whole command
# column here, without the basename matching used by the default sample.
listed_command() {
    local row pid="$1" IFS=$'\n'
    for row in $procs; do
        IFS=$' \t'
        set -- $row
        if [ "$1" = "$pid" ]; then
            [ "$#" = 3 ] && [ "$2" = 1 ] || return 1
            printf '%s' "$3"
            return
        fi
    done
    return 1
}

process_stamp() {
    local row pid="$1" service="$2"
    # Darwin ps (adv_cmds-237, ps/print.c state) appends E for P_WEXIT.
    local active='^[RSIU][<N]?X?V?L?s?[+]?$'
    row=$(/bin/ps -ww -p "$1" -o pid=,ppid=,state=,lstart=,comm= 2>/dev/null) || return 1
    [[ "$row" != *$'\n'* ]] || return 1
    set -- $row
    [ "$#" = 9 ] && [ "$1" = "$pid" ] && [ "$2" = 1 ] && [[ "$3" =~ $active ]] || return 1
    case "$service:$9" in
        *//*|*/../*|*/./*) return 1 ;;
        syslogd:/usr/sbin/syslogd|WindowServer:/System/Library/*/WindowServer) ;;
        *) return 1 ;;
    esac
    [ "$(listed_command "$pid")" = "$9" ] || return 1
    [[ "$4" =~ ^(Mon|Tue|Wed|Thu|Fri|Sat|Sun)$ &&
       "$5" =~ ^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)$ &&
       "$6" =~ ^(0?[1-9]|[12][0-9]|3[01])$ && "$7" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]$ &&
       "$8" =~ ^[0-9]{4}$ ]] || return 1
    printf '%s %s %s %s %s %s' "$4" "$5" "$6" "$7" "$8" "$9"
}

config_reply() {
    local row db=0 limit=0
    local IFS=$'\n'
    for row in $1; do
        case "$row" in
            [[:space:]]*) return 1 ;;
            dbtype|dbtype[[:space:]]*)
                [ "$db" = 0 ] || return 1
                case "$row" in
                    'dbtype file'|'dbtype memory'|'dbtype file memory') db=1 ;;
                    *) return 1 ;;
                esac ;;
            mps_limit|mps_limit[[:space:]]*)
                [ "$limit" = 0 ] && [[ "$row" =~ ^mps_limit[[:blank:]](0|[1-9][0-9]{0,9})$ ]] &&
                    [ "${BASH_REMATCH[1]}" -le 4294967295 ] || return 1
                limit=1 ;;
        esac
    done
    [ "$db" = 1 ] && [ "$limit" = 1 ]
}

[ "$(service com.apple.syslogd syslogd)" = observed ] || fail syslog-job
logger=$(job_pid "$after" com.apple.syslogd)
window=$(service com.apple.WindowServer WindowServer)
wid=$(job_pid "$after" com.apple.WindowServer)
if [ "$window" = observed ]; then
    wstamp=$(process_stamp "$wid" WindowServer) || window=mismatch
fi
stamp=$(process_stamp "$logger" syslogd) || fail syslog-before
config=$(/usr/bin/syslog -config 2>/dev/null) || fail syslog-command
config_reply "$config" || fail syslog-reply
unset config
later=$(process_stamp "$logger" syslogd) || fail syslog-after
[ "$stamp" = "$later" ] || fail syslog-replaced
if [ "$window" = observed ]; then
    wlater=$(process_stamp "$wid" WindowServer) && [ "$wstamp" = "$wlater" ] || window=changed
fi
last=$(/bin/launchctl list 2>/dev/null) || fail final-list
[ "$(job_pid "$last" com.apple.syslogd)" = "$logger" ] || fail syslog-changed
[ "$(job_pid "$last" @LABEL@)" = "$$" ] || fail final-job
[ "$(job_pid "$last" com.apple.WindowServer)" = "$wid" ] || window=changed
window_field=
if [ "$window" = observed ]; then window_field=" pid_windowserver=$wid"; fi
'''.replace("@LABEL@", LABEL)

SAMPLE = r'''printf 'ROUTE_A_SESSION_V1 probe=observed pid=%s syslogd=%s WindowServer=%s{fields}\n' \
    "$$" "$(service com.apple.syslogd syslogd)" {window}{values}
for class in IOFramebuffer IOMobileFramebuffer IOSurfaceRoot IOHIDSystem IOGPU; do
    printf 'ROUTE_A_SESSION_V1 class=%s query=%s\n' "$class" "$(registry "$class")"
done
'''
PROGRAM = PREAMBLE + SAMPLE.format(window='"$(service com.apple.WindowServer WindowServer)"', fields="", values="")
QUERY_PROGRAM = PREAMBLE + SYSLOG_QUERY + SAMPLE.format(
    window='"$window"', fields=" syslogd_config=reply pid_syslogd=%s%s", values=' "$logger" "$window_field"')


def overlay(*, syslog_query=False) -> bytes:
    data = plistlib.dumps({
        "Label": LABEL,
        "ProgramArguments": ["/bin/bash", "--noprofile", "--norc", "-c", QUERY_PROGRAM if syslog_query else PROGRAM],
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


def write_overlay(path: Path, *, syslog_query=False) -> None:
    dest = path.parent.resolve(strict=True) / path.name
    if dest.is_relative_to(ROOT):
        raise ValueError("place generated overlays outside the source tree")
    data = overlay(syslog_query=syslog_query)
    with dest.open("xb") as stream:
        stream.write(data)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--syslog-query", action="store_true")
    args = parser.parse_args()
    write_overlay(args.output, syslog_query=args.syslog_query)
