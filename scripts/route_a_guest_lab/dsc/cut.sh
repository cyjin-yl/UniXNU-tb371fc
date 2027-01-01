cd "$LAB/work/dsc" || exit 1
# Resolve this before cache-cut modifies any extracted file. Inherit the
# caller's affinity/cgroup rather than assuming CPUs 0 and 1 are available.
if [ -z "${SOSETTA_THREADS:-}" ]; then
    SOSETTA_THREADS=$(nproc 2>/dev/null || echo 1)
    if [ "$SOSETTA_THREADS" -gt 4 ]; then SOSETTA_THREADS=4; fi
fi
case "$SOSETTA_THREADS" in
    ''|*[!0-9]*|0*) echo "SOSETTA_THREADS must be a positive decimal integer" >&2; exit 1 ;;
esac
if ! [ "$SOSETTA_THREADS" -gt 0 ] 2>/dev/null; then
    echo "SOSETTA_THREADS is outside the supported integer range" >&2
    exit 1
fi
export SOSETTA_THREADS
D=$(ls -d /dev/shm/dsc/o/26*/System/Library/dyld) || exit 1
SOSETTA=${SOSETTA_BIN:-../st/release/sosetta}
set -- "$SOSETTA" cache-cut --cache "$D" --plan plan.json
if [ "${ROUTE_A_DESKTOP:-0}" = 1 ]; then
    set -- python3 ../desktop.py cache "$@"
fi
mkdir -p snap
rm -f rep.json tr.out
rm -rf /dev/shm/dsc/out
{ envsubst < progs2.txt | sed "s/^/--program\n/"; tr ' ' '\n' < images.txt; } |
    xargs -d '\n' "$@" > cut.out 2>&1 || exit 1
sh tr.sh && grep -q "^exit 0" tr.out || exit 1
sh seal.sh > sealed.out 2>&1 || exit 1
rm -rf /dev/shm/dsc/out
echo cutdone >> sealed.out
rm -f syms.pkl
python3 syms.py
