cd "$LAB/work/dsc" || exit 1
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
taskset -c 0,1 sh tr.sh && grep -q "^exit 0" tr.out || exit 1
sh seal.sh > sealed.out 2>&1 || exit 1
rm -rf /dev/shm/dsc/out
echo cutdone >> sealed.out
rm -f syms.pkl
python3 syms.py
