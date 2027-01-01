cd "$LAB/work/dsc" || exit 1
D=$(ls -d /dev/shm/dsc/o/26*/System/Library/dyld) || exit 1
SOSETTA=${SOSETTA_BIN:-../st/release/sosetta}
workers=${SOSETTA_THREADS:-1}
case "$workers" in *[!0-9]*|0*) exit 1 ;; esac
[ "$workers" -gt 0 ] 2>/dev/null || exit 1
rm -rf /dev/shm/dsc/final
"$SOSETTA" cache-seal --threads "$workers" --cache "$D" --translated /dev/shm/dsc/out --plan plan.json --output /dev/shm/dsc/final --report seal.json
