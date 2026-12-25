R=${R:-r16}; export RAMSZ=${RAMSZ:-0x100000000} RAMMIB=${RAMMIB:-7936} LOADAT=${LOADAT:-0x1c0000000}
# cycle3.sh: root with the present bundle -> image -> boot -> /dev/shm/snap2 (state at the shell prompt)
cd $LAB/work; set -e
mkdir -p /dev/shm/snap2
find /dev/shm/snap2 -name 'state*' -delete; rm -f /dev/shm/$R.keep /dev/shm/snap2/image
bash repack.sh $R 1 d0.json; rm -f $R/root.raw; mv /dev/shm/$R.img /dev/shm/$R.keep
cp ../qbuild/qemu-system-aarch64 /dev/shm/q1.new; mv /dev/shm/q1.new /dev/shm/q1; mv $R-run /tmp/$R-run-$$ 2>/dev/null || :
export A650_RAW=/dev/shm/snap2/raw QEMU=/dev/shm/q1 G6=1 COLL=${COLL:-coll5} POOL=16
setsid sh gpuk.sh $R > gpu15.out 2>&1 &
until grep -qa 'route-a#' $R-run/serial.log 2>/dev/null; do sleep 2; done; sleep 2
P=$(pgrep -f '^/dev/shm/q1'|head -1); cat /proc/$P/cmdline > /dev/shm/snap2/cmdline; head -c 1048576 /dev/shm/$R.keep > /dev/shm/snap2/head
E=$(printf %x $((LOADAT + $(stat -c %s /dev/shm/$R.keep) & ~0xffff))); rm -f /dev/shm/$R.keep /dev/shm/$R.img # already in the guest; frees memory for the state
printf 'stop\nmigrate -d "exec:zstd -T2 -1 -q -o /dev/shm/snap2/state.tmp"\n' >> $R.in.mon
sleep 4; while pgrep -x zstd > /dev/null; do sleep 1; done
mv /dev/shm/snap2/state.tmp /dev/shm/snap2/state.zst; kill $P; rm -f /dev/shm/$R.keep /dev/shm/snap2/new*; A650_ZERO=1c0000000:$E LIM=900 SAVE=/dev/shm/snap2/new bash mc.sh '' 2 > zero.out 2>&1; mv /dev/shm/snap2/new.tmp /dev/shm/snap2/state.zst; echo CYCLE-OK; date -u +%T
