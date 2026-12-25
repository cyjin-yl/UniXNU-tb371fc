# gpu.sh ROOT : boot with the A650 model and the accelerator
cd $LAB/work
export QEMU=${QEMU:-$LAB/qbuild/qemu-system-aarch64} KDIR=$PWD/${COLL:-coll4}
export ARGS="tb371fc-gpu=12 tb371fc-gpu-model=1 tb371fc-gpu-pool=${POOL:-96} $ARGS"
sh stop.sh; rm -f rb5.out
G=""; for g in event-ts-reference=on ib-submit-reference=on extended-3d-g1=on extended-3d-g2=on extended-3d-g3=on extended-3d-g4=on extended-3d-g5=on ${G6:+extended-3d-g6=on}; do G="$G --qemu-arg=-global --qemu-arg=qcom-adreno-a650.$g"; done
(bash lbk.sh $1 14000 d0.json $G; echo ended >> rb5.out) > rb5.out 2>&1 &
