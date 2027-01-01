cd "$LAB/work/dsc" || exit 1
SOSETTA=${SOSETTA_BIN:-../st/release/sosetta}
export SOSETTA_SNAPSHOT_DIR=../dscsnap
python3 -c "import json;[print('--image\n'+x) for x in json.load(open('plan.json'))['images']]" | xargs -d '\n' -s 200000 -n 100000 nice "$SOSETTA" cache-translate --threads "${SOSETTA_THREADS:-1}" --cache /dev/shm/dsc/o/26C5035r__Mac17,7/System/Library/dyld/dyld_shared_cache_arm64e --apply-pauth --leave-unproven-pac --preserve-unsealed-fips --pacga-policy qarma5-svc-v1 --pacga-kernel "$HWWORK/chain2/startup-pan/kernel.macos27.corecrypto.macho" --output-dir /dev/shm/dsc/out --report rep.json > tr.out 2>&1
echo exit $? >> tr.out
