# stop only guests this work started (their serial socket is under this directory)
for p in $(pgrep -f "^/[^ ]*qemu[^ ]* .*macos-next/work/"); do tr '\0' ' ' </proc/$p/cmdline | grep -q "macos-next/work/" && kill $p; done; sleep 3
