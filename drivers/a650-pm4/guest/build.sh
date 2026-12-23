#!/bin/sh
# SPDX-License-Identifier: MIT
# build.sh NEW_OBJECT: the guest client as one relocation-free __TEXT,__text object, for make_root.py --init.
# Rust makes a position-fixed ELF with system calls only (no libc, no dyld); clang wraps its bytes as Mach-O.
set -e
here=$(cd "$(dirname "$0")" && pwd)
target=aarch64-unknown-linux-musl
# Darwin clears x18 on every return to user mode, so the compiler must not use it; checked below.
# Stable Rust has no option for that on this target, so it is asked as Linux's Rust build asks it. The check
# covers the precompiled core library, which was built without it.
export RUSTC_BOOTSTRAP=1
export RUSTFLAGS="-Z fixed-x18 -C unsafe-allow-abi-mismatch=fixed-x18 -C relocation-model=static -C link-self-contained=no -C linker=rust-lld -C linker-flavor=ld.lld -C link-arg=-T$here/link.ld"
cargo build -j2 --release --manifest-path "$here/Cargo.toml" --target $target
# core's panics carry pointers to core::fmt, which uses x18; the client never formats, so that code never runs.
if llvm-objdump -d "$here/target/$target/release/a650-n2-guest" |
    awk '/^[0-9a-f]+ </ {name = $2} name !~ /4core3fmt/ && /[^0-9a-z][wx]18([^0-9a-z]|$)/ {print name, $0; bad = 1} END {exit !bad}'; then
    echo "the program uses x18" >&2
    exit 1
fi
llvm-objcopy -O binary -j .text "$here/target/$target/release/a650-n2-guest" "$1.bin"
printf '.section __TEXT,__text,regular,pure_instructions\n.p2align 4\n.globl _route_a_init_start, _route_a_code_end\n_route_a_init_start:\n.incbin "%s"\n_route_a_code_end:\n' "$1.bin" |
    clang --target=arm64-apple-macos27.3 -x assembler -c - -o "$1"
rm "$1.bin"
