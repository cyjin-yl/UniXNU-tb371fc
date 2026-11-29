# Comparison PAC metadata and virtual method identities

The arm64e RELEASE reference is a non-executable naming input. Its standalone
link used `__TEXT,__thread_starts`; XnuPrelink's image reader consumes
`LC_DYLD_CHAINED_FIXUPS`, so the former output appeared to have no PAC pointer
metadata. The reference builder now requests `-kernel -add_split_seg_info
-fixup_chains` for its final link.

The retained source/LTO stage was reused in an isolated final-link experiment.
All 52 link inputs remained unchanged. Replaying the original link preserved
all 11,419,648 mapped bytes except LC_UUID, defined and absolute symbol
identities, and function starts. UUID and LINKEDIT serialization differed, so
the original reference SHA256 was not reproduced. The chained output has
42,957 fixups, including 24,320 authenticated pointers.

Apply `patches/xnuprelink-reference-vtable-identity.patch` to
XnuPrelink `34c80648e10bb08c13c44502e165fab37342049f`, after the existing
ordinary native offset patch. The bridge transfers an already identified
complete PAC vtable method only through a unique class-scoped C++ name
that resolves to one actual native address. It retains complete table
ownership/layout checks and excludes generic C names, compiler-generated
names, graph/string guesses, and ambiguous aliases. Reference addresses
never become output targets. Run `python3 -m unittest discover -p
test_fileset_match.py -v` in that patched checkout; all 18 tests passed.

The exact 24A446 run transferred 1,261 virtual method identities and named
2,470 of 3,046 kext-facing targets. The selected 12-provider closure retained
its complete CFG conversion proof. Unresolved sites dropped from 12,446
(401 unique targets) to 443 (134 unique targets). The ordinary collection
writer still refused to create an output image; this change does not
establish provider runtime, target ISA compatibility, or OS boot.

The adjacent JSON records exact input hashes, counts, source patch, and scope.
