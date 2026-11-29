# Real UFS IOStorage provider — integration and runtime evidence

**Later result:** [Run b008](../../docs/route-a-tb371fc-owned-ufs-root.md) subsequently reached the owned Darwin init as PID 1 through an authenticated UFS root and produced 30 heartbeat lines. The b004–b007 observations and initial compilation records below retain their original historical scope.

The new translation unit defines a real `IOBlockStorageDevice` subclass. It
reuses the existing `RouteATb371fcUfsOpen` and `RouteATb371fcUfsRead` transport.
It does not implement IOStorageFamily, create a substitute IOMedia, rewrite BSD
properties, or make a block node outside the original IOMediaBSDClient.

The initial compile and host handoff below is preserved as history. Later
parent-integrated runs reached actual media publication and APFS mount, then
root-authentication rejection; see the
[TB371FC runtime record](../../docs/route-a-tb371fc-ufs-userspace.md).
This does not claim a UFS-root PID 1 or a successful later owner-root boot.

## Interfaces and selection

The compile guard is `XNU_NATIVE_TB371FC_UFS=1`. Both public entry points first
call the existing exact `rd=ufs0` / `native-ufs-apfs-root=1` selector.

`RouteATb371fcUfsBlockPublish(void **)` publishes the real block device and
returns a borrowed pointer retained for kernel life. It has no BSD node side
effects. `RouteATb371fcUfsIokitRoot(char *, size_t, dev_t *, uint32_t *, void **)`
then resolves the whole IOMedia whose immediate IOBlockStorageDriver provider
is attached to that exact block object. It reads the original BSD client's
`BSD Name`, `BSD Major` and `BSD Minor` properties. The returned service is the
actual IOMedia, retained for root life. The caller must pass it through the
normal `IOFindBSDRoot` completion path to `IOService::setRootMedia`.

The `ufs0` spelling is only an input selection alias. The output uses the
actual assigned name, such as `diskN`. It does not rename the media. The
current contract selects the entire LUN0 image, not a GPT child partition.
Ambiguous media, invalid properties, or a missing BSD-client publication
produce an errno. The bounded publication wait is at most 300 sleeps of
100 milliseconds in the BSD root thread. A selected failure must not fall
back to another device. The existing C BSD front end can remain linked for
its selector, but its old `RouteATb371fcUfsBsdRoot` registration path must not
be called by the new root hook.

## Late registration and actual parent

The default metaclass macro would emit an early native constructor. This TU
instead uses aligned, writable static storage for a real `OSMetaClass`
subclass. It loads the retained `com.apple.iokit.IOStorageFamily` through the
existing OSKext API before opening a metaclass-registration scope. It looks
up the actual registered `IOBlockStorageDevice` parent and checks its class
size against the compiled class. Registration uses `preModLoad` and
`postModLoad` for the real native `__kernel__` owner obtained from IOService's
metaclass. The instance uses the genuine imported parent constructor and
destructor. There is no `gMetaClass` data import or proxy parent.

The prepared `OSMetaClass.cpp` permits this late registration and takes the
OSKext load lock before the stalled-class lock. The native kernel's actual
owner name is `__kernel__`; its prepared OSKext implementation explicitly
supports late runtime class registration. Instance construction follows the
normal macro's `instanceConstructed` contract; inherited `OSObject::free`
performs `instanceDestructed` before virtual deletion. These were source
contracts at the initial handoff. The later runtime observations are
recorded separately in the integration history below.

## Read-only data path

Geometry must be nonempty LUN0 with 4096-byte native blocks and exactly
matching, overflow-checked capacity. IOStorage sees 512-byte logical sectors;
the existing transport handles the 4096-byte SCSI slices. Each accepted read
uses a private 64 KiB bounce buffer. The completion callback is called once,
after freeing the bounce buffer, and counts only bytes actually copied into
the destination descriptor. Transport errors and partial destination copies
are returned through the completion status and actual byte count. Immediate
validation or allocation errors do not invoke completion.

Writes, formatting, unmap and write-cache changes fail. Media is fixed,
non-ejectable and write-protected. A cache synchronization with no accepted
writes has no dirty state to flush. No provider lock spans the destination
descriptor copy or the completion callback.

## Header and target qualification

Public storage declarations come from Apple IOStorageFamily 337.100.1,
commit `7edb88fbae296fb7c8ce2f64e115e116e566d51c`. The existing platform
profile specifies this fixed source. Every downloaded file was checked
against its Git-tree blob and SHA-256; `vendor/source-pin.json` records them.
At the initial `target003` handoff, these headers were an ABI hypothesis.
The subsequent [original-binary audit](../route_a_iostorage_abi/README.md)
binds the retained provider's actual methods and complete vtable; it does
not change the historical target-compile result below.

The target compile uses the actual prepared IOKitBSDInit recipe and its
original working directory. The prepared Linux `TargetConditionals.h`
compatibility header is pinned at
`2dbd9a6885bd6ece5195c2f67c75e29c63bd7519cbbe8b6bcc6ebd279de118b2`.
It derives platform macros from Clang's real target triple; it is explicitly
not described as an Apple SDK header. No parent method declarations are
invented or patched.

`target003` passed the target compile and kept all pinned inputs unchanged.
The object is 278784 bytes with SHA-256
`49927ea06cbc54f4412dfdd0ce908f09f9befc7b320411c8c94850bbeae1eea4`.
Its `__mod_init_func` is absent. Clang reports base size `0x90`, subclass
size `0xa0`, and 193 vtable entries: two header words, 190 function slots,
and the final zero vcall offset. The complete layout is in
`target003/exact-provider-layout.txt`.

The object has 210 undefined symbols. Exactly 201 are actually defined in
the fixed native `0340f7c3…`; the remaining nine are the eight family methods
and one family vtable listed in `target003/family-undefined.txt`. Function
references use BRANCH26 or 64-bit pointer relocations. The compiler also
emits two GOT-load pairs for the genuine parent vtable. At that handoff,
final-link inspection and binding to the actual retained vtable, including
the correct address-point offset, were outstanding integration requirements.
The later binding and guest milestones are recorded below. No function
stub or successful fallback has been supplied.

Failed `target001` (missing platform macro header) and `target002` (missing
`sys/param.h` for `NODEV`) remain intact. Target warnings from prepared/public
headers and typed allocator macros are retained in the compiler log; this
is not described as a warning-free build.

## Focused host check

`scripts/check_read_contract.py` extracts the actual `configure`, `ioStatus`
and `doAsyncReadWrite` method bodies. Its 12 groups cover geometry rejection,
overflow/EOF bounds, read-only checks, offline/allocation errors, 512-byte
and multi-chunk reads, first/later transport errors, partial descriptor
copies and a reentrant completion. `host002` passed ASan and UBSan. The host
uses ptrace, so LeakSanitizer is disabled explicitly; allocation/free balance
is asserted by the harness. The original LeakSanitizer refusal is preserved
in `host001`. This test does not qualify IOKit matching, target ABI, physical
UFS or a filesystem mount.

## Integration history and current runtime boundary

The original handoff left the family ABI manifest, import binding, real
IOStorageFamily personalities, root hook, full native link and collection
emission to the parent integration. That source/target package did not run
a guest. Its `target003` object and failed earlier target attempts remain
historical evidence.

Subsequently, the parent integrated the audited family references and
complete vtable. In `b006`, block publication returned zero, but root
selection stopped at the null-iterator classification described below. In
`b007`, the revised provider returned the actual whole media as `disk0`;
retained APFS mountroot and `vfs_mountroot` returned zero. The captured
counters reached 53 reads with zero provider read failures. The next stop
was `rootvp not authenticated after mounting`, before UFS-root exec or PID 1.
Exact native/fileset identities, receipt hashes and the distinction from
the separate RAMDisk PID 1 run are in the
[runtime evidence](../../docs/route-a-tb371fc-ufs-userspace.md).
Later owner-root code or native builds are not guest qualification here.

## Revision 2: empty matching is a bounded wait

The current source incorporates the null-iterator retry fix. The original
provider summary remains historical; see the
[matching-retry summary](../../docs/evidence/route-a-tb371fc-iostorage/matching-retry-summary.json)
and [matching-retry record](../../docs/evidence/route-a-tb371fc-iostorage/matching-retry.md)
for that revision's exact source, tests and intermediate native pins. The
revision package itself did not run a guest; the parent's subsequent
`b007` observations are documented separately above.
