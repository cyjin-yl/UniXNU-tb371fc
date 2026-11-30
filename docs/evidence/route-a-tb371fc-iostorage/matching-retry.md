# Wait for the real whole media after provider publication

The first IOKit-backed candidate reached `RouteATb371fcUfsBlockPublish` success,
then returned ENOMEM at root-selection stage 6 before any block read. The original
candidate and its failed observation remain preserved.

The prepared `IOService::copyExistingServices` initializes its result to null.
When there are no matched instances, it returns that null result without creating
an iterator. `getMatchingServices` returns the result unchanged. An independent
inspection of the actual native functions confirmed this control flow; the source
and function pins are in the accompanying evidence.

The updated provider treats a null iterator as EAGAIN and uses the already
bounded 300 attempts with 100 ms sleeps. A null matching dictionary remains
ENOMEM. This API cannot distinguish an empty set from failure to allocate an
iterator; if no real whole media is obtained within the bound, selection returns
ETIMEDOUT. The update does not claim that an allocation succeeded.

Selection still requires a real `IOMedia` whose immediate provider is the real
`IOBlockStorageDriver` and whose grand-provider is this exact UFS block provider.
The whole-media flag and BSD name/device numbers still come from real published
properties. Duplicate candidates, malformed properties and unrelated devices
are rejected. No registry properties, block reads, keys or mount success are
fabricated.

The regression extracts the actual root-selection and matching function bodies.
Its six groups cover dictionary allocation failure, null followed by a real media
candidate, permanently null results and bounded timeout, an empty iterator,
incomplete properties/unrelated ancestry, and duplicate whole-media rejection.
It passed with ASan/UBSan. The same test applied to the old source failed on the
null-then-media case. The first host fixture compilation rejected chained volatile
assignments in the test reset code; that record was preserved before correcting
the test-only assignments.

The updated provider and unchanged root-hook source were compiled using the
fixed target recipe. The new intermediate native retained all 1083 baseline
inputs, the original transport and BSD objects, the exact nine family imports,
and the startup-record semantic checks. It still requires the real fileset
import binder before execution. These source and host results are not a claim
that APFS has mounted through the new provider.
