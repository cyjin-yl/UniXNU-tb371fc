# LLVM oracle directory mutation retention

This change fixes two actual integration-gate failures: a temporary decoder
library symlink or a synthetic `ld.so.preload` file could be created and deleted
between checks while the directory's entire recorded generation stayed equal.
The old tuple already used nanosecond mtime and ctime; increasing timestamp
precision would not fix this filesystem behavior.

## Behavior

Each held dynamic-decoder directory now owns a Linux inotify instance. Its watch
is installed on `/proc/self/fd/<held-directory>` with `IN_ONLYDIR` before taking
the initial generation/absence snapshot. The mask watches mutations, rather than
normal read/open activity. Existing inode generations, entries and alias checks
remain in place.

The implementation polls without reading events. This is deliberate: fork
workers inherit the same open file description, so consuming an event in one
worker could hide it from another. Any readiness or poll error rejects the
session. Overflow and watch loss therefore reject as well. The queue stays
pending until the last owned reference is closed. Closing a worker's reference
does not call `inotify_rm_watch` and cannot remove another worker's watch.

Watch FDs are nonblocking and close-on-exec; they are not in decoder `pass_fds`.
They are released on initialization failure and before directory cleanup, and
cleanup continues after individual failures. The existing session rejection
remains sticky. Runtime watches do not enter the reproducible decoder identity.

Dynamic decoding requires the Linux inotify API; unavailable or denied watches
fail closed. There is no fallback to timestamp-only directory checking. This is
a directory-observation fix; the existing `BoundELF` file-generation contract is
unchanged.

The kernel event and readiness contract is documented by the Linux man-pages
project: [inotify(7)](https://man7.org/linux/man-pages/man7/inotify.7.html). In
particular, overflow is reported as an event, and queued events remain available
until read. Only the separate diagnostic probe reads its own queue, after
checking that it was rejected twice, to establish the actual overflow mask.

## Evidence

- The original integrated gate recorded both directory mutation/restore tests
  failing. Those historical failures are retained in the input receipt.
- On the actual build container, 227/256 symlink create/delete pairs and 212/256
  preload create/delete pairs left the complete old generation tuple unchanged.
  No sleeps were used. A later run of the two original tests passed, confirming
  that relying on a timestamp change made the test result timing dependent.
- The candidate ran the complete existing oracle module plus 16 new regressions:
  **67 tests passed, 0 failures, 0 errors, 0 skips**, in the actual build container
  using Python 3.13.5. The new checks force identical generation observations and
  still exercise real kernel events; they also cover fork sharing, watch loss,
  poll errors, failure cleanup and ordinary reads.
- The 16 new regressions also passed locally with Python 3.12.14, both normally
  and with `-O`.
- A bounded local overflow diagnostic observed capacity 16,384, 8,200 owned
  create/delete pairs and 16,385 event records including actual
  `IN_Q_OVERFLOW = 0x4000`. Both verifies rejected before diagnostic draining.
- An additional full-module remote `-O` attempt reached the runner's 90-second
  limit while its first actual LLVM test was in progress. It has no passing
  receipt and is preserved separately. It was not retried as a substitute for
  the completed normal-mode gate.
- The first isolated runner was refused by its own module-identity check because
  the reference's regular Python package shadowed the overlay. It executed no
  tests. A corrected runner explicitly selected the candidate before imports;
  this staging failure is also retained.

The runner uses the exact three pinned source/test inputs and read-only reference
dependencies. Its rules-manifest lookup is pointed at the explicit source
overlay so the existing test hashes the source it actually executes. No reference
repository source, original media, guest or kernel build was changed or run.

## Integration

The minimal production patch changes exactly three files:

- `scripts/route_a_zeta/zeta_llvm_oracle.py`
- `tests/test_route_a_llvm_oracle.py` (bind the same real watch in its existing
  synthetic directory helper, and check its FD is released)
- `tests/test_route_a_directory_watch.py`

From the normal repository test environment:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -p test_route_a_llvm_oracle.py -v
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -p test_route_a_directory_watch.py -v
```

The handoff records exact preimages, postimages, patch hash, apply/reverse checks
and the actual qualified receipt. Full repository integration remains the
consuming owner's gate; 67 oracle checks are not a claim that the entire suite
or a new guest boot passed.
