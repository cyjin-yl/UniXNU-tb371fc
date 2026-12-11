# Fileset pthread registration observer

The ordinary fileset entry adapter can opt into the existing
[Contract and Observer](../scripts/route_a_pthread_registration.py) introduced by
[#87](https://github.com/cyjin-yl/UniXNU-tb371fc/pull/87). This connects the public
observer to the existing debugger dispatch and report path; it supplies no Apple
collection, provider, build roots, guest result or private b12 receipt.

## Selecting the observer

Append the following to an already admitted, owned invocation of
[scripts/probe_route_a_fileset_entry.py](../scripts/probe_route_a_fileset_entry.py):

~~~text
--observe-pthread-registration
~~~

The flag defaults to false. When it is absent, the adapter does not import,
construct, install, or add the pthread helper to its protected-input list.
Existing platform selection, guest/host time budgets and other observer
combinations retain their previous behavior.

The new flag cannot be combined with any of:

- --observe-lifecycle
- --observe-vm-finalize
- --observe-security-registration

The adapter rejects those combinations during argument parsing, before opening
the collection or starting a run. Each observer owns its entry and temporary
return breakpoints; this patch does not introduce shared breakpoint ownership.
The previously accepted combinations of the old flags remain accepted.

--read-msgbuf is compatible. At the final paused debugger stop it reads the same
existing bounded XNU message-buffer path and saves msgbuf.txt. It does not
substitute log text for the pthread observer's checked events. The original
machine, native GIC owner, ordinary-pointer admission, inputs and runtime limits
must still come from the existing owner contract.

## Observation and identity

Collection validation constructs the real pthread Contract from the actual
fileset members, native nlist records and sections. The actual
com.apple.kec.pthread member is required; absent members, ambiguous definitions
and unsupported ABI/fixup forms keep their existing refusals. This adapter does
not add a dummy table or infer missing roots from a different fileset.

The existing Observer receives the original bounded-read function and declared
memory window. It installs its own breakpoints, consumes only owned stops, and
passes unowned stops back to the existing entry debugger. It retains its
LR/SP/x19-x29 return binding, table persistence and format-8 target checks.
Hardware-breakpoint requests and instruction stepping affect debugger execution;
the adapter does not add memory/register write packets or synthesize guest state.

The wrapper carries the Observer's paused state through normal stops and
exceptions. Its finally path invokes the existing cleanup, including partial
installation failures. If a pthread register read or event check fails inside
the inner debugger's continue request, the outer wrapper uses its known paused
state to remove that inner entry breakpoint as well. Removal failure is recorded
separately from the original observation error; removing a breakpoint does not
promote a failed observation to captured. If the guest is not known paused or the
deadline has expired, cleanup sends no stopped-only removal packets and does not
pretend that outstanding breakpoints were removed.

The pthread helper's before/after file identity joins adapter_inputs only in the
selected mode. The nested debugger_snapshot.pthread_registration record is also
exposed as report.pthread_registration, with input_identity_valid bound to the
original input recheck, adapter digest and protected helper identities. A changed
helper makes the enclosing report failed and that identity field false; observed
milestones alone cannot override it.

The observation schema remains route-a-macos-bsd-pthread-observation-v1.
Registration, table ABI/persistence, pthread init dispatch/return and optional
BSD milestones remain separate fields. A stop before completion leaves the
unobserved fields false; selecting the option is not an all-events success gate.
OS boot, Apple userspace and physical-device verification remain false. The
[real-artifact owner handoff](https://github.com/cyjin-yl/UniXNU-tb371fc/pull/141#issuecomment-7615312425)
still requires current retained-input admission, actual b12 roots, the real
pthread closure and a separate bounded guest receipt.

## Host contracts and runtime limits

[tests/test_route_a_pthread_adapter.py](../tests/test_route_a_pthread_adapter.py)
contains eight ordinary unittest methods:

1. Default-off behavior, compatible message-buffer selection, refusal of each
   conflicting observer, and preservation of old flag combinations.
2. Real Contract/Observer dispatch over an authored format-8 collection and GDB
   transcript, report promotion, helper identity and message-buffer readback.
3. Early stops, partial breakpoint-installation failure, and a non-paused step
   result, preserving honest cleanup state.
4. A changed protected helper identity invalidating the promoted receipt.
5. An absent actual pthread member refusing before any debugger request.
6. The real inner entry observer and pthread observer together: ordinary
   completion, failed register reads and invalid table input, with entry and
   pthread breakpoints cleaned without changing failed qualification.
7. Entry removal refusal, non-paused stepping and an expired deadline, preserving
   the original error and other cleanup results without unsafe removal packets.
8. Fresh isolated Python processes with the optional helper import blocked before
   importing the adapter: default-off reaches its isolated input boundary, while
   explicit opt-in reports the missing helper before starting that boundary.

The tests reuse the original pthread fixture and real observer. They isolate the
C-loader and entry.run boundaries; they do not execute host build tools, QEMU,
Apple inputs or devices. The fixture's CPU-state transitions are authored data,
not evidence of real guest instruction execution. The existing nine pthread
module methods remain unchanged.

The normal check_route_a.py discovery includes the new test file. A focused
ordinary-host check is:

~~~sh
python3 -m unittest discover -s tests -p 'test_route_a_pthread*.py' -v
python3 scripts/check_repository.py
~~~

Source inspection and authored host transcripts do not qualify a private b12
run, pthread completion on real macOS, root-volume mount, GPU operation or
physical TB371FC boot. Those results require their own exact source/input/runtime
receipts; this document makes no test-execution or guest-success claim.
