# TB371FC native-device firmware and heartbeat observations

The public fileset adapter accepts an explicit native-device profile for a candidate
that contains the matching GENI UART implementation. It does not add those drivers
to an arbitrary kernel.

## Firmware selection

`probe_route_a_fileset_entry.py --machine tb371fc --tb371fc-native-devices`
selects native GICv3 ownership and adds these firmware declarations:

- `/arm-io/gic` is the native interrupt controller, and the effective command
  line contains exactly one `armcpu-skip-gic=1`.
- `/defaults/serial-device` points to the GENI UART's `AAPL,phandle`.
- `/chosen/kernel-ctrr-to-be-enabled` is zero: this QEMU board has no Apple
  CTRR engine. The property is an explicit hardware declaration.

The default profile and the existing `--native-gicv3` profile retain their
previous complete ADT bytes. In particular, the GIC-only profile does not imply
that the candidate has a working GENI console.

The native-device opt-in requires unique, non-debug section definitions for
`_geni_uart_init`, `_geni_uart_transmit_data`,
`_geni_uart_serial_functions`, `__unsafe_kernel_text_initialized` and
`__unsafe_kernel_text`. This is an admission check, not proof that a driver has
executed or completed successfully. Existing loader-receipt, collection,
memory-range, payload, source-manifest and input-mutation checks remain active.

## Observation duration

The public entry API retains its default 60-second upper bound, and the fileset
CLI retains its 55-second default timeout. An explicit `--heartbeat-window`
permits `--timeout` values from 0.5 through 720 seconds. It does not change the
guest clock, boot arguments, kernel, filesystem or init program.

The longer profile accommodates a real guest wait while an instruction-counted
TCG guest advances more slowly than host wall time. It does not interpret an idle
kernel PC as a guest failure. The duration flag alone does not install an
owned-init observer or relax generic debugger completeness.

## Qualification boundaries

A new runtime must bind the actual public source commit, generated entry binary,
ADT, boot arguments, kernelcache, loader receipt, filesystem, init and QEMU
identities. An older run of a private adapter does not qualify this path, even
when the guest kernel is reused.

An owned-init heartbeat observation requires the original five-second
`timeval` at an actual EL0 select entry, a successful actual return, a subsequent
PID 1 result and successful writes corresponding to a complete UART line.
LF, CRLF and CRCRLF must be framed as complete records; truncated or malformed
records must not satisfy acceptance.

Generic debugger completeness, the owned-init milestone and full Apple userspace
remain separate verdicts. Missing architectural counter telemetry remains
unverified. A candidate with only the existing PL011 platform increment does not
become GENI-capable by selecting this profile.
