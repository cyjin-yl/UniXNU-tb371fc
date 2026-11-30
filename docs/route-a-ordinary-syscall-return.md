# Ordinary syscall return state and x18

The native-UFS/PACGA replay exposed a disagreement inside its independent
verifier. The ordinary return helper leaves x18 in the saved state, while the
subsequent non-protect `locore` return gate clears the real register for a
thread that has not selected the preserve-x18 policy. Comparing every final
EL0 register directly with the helper's saved-state snapshot therefore rejects
a correct ordinary return when the saved x18 is nonzero.

The production gate is visible in
[the PACGA patch](../patches/route-a-pacga-svc-12377.patch): a successfully
handled PACGA consumes its private one-shot marker and restores x18, while the
ordinary path executes `mov x18, #0` before checking the existing thread policy.
These are different return paths. The kernel did not need a change for the
observed ordinary-call behavior.

## Verification change

[The public checker](../scripts/route_a_ordinary_return.py) verifies all 33
restored registers and the complete CPSR after applying an explicitly supplied
ordinary x18 policy. A clear policy requires exactly zero; a preserve policy
requires exactly the saved value. Missing, non-Boolean and unknown policies
reject. The policy is never inferred from the observed result, and the checker
does not modify the saved-state evidence.

[The independent sealer](../scripts/seal_route_a_pacga_el0.py) uses the clear
policy for the fixed owned static init. That policy must be declared in the
preflight before the guest runs. The sealer retains the raw debugger-packet
hashes, saved-state ABI decoding, matched syscall entry and helper return,
input identities, complete signed owned-code comparison, and all 54 PACGA
before/after checks. The PACGA checks continue to require every non-destination
register, SP and NZCV to remain unchanged.

The imported checker is included as
`source:scripts/route_a_ordinary_return.py` in the frozen input inventory, in
addition to the sealer itself. Resolving the same frozen sealer after the run
confirmed that its imported function came from that exact path and byte hash;
the result is included in the replay summary.

## Fresh replay

The prior `boot002` failure and its verifier are retained unchanged. A new
isolated replay froze source commit `4506c82621945321c4e44561a3f45c868de1bff0`
and preflight
`e62b6c6585a892dde3cd4fa33e7ad8011f01cad2b1186ddfcd821470691578ee`
before starting QEMU. It reused the existing immutable native kernel, 64 MiB
owned UFS root, signed owned init and QEMU binary. The adapter source is based
on merged main `88cd551ff96e773827ff70a9a3e41c7aa769456a`; this is an adapter
replay, not a newly rebuilt kernel claim.

| Observation | Result |
| --- | --- |
| Machine / profile | `tb371fc`, 896 MiB, instruction-4ns clock |
| PACGA cases | All 54 before/after pairs pass |
| Ordinary returns | All 12 raw syscall/helper/EL0 chains pass |
| Nonzero saved x18 | `0x1818` and `0x1100000000000112`; both final x18 values are zero |
| Continued owned PID 1 | 25 heartbeats after the PACGA completion marker |
| Runtime | 289.872676 seconds inside the unchanged 300-second observation window |
| Process lifetime | QEMU exits 0, is reaped, and leaves no owned descendants |
| Resource guards | No guard stop; peak group PSS 1,295,327,232 bytes |
| Independent sealer | First execution succeeds; proof SHA-256 `df83f84a974ead983eb6712a6449f31bf4f5cb5e8a8ff9843ddbc7ed54a51218` |

The [replay summary](evidence/route-a-ordinary-return-replay-20261130.json)
records exact input and implementation hashes. The
[independent proof](evidence/route-a-ordinary-return-pacga-proof-20261130.json)
records all 54 cases and all 12 ordinary return chains.

The generic debugger-endpoint report still says
`failed / debugger-snapshot-incomplete`, and the adapter still returns 1.
That endpoint does not certify this narrower owned fixture. Its result is
preserved separately from the successful independent fixture proof. Original
Apple launchd, full Apple userspace, a graphical desktop and physical XNU boot
remain unqualified.

## Host validation

All 15 new tests pass, including independent raw register and saved-state
encoding, incorrect x18, corruption of every other restored register,
projection tampering, missing helper completion, and special-return rejection:

```sh
python3 -B -m unittest discover -s tests -p test_route_a_ordinary_return.py -v
```

The existing PACGA suite also passes all 25 tests in 47.392 seconds on the
prepared remote environment. Repository integrity and the 13-area catalog
check pass. The initial local attempt at that existing suite lacked the
`capstone` dependency and is not counted as a passing run.
