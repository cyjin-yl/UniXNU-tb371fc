# The tablet's DSPs under XNU

The SM8250 has a DSP for sound (ADSP) and one for the sensors (SLPI). Both need the same base, which is this directory. Boot-arg
`tb371fc-dsp`: 1 the ADSP, 2 the SLPI, 3 both; without it nothing here runs.

| File | Task |
|---|---|
| `Dsp.c` | shared memory (SMEM), 32 signal bits each way (SMP2P), named channels (GLINK). Knows no operating system. After OpenBSD's `qcsmem.c`, `qcsmptp.c` and `qcpas.c`; buffers on request, messages in pieces and waiting for room as in Linux's `qcom_glink_native.c` |
| `Host.cpp` | xnu's side: registers, the signed image through the secure world, one thread that looks at both directions |
| `QcomScm.h` | calls to the secure world, also used for the GPU's zap shader |
| `Rpmh.c` | votes for rails and regulators, also used by the Wi-Fi card |
| `../RootFile` | reads firmware from the root volume |

The order is Linux's (`qcom_q6v5_pas.c`): votes for `lcx` and `lmx`, a word to the always-on processor, metadata, memory, segments, start; then
the DSP reports "ready", later "handover", and the votes go back.

The firmware is Lenovo's and not in this repository. The driver reads
`/usr/local/share/firmware/qcom/sm8250/lenovo/tb371fc/{adsp,slpi}.mbn`, as tb371fc-mainline names them (its `boot/firmware.txt` says where
Android keeps them).

## State

`Dsp.c` passes its test against a made-up DSP (`tests/qcom_dsp_test.c`). Nothing has run in QEMU, which has no model of these DSPs, or on
the tablet. No channel is used yet: the next steps are APR for sound (`apr_audio_svc`) and QRTR for the sensors (`IPCRTR`).
