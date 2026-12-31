# The tablet's DSPs under XNU

The SM8250 has a DSP for sound (ADSP) and one for the sensors (SLPI). Both need the same base, which is this directory. Boot-arg
`tb371fc-dsp`: 1 the ADSP, 2 the SLPI, 3 both; without it nothing here runs. 8 starts
neither, and gives a sound device that plays nowhere, for tests of macOS in QEMU.

| File | Task |
|---|---|
| `Dsp.c` | shared memory (SMEM), 32 signal bits each way (SMP2P), named channels (GLINK). Knows no operating system. After OpenBSD's `qcsmem.c`, `qcsmptp.c` and `qcpas.c`; buffers on request, messages in pieces and waiting for room as in Linux's `qcom_glink_native.c` |
| `Host.cpp` | xnu's side: registers, the signed image through the secure world, one thread that looks at both directions |
| `QcomScm.h` | calls to the secure world, also used for the GPU's zap shader |
| `Sound.c` | playback through the ADSP: APR with its services CORE, AFE (the port and its clock), ADM and ASM. As Linux's `q6afe.c`, `q6adm.c`, `q6asm.c` |
| `SoundHost.cpp` | `/dev/tb371fc-sound`: 48 kHz, 16 bit, stereo; an ioctl tells how far the DSP is (`SoundHost.h`) |
| `Amplifier.c` | one TFA9894 speaker amplifier: registers, its DSP, the maker's settings file. Order and layout as in the GPL driver, written anew |
| `AmplifierHost.cpp` | the four amplifiers: I2C bus 15, reset lines, start and stop together |
| `Rpmh.c` | votes for rails and regulators, also used by the Wi-Fi card |
| `../RootFile` | reads firmware from the root volume |

The order is Linux's (`qcom_q6v5_pas.c`): votes for `lcx` and `lmx`, a word to the always-on processor, metadata, memory, segments, start; then
the DSP reports "ready", later "handover", and the votes go back.

The firmware is Lenovo's and not in this repository. The driver reads
`/usr/local/share/firmware/qcom/sm8250/lenovo/tb371fc/{adsp,slpi}.mbn`, as tb371fc-mainline names them (its `boot/firmware.txt` says where
Android keeps them).

The amplifiers' settings are `/usr/local/share/firmware/lenovo/tb371fc/tfa98xx.cnt`, also Lenovo's. They hold the protection of the speakers, so
without them, or if one amplifier does not start, there is no sound. The driver never writes the amplifiers' permanent memory, and does not
start one that lacks the factory's calibration.

## State

Tested only against made-up parts on a computer (`tests/qcom_dsp_test.c`, `qcom_sound_test.c`, `qcom_amplifier_test.c`). Nothing of this has run
in QEMU, which has no model of these DSPs and amplifiers, or on the tablet. `../MacSound` is the plug-in for macOS's sound
server that writes to `/dev/tb371fc-sound`; it is built, but has not run yet. For the sensors (`IPCRTR`) there is nothing yet, nor for the microphones.
