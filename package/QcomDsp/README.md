# The tablet's DSPs under XNU

The SM8250 has a DSP for sound (ADSP) and one for the sensors (SLPI). Both need the same base, which is this directory. Boot-arg
`tb371fc-dsp`: 1 the ADSP, 2 the SLPI, 3 both; without it nothing here runs. 8 starts
neither, and gives a sound device that plays nowhere and microphones that hear nothing, for tests of macOS in QEMU.

| File | Task |
|---|---|
| `Dsp.c` | shared memory (SMEM), 32 signal bits each way (SMP2P), named channels (GLINK). Knows no operating system. After OpenBSD's `qcsmem.c`, `qcsmptp.c` and `qcpas.c`; buffers on request, messages in pieces and waiting for room as in Linux's `qcom_glink_native.c` |
| `Host.cpp` | xnu's side: registers, the signed image through the secure world, one thread that looks at both directions |
| `QcomScm.h` | calls to the secure world, also used for the GPU's zap shader |
| `Sound.c` | playback and recording through the ADSP: APR with its services CORE, AFE (the port and its clock), ADM and ASM. As Linux's `q6afe.c`, `q6adm.c`, `q6asm.c` |
| `SoundHost.cpp` | `/dev/tb371fc-sound`: 48 kHz, 16 bit, stereo; an ioctl tells how far the DSP is (`SoundHost.h`) |
| `Amplifier.c` | one TFA9894 speaker amplifier: registers, its DSP, the maker's settings file. Order and layout as in the GPL driver, written anew |
| `AmplifierHost.cpp` | the four amplifiers: I2C bus 15, reset lines, start and stop together |
| `Microphone.c` | the two microphones: WCD9380 codec, its SoundWire bus, the TX macro's filters. As Linux's `wcd938x.c`, `soundwire/qcom.c`, `lpass-tx-macro.c` |
| `MicrophoneHost.cpp` | `/dev/tb371fc-microphone`: 48 kHz, 16 bit, two channels; the same ioctl |
| `Fastrpc.c` | the memory of a call of a function on the DSP, as in Linux's `fastrpc.c` |
| `SensorsHost.cpp` | `/dev/fastrpc-sdsp`, with the ioctls of Linux that `hexagonrpcd` uses, and `/dev/tb371fc-router`, the messages of the channel `IPCRTR`. For root, one program each. `../MacSensors` has both programs |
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

The microphones have their supply only while a program has the device open, and each opening starts the codec from its reset (about 0.4 s). Inputs
and gains are those of the maker's settings, as in tb371fc-mainline: microphone 1 on ADC1, microphone 5 on ADC4, 9 dB before and 12 dB after
the converter. ADC2 stays off: it shares a slot of the bus with ADC1, and both together give noise. For macOS the microphones are a device of
their own beside the speakers, since the sound server runs a device as a whole, and playing a sound must not open them.

## State

Tested only against made-up parts on a computer (`tests/qcom_dsp_test.c`, `qcom_sound_test.c`, `qcom_amplifier_test.c`,
`qcom_microphone_test.c`, `qcom_fastrpc_test.c`). Nothing of this has run
in QEMU, which has no model of these DSPs and amplifiers, or on the tablet. `../MacSound` is the plug-in for macOS's sound
server in front of both devices; in QEMU (`tb371fc-dsp=8`) coreaudiod loads it
and takes both as default devices, but no sample has been played yet.
