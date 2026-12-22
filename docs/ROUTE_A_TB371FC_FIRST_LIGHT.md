# TB371FC first light: XNU from `recovery_a`

Status on 2026-12-22: **ready for a first try on the tablet; checked on QEMU only.** Nothing in this
file has run on hardware. The image is private (it contains corecrypto); this repository holds the
source, the checks and the digests ([evidence](evidence/route-a-tb371fc-first-light-20261222.json)).

The image is the smallest one that shows a full XNU start: kernel, corecrypto self-tests, IOKit,
IONVRAM. It has no Apple kext, no root volume and no user space. **It is meant to end in a panic**,
`image4 interface not available`, because Apple's Image4 kext is absent. That panic is the success case.

## What the image does

| Topic | Behaviour |
| --- | --- |
| Entry | The bootloader enters the loader stub at EL1 near `0xa0080000`. The stub needs only 4 KiB alignment, copies XNU to `0xc0004000` and checks the sum. |
| RAM given to XNU | `0xc0000000`-`0xe8000000` (640 MiB). It ends below the reserved `0xea000000` and touches no range of the tablet's reserved map. |
| Panel | Writes to the framebuffer the bootloader left on: `0x9c000000`, 2944x1840, stride 11776. No display, clock or SMMU register is written. |
| Watchdog | The APSS watchdog (`0x17c10000`) gets 8 s per loader stage, 16 s from kernel entry, 24 s from the first kernel thread, 32 s from a panic. **Nothing feeds it periodically**, so every boot ends in a reset. |
| Interrupts | Only the virtual timer, PPI 27, as a Group 1 IRQ. All others, including those the bootloader left enabled, are disabled first. |
| Storage | Impossible by construction: the device tree has a CPU and a GIC only, and the kernel has no UFS, SD or NVMe driver and no `IOStorageFamily`. |
| CPUs, idle | One CPU. No PSCI call is made before the expected panic, no CPU idle state is used. |

### What differs from QEMU's ordinary board

| Assumption | Tablet | What was done |
| --- | --- | --- |
| Entry level | EL1; QEMU's default is EL2 | Checked with an EL3 fixture that enters at EL1, `SCTLR_EL1=0x30500800`, address `0xa0080000`. |
| GIC | Two Security states (`DS=0`), Group 0 belongs to EL3 | XNU's GICv3 code used Group 0 and FIQ. **That could not have worked on the tablet.** `pe_fiq.c` and `sleh.c` now detect `DS` and use Group 1 and IRQ. |
| Refusable registers | A hypervisor may trap the EL1 physical timer, `ACTLR_EL1`, set/way cache operations, IMPDEF registers; EL3 traps Group 0 registers | The fixture traps and records all of them. The previous kernel made 3 such accesses, this one makes none. |
| Watchdog | Left armed by the bootloader, about 35 s | Re-armed by the stub's first statement. |
| Caches | Real; QEMU has none | The stub invalidates the destination. Not testable on QEMU. |
| RAM after a reset | **Lost**, see below | The panel and the time to reset carry the evidence. |

## Evidence without a serial port

1. **The panel**, the main source. Film it from before the reboot until Android appears.
   - Rows 0-448, one band per loader stage: blue entered, yellow accepted, orange invalidated, cyan
     copied, green verified. Red in the sixth place: refused. Magenta in the seventh: fault in the stub.
     The kernel's console clears these bands when it starts.
   - Below them, eight blocks, one per kernel level (table below), grey until reached. A full red row
     above the blocks means panic.
   - Below the blocks, the kernel's text in 16x32 characters. It wraps to the top instead of scrolling;
     two blank lines follow the newest line.
2. **The time until the reset.** The image runs about 8 s if the loader stops, 16 s at levels 0-3,
   24-27 s at levels 4-7, 33-36 s after a panic. Add the bootloader and shutdown time.
3. **A RAM log** at physical `0x1f9000000`, 256 KiB, in Linux's `persistent_ram` format (`DBGC`, start,
   size, text). **Do not count on it.** On this tablet RAM did not keep its content across a reset in
   either earlier test: a ramoops zone at this same address came back empty, and sixteen sampled blocks
   all changed over a normal reboot. On QEMU the next boot reads it, because QEMU keeps RAM. If
   somebody looks anyway: read from Android as early as possible, with the BPF reader of the
   direct-boot notes, and accept it only with the `DBGC` signature. Never read it from Fedora: two
   resets later, and Linux uses that RAM.

| Level | Block | Text | Meaning |
| --- | --- | --- | --- |
| 0 | blue | `arm_init entered` | MMU on, C code runs, panel mapped |
| 1 | yellow | `arm_vm_init enter` | device tree parsed |
| 2 | orange | `arm_vm_init returned` | XNU runs on its own page tables |
| 3 | cyan | `vm_mem_bootstrap` | early console works |
| 4 | green | `load_context - done` | first kernel thread |
| 5 | white | `first timer interrupt` | GIC, timer and IRQ path work; normally lit after level 6 |
| 6 | purple | `PE_init_iokit` | corecrypto self-tests done, IOKit starts |
| 7 | pink | `bsd_init enter` | not expected with this image |

## Runbook

**Before.** Battery well charged. Tell the user, and start filming. Know this: `recovery_a` also holds
the menu that starts Fedora. **After the flash Fedora does not start until `recovery_a` is restored**,
which is done from Android as root. Check beforehand that root works in Android and that the card is
visible there. Keep a second copy of the current `recovery_a` image off the tablet.

**1. Flash, from Fedora.** Copy the image to the card and run the existing script. It backs up
`recovery_a` next to the image, checks size, name and AVB footer, writes, reads back, and reboots
once into recovery:

```sh
sudo tools/flash-from-fedora.sh /path/on/card/xnu-first-light.recovery.img <sha256>   # tb371fc-mainline
```

Use this path, or `reboot(RESTART2, "recovery")`, which asks for recovery once. **Do not use
`adb reboot recovery`, `reboot recovery` from Android or `fastboot reboot recovery`:** they write
`misc`, and the tablet would come back to this image after every reset.

**2. Watch.** T is the moment the bootloader's logo gives way to the first blue band. The seconds are
QEMU's; the tablet's own are unknown, and the copy runs there with caches off.

| Time | Panel |
| --- | --- |
| T | blue, yellow, orange, cyan, green bands from the top |
| T + 0-3 s | five bands complete; kernel text starts; blocks 0-3 light up |
| + 0.3 s | block 4, then the FIPS self-test lines |
| + 1 s | blocks 6 and 5, red row, `panic(...): image4 interface not available`, `MACH Reboot` |
| + 33 s | reset; then **Android** starts by itself |

**3. If it does not reset** within 60 s of the last change on the panel: hold Power + Volume Down for
about 12 s. If it returns to this image instead of Android, use Power + Volume Up during the reset
for fastboot.

**4. Restore, from Android as root.** Use the backup from step 1. Resolve the partition by name, check
that it is 104857600 bytes, write the whole backup, read back, compare. The backup has the partition's
full size, so this also restores the settings block and the footer:

```sh
P=$(readlink -f /dev/block/by-name/recovery_a); B=/path/on/card/recovery_a-before-xnu-first-light.recovery.img
[ "$(blockdev --getsize64 $P)" = 104857600 ] && [ "$(stat -c %s $B)" = 104857600 ] || exit 1
dd if=$B of=$P bs=1M conv=fsync && blockdev --flushbufs $P && sha256sum $P $B
```

**5. Record.** The film; the time of the reboot command and Android's start (`date` minus
`/proc/uptime`); `getprop | grep -i bootreason`. Remove serial numbers before anything is committed.

**Without flashing.** `tb-bootmenu` can kexec an Android boot image from the card, and this file is
one. That would leave `recovery_a` and Fedora untouched. It was not tested with this image. After
kexec, devices Linux used may still be active, and a load address that overlaps XNU's destination
ends in the red band and a reset after 8 s. It is a reasonable first try, but a failure there says less.

## Reading the result

| Last thing seen | Likely fault | Next step |
| --- | --- | --- |
| Bootloader logo, no band, Android or fastboot follows at once | The bootloader refused the image (header, size, device tree) | Compare with the last image that booted; try the same device tree with a Linux kernel |
| Unchanged panel, reset after about 8 s | The stub ran and stopped before it could draw | Overlap with the framebuffer: compare its address in the bootloader's device tree |
| Unchanged or black panel, reset after 33-36 s | Ambiguous: the stub never ran (the bootloader's own watchdog, about 35 s), or everything ran with the framebuffer elsewhere | Boot the entry probe with this packaging |
| Red band after yellow or cyan | Overlap or checksum: something else wrote to the image or to `0xc0004000` | Move the window (`pack.py --ram-size`, base); note which bands were lit |
| Magenta band | Fault in the stub | Entry state differs from EL1 with the MMU off |
| Five bands, no block | Fault between XNU's entry and `arm_init`: MMU setup, translation registers, cache state | Add bands to `start.s` before and after `SCTLR_EL1` |
| Block 1 last | `arm_vm_init`; a panic there may be silent | Smaller window; check the RAM map |
| Blocks 2-3 last, red row with text | Read the panic. `far` near a device address: a mapping; `SError`: a protected range was touched | Symbolise `pc` and `lr` with the private kernel |
| Blocks 2-3 last, no red row | GIC access hung or trapped (`pe_init_fiq` runs just before level 3) | Print the GIC registers from the entry probe |
| `NO TIMER INTERRUPT` | Interrupt path. `ISR` 2: masked in the CPU. `ISR` 0 with `PMR` 0: EL3 keeps the mask closed. `ISR` 0 with `PMR` above 0: group or enable bit | Correct `pe_init_group1` |
| Blocks 0-6, `image4 interface not available` | **None: first light reached** | Restore; next, the collection with Apple's Image4 kext |
| Text stops in the FIPS lines | Slow or faulty crypto code on the real cores | Compare the times; the self-test needs 0.5 s on QEMU |
| Reset, but Android does not follow | The recovery request survived the watchdog reset | Fastboot, then restore |

## Building and checking

The kernel comes from `build_route_a_first_light.py`, on top of the `--with-launchd` kernel of
[the hardware loader page](ROUTE_A_TB371FC_HW_LOADER.md). It relinks that kernel byte for byte first.

```sh
python3 $R/scripts/build_route_a_first_light.py --build-root $BUILD --build-report $W/startup-launchd/report.json \
  --loader-sources $W/loader-src --nm llvm-nm --output $W/first-light
python3 $R/scripts/route_a_tb371fc_hw_loader/pack.py --first-light --kernel $W/first-light/kernel.first-light.macho \
  --ram-size 0x28000000 --command-line "-v debug=0x144 -noprogress wdt=-1 first-light-hang=-" --output $W/fl.Image
python3 $R/scripts/route_a_first_light/recovery_image.py --image $W/fl.Image --dtb $BOARD_DTB --output $W/fl.recovery.img
python3 $R/scripts/route_a_first_light/first_light_check.py --qemu $QEMU --recovery-image $W/fl.recovery.img \
  --output $W/run1 [--hang 2 | --corrupt]
```

`wdt=-1` turns off XNU's checks for long interrupt-off sections, which slow panel writes could trip.
`first_light_check.py` runs the kernel taken out of the finished recovery image. `--hang N` and
`--corrupt` change one place in the copy in memory; the file stays as it is.

### Runs

All on the final image, `sha256 5a952b1a88ad3f0405c969e8a00ff435c622207c5a8d9a6a56c698431ae5b30f`,
7,610,368 bytes (`recovery_a` limit 103,809,024), entered at EL1 at `0xa0080000` with `DS=0`:

| Run | Last level | Reset at (guest time) |
| --- | --- | --- |
| Normal boot, twice | 5 and 6, then the expected panic at 1.01 s | 33.0 s |
| Forced hang at level 0 | 0 | 16.2 s |
| Forced hang at level 2 | 2 | 16.2 s |
| Forced hang at level 5, inside the timer interrupt | 5 | 25.0 s |
| One payload byte flipped | none; the loader refuses with the red band | 8.1 s |

In each run the next boot read the RAM log, no refusable access occurred, and QEMU logged no access to
a missing or misused device. Controls: the previous kernel makes three refusable accesses in the same
fixture (`ICC_BPR0_EL1`, `ICC_IGRPEN0_EL1`, `CNTP_CTL_EL0`); on the ordinary board with one Security
state the same image takes its timer as FIQ as before; with `ICC_PMR_EL1` left at 0 by EL3 an earlier
build reported `NO TIMER INTERRUPT` and still reset. The recovery image was also accepted by the
separate packer of `tb371fc-mainline`, and writing it over a 100 MiB file left the last 8 KiB alone.

### Not verified

- Anything on the tablet, including that the watchdog resets it from this state. Linux programs the same
  registers there successfully, but notes from other work mention cases in which it did not bite.
- That a watchdog reset boots Android. This was seen after other kinds of reset.
- That the bootloader accepts this image. The header and the device tree follow images that booted.
- Cache behaviour, and whether the tablet's hypervisor refuses something the fixture does not model.
- The watchdog's real clock. 32765 Hz is the vendor driver's number.
