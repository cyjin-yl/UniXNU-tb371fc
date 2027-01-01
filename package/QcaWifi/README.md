# QCA6390 Wi-Fi for macOS

The tablet's Wi-Fi card is a Qualcomm QCA6390 on PCIe root complex 0. Boot-arg `tb371fc-wifi=1` starts it.

We do not write a new driver. OpenBSD has `qwx(4)`, a port of Linux's ath11k that knows this chip, and a whole 802.11 stack with WPA2 and
WPA3 in the kernel, all under BSD-style licences. Both are compiled
from an unchanged checkout, against OpenBSD's own headers; the two places that differ for this card are `CHANGES` in
`route_a_native_wifi.py`.

| File | What it is |
|---|---|
| `Host.h` | about 30 functions between the two kernels, with neither kernel's types |
| `Shim.c` | the part of OpenBSD's kernel that the driver calls (mbuf pools, bus_dma, PCI, timeouts, tasks, sleep, ifnet), on `Host.h` |
| `Host.c` | xnu's side: PCIe power and link, BAR, MSI, SMMU, memory, threads, interface `en0` (`en1` beside `usb-ethernet=1`), sysctls |
| `symbols.txt` | external names of the OpenBSD part; they get the prefix `obsd_` because xnu has many of them too |
| `../../scripts/route_a_native_wifi.py` | gets the pinned OpenBSD commit; compile commands |

One lock stands for OpenBSD's kernel lock and `splnet()`. Only a sleep gives it up. The card's 32 MSI vectors go to the root complex's own
receiver; a thread reads its status every millisecond, and every 50 µs while something arrives. PCIe is `dma-coherent` in the device tree,
so the SMMU bank of the card marks its accesses as cacheable and shareable and no cache is flushed.

## Build

~~~sh
python3 scripts/route_a_native_wifi.py fetch /path/openbsd
... build_route_a_macos_startup.py ... --with-native-input --wifi-sources /path/openbsd
~~~

The firmware is not in the kernel. The driver reads `amss.bin`, `m3.bin` and `board-2.bin` from the root volume's
`/usr/local/share/firmware/ath11k/QCA6390/hw2.0`, under the names and with the content that the public linux-firmware has. Put them into the
tree that `--own-tree` gives to the root builder. The kernel cannot grow by them: native `__DATA` has to fit before Apple's kexts.

## Use

~~~sh
sysctl debug.tb371fc_wifi                                   # state and networks in range
printf 'name\npassword' | ... sysctl -w debug.tb371fc_wifi_join="$(cat)"
~~~

macOS's own Wi-Fi menu needs Apple's private interface to the driver and does not work with this yet: for macOS the card is a network card.

## State

QEMU: the link comes up and the card says who it is; what the driver does next has not been seen yet. Nothing has run on the tablet. OpenBSD has
the QCA6390 in the driver but not in its list of cards ("notyet"): expect faults in code that nobody has run with this card.
