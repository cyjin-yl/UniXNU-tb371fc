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
| `Host.c` | xnu's side: PCIe power and link, BAR, MSI, SMMU, memory, threads, the network card (`EthernetPort.cpp`, with a [unit assigned by configd](../MacRelay/README.md#wi-fi-selection-and-recovery)), sysctls |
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

On the tablet, 2027-01-01 (image v61): the card joins a WPA2 network given through `debug.tb371fc_wifi_join`, macOS gets its address by DHCP, and a
download of 16.5 MB took 2.3 s (7.2 MB/s). mcp-relay ran over it, without a cable. macOS's own Wi-Fi interface (the menu, the list in System
Settings, `airportd`) does not see the card: it is an Ethernet interface for the system. QEMU's model of the card ends at the firmware's mode request.

What was wrong on the way, for whoever ports another network driver:

- **Packets that vanish.** `mbuf_allocpacket()` without a limit may split a packet of about 300 to 600 bytes over two buffers, and `mbuf_copyback()`
  then leaves the first one empty. The stack drops such a packet without a count anywhere. DHCP offers and the last segment of a transfer have that
  size, so downloads stood still just before their end. Ask for one piece: `pieces = 1`. The USB network card had the same fault.
- **DHCP needs two more things:** `bpfattach()` with the taps in both directions, and at least one medium in `SIOCGIFMEDIA`.
- **The peer must exist before the virtual device starts.** This firmware refuses OpenBSD's order.

`debug.tb371fc_wifi` lists what the card hears, with the names of other people's networks: do not put its output into a report. Its first two
lines (state and counters) are safe, and `debug.tb371fc_wifi_packets` shows the last TCP headers without addresses.

## macOS's own Wi-Fi interface: what it asks for

Seen on the tablet, 2027-01-02, macOS 27.3: the network works (pages in 0.2 s, 4 MB/s), and the Wi-Fi page of System Settings is of no use,
because `airportd` finds no Wi-Fi card (`Apple80211GetIfListCopy`: 0 interfaces). Read in `IO80211.framework`:

**Which interface is a Wi-Fi card.** Three programs look in three places, and the card needs all of it (`EthernetPort.cpp`):

| Who | Looks at | What we set |
|---|---|---|
| `IO80211.framework` (`airportd`) | `SIOCGIFTYPE`: interface type 6 (Ethernet), subfamily 3. In one branch instead `SIOCGIFMEDIA`, `IFM_IEEE80211` | `setInterfaceSubType()` of Apple's `IONetworkInterface`, before the interface gets its name; the medium |
| the same, to open a card | the IORegistry node whose `IOInterfaceName` is the name, with `IO80211InterfaceRole` = `Infrastructure` | both properties |
| `SystemConfiguration` (System Settings, `networksetup`) | the class of the driver: `IO80211Controller`, `AirPortPCI` or `AirPortDriver` | our class for a Wi-Fi card is named `AirPortDriver` |

None of Apple's `IO80211Family` is needed. First try in QEMU, 2027-01-02: with the medium and the two properties alone `airportd` counts 0 cards of 9 interfaces
and never asks one; `networksetup` lists an "Ethernet Adapter".

**How it talks to the card.** It tries a user client of the same node, and without one it uses two old ioctls on a socket: `_IOWR('i', 201)` to get and
`_IOW('i', 200)` to set, 40 bytes each: interface name, request number, value, length, pointer. ENXIO and EOPNOTSUPP mean "the card cannot do that".
`Airport.c` gets them with an interface filter and answers from the OpenBSD stack. Every structure begins with its version, 1.

| Request | Hex | Answer |
|---|---|---|
| network name, BSSID, channel | 1, 9, 4 | 32 bytes at most; 6 bytes; version + `{version, number, flags}` |
| start a scan | set a | 5,528 bytes; ours scans all channels and ignores what would narrow it |
| one result of the scan | b | 2,280 bytes, see `struct found`; **EIO after the last one** |
| state, op mode, PHY modes | d, f, e | `{version, state}`; in `value`; `{version, supported, active}` |
| signal | 10 | 13 words, dBm in words 3 and 7 |
| power | 13, and set | `{version, radios, state[4]}` |
| join | set 14 | 656 bytes, see `struct join`. For WPA2 macOS has already made the 32-byte key of the password |
| result of it | 15 | in `value`: 0 pending, 1 done; asked every 20 ms for 10 s |
| leave | set 16 | |
| channels | 1b, fe | version, count, 12 bytes each, 400 at most |
| driver, hardware | 2b, 2c | text |
| the network in use | 67 | like a result |

**Events** go out as kernel events of vendor Apple, class 6 (`KEV_IEEE80211_CLASS`), subclass 1, with `net_event_data`: 1 power, 2 name, 3 BSSID, 4 link,
10 scan done. A scan waits for the last one for up to 20 s.

Only root may ask: `airportd` is root, and it decides which program may know the names of networks. WEP, WPA3 and 802.1X are refused.

`sysctl debug.tb371fc_wifi_requests` lists each request that came, its length, the answer and how often, and no contents. So it shows what to do next.
For QEMU, which has no radio, the card of the USB cable can take its part: with `usb-ethernet-as-wifi=1` as a Wi-Fi card without a radio, with
`=2` with the three invented networks of `AirportTest.c`.

**State, 2027-01-02, QEMU.** With `=1`: `networksetup` lists "Wi-Fi", `airportd` opens the card through the two ioctls and asks it, and
`networksetup -getairportpower en0` says "Off", which is right there. With `=2`: "On", and a scan is started. Its results were asked for at once, without
waiting for the event, and we answered "busy"; now the answer waits for the scan. **That has not run yet, nor has the tablet.**
Seen in the list of requests and not answered: get 5f to 61 (virtual interfaces), 73, cf; set 5, 200, 23f, 1d5. `airportd` goes on without them.

**A system from before** has a network service of the type Ethernet for `en0`, and then all of this answers "All Wi-Fi network services are disabled".
Once: `networksetup -createnetworkservice Wi-Fi en0`, then `networksetup -removenetworkservice USB` (the old one's name). Seen to help in QEMU.
