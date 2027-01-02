# The owner's remote tools on the tablet, without a cable

`tablet-relay.sh` is a service of launchd in the root. It joins the owner's Wi-Fi and starts mcp-relay, a Node.js program that gives the owner's
own assistants a shell on the tablet. So the tablet can hang on a fast charger and not on the debugging computer.

The root holds no name of a network, no password and no token. The owner puts them into `/private/var/db/tablet-relay` (see the head of the
script). On a card with a partition for the Data volume they stay there, readable by root only, and the tablet is online again after every start.
With the Data volume in memory the next start has forgotten them. Whoever has the card can read them: the partition is not encrypted.

Files of the own tree, none of them in this repository:

| Path in the root | Origin |
|---|---|
| `/usr/local/libexec/tablet-relay` | `tablet-relay.sh` |
| `/usr/local/libexec/tablet-wifi-join` | `wifi-join.c`, built by `build.sh SDK CLANG OUT`: gives the name and password to the driver without showing them in the list of processes |
| `/usr/local/lib/mcp-relay/node` | `bin/node` of `node-v24.24.0-darwin-arm64.tar.xz` from nodejs.org, checked against its `SHASUMS256.txt` |
| `/usr/local/lib/mcp-relay/cli.cjs` | `dist/cli.cjs` of the npm package `@cyjin/mcp-relay` 0.1.15 |

## Wi-Fi selection and recovery

While `wifi` is present, the relay checks the hardware ports every five seconds. On the reported v83 layout,
`networksetup -listallhardwareports` pairs Ethernet Adapter with `en1` and Wi-Fi with `en2`. The relay follows the
Wi-Fi record across renumbering. It reads the values under localized labels and accepts both `:` and `：`.

If the port list is unavailable, `ifconfig -av` can identify a single wireless interface. An older root can also have
just `en0` and a running QCA driver. For that layout the relay checks for the built-in `Tb371fcEthernet` interface
in IOKit or the early driver's direct registration outside both IOKit and the hardware port list. It skips ambiguous
devices, wired adapters and the USB cable's fixed MAC, including the simulated Wi-Fi mode.

The relay waits when Wi-Fi is switched off, the driver is starting or stopped, or a power reply is unrecognized.
It requests the C locale and recognizes English and Chinese power replies. When the power query is unavailable,
the QCA driver must report `running`. The relay reads only the first line of `debug.tb371fc_wifi` for driver state.

| Observation | Relay action |
|---|---|
| Associated at startup or after a rewrite of the same network name | Adopt the link, even when the current name is hidden. |
| Associated with only IPv6, a link-local address or no address | Request DHCP on that interface and retry after 30 seconds if needed. |
| Disconnected | Bring up the interface and send the two-line profile to `tablet-wifi-join` on standard input. Retry after 30 seconds while disconnected. |
| The owner changes the network name during a live connection | Try the new name once unless already associated with it. If the switch fails, keep the working link. |

Run `python3 -B tests/test_route_a_mac_relay.py -v` from the repository root. The fixture runs the Wi-Fi loop with
synthetic command output and a simulated clock.

On 2027-01-02 the v83 tablet reported Ethernet on `en1` and Wi-Fi on `en2`.
The old `out9` script kept checking `en0`. During one observation it lost
the link 14 times. Pausing just its Wi-Fi child left the relay running and
the link stayed up for about 12 minutes. From a subsequent disconnected
state (`SCAN`, no lease), a temporary copy of the loop from `f39010a`
selected `en2`, reached `RUN` and obtained an IPv4 address. Both
`www.apple.com` and `idmsa.apple.com` returned HTTP 200 with successful
certificate verification. The driver recorded one link-up and zero
link-down events over the next eight minutes. After `networksetup`
turned Wi-Fi off, the interface was still inactive at nine seconds.
Turning Wi-Fi on restored the address by the seven-second check.
Both HTTPS requests succeeded again. The driver recorded one down/up
pair for this cycle. Startup from an updated root still needs verification.

## State

QEMU, 2027-01-01: the root's own `node` runs JavaScript (`v24.24.0 arm64`). `cli.cjs --version` answers 0.1.15.

The tablet, 2027-01-01: paired with a code over the owner's Wi-Fi, shown as an online device, and commands ran as root with no cable but the charger's.
`tablet-wifi-join` is newer than that run: before, `sysctl` took the password as an argument.

## Programs that are not in the root

The trust cache names the root's own files only. For every other program the kernel asks `amfid`. Roots before 2027-01-01 had no `amfid`, and
each downloaded program was killed in exec ("code signature validation failed fatally"). With `amfid` the unchanged `node` of nodejs.org passes
the signature check in QEMU. It then hung: `syspolicyd` asked XProtect's scanner (`com.apple.XprotectFramework.AnalysisService`), which the root
did not have, and its databases' directory was missing. `l1.env` now takes both from Apple's image. With that root the same `node`, downloaded in
the running guest, prints `v24.24.0 arm64` and ends with 0; the first start takes 21 s in QEMU. Nothing of Apple's checks is switched off.
What is installed this way is lost at the next start, as long as the Data volume is in memory.
