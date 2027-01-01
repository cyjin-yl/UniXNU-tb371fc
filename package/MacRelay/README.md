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
