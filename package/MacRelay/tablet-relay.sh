#!/bin/bash
# SPDX-License-Identifier: BSD-2-Clause-Patent
# Wi-Fi and the owner's own remote tools (mcp-relay, a Node.js program) without a cable. A service of launchd.
# The image holds no name, password or token. The owner puts them into the directory below after the start; the Data volume is in
# memory, so they are gone with the next start:
#   wifi          two lines, the network's name and its password
#   device.json   what mcp-relay wrote when the tablet was paired, or
#   code          a pairing code that was not used yet
D=/private/var/db/tablet-relay B=/usr/local/lib/mcp-relay
umask 077
mkdir -p $D /private/var/root
cd $D || exit 1
export HOME=/private/var/root PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
until [ -s wifi ] || [ -s device.json ] || [ -s code ]; do sleep 5; done
if [ -s wifi ]; then
	/usr/sbin/sysctl "debug.tb371fc_wifi_join=$(cat wifi)" >/dev/null 2>&1 || echo "tablet-relay: Wi-Fi join refused"
	rm -f wifi
	/usr/sbin/ipconfig set en1 DHCP
fi
until [ -s device.json ] || [ -s code ]; do sleep 5; done
set -- connect --root / --config $D/device.json --name tb371fc-macos --packs minimal --no-auto-update
if [ ! -s device.json ]; then set -- "$@" --code "$(cat code)"; rm -f code; fi
exec $B/node $B/cli.cjs "$@"
