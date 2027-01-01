#!/bin/bash
# SPDX-License-Identifier: BSD-2-Clause-Patent
# Wi-Fi and the owner's own remote tools (mcp-relay, a Node.js program) without a cable. A service of launchd.
# The image holds no name, password or token. The owner puts them into the directory below, which only root can read. They stay
# when the card has a partition for the Data volume, and are gone with the next start when that volume is in memory:
#   wifi          two lines, the network's name and its password
#   device.json   what mcp-relay wrote when the tablet was paired, or
#   code          a pairing code that was not used yet
D=/private/var/db/tablet-relay B=/usr/local/lib/mcp-relay
umask 077
mkdir -p $D /private/var/root
cd $D || exit 1
export HOME=/private/var/root PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
card=en0	# configd gives the built-in card this name (package/Tb371fcInput/EthernetPort.cpp)
# The files may come in any order and at any time: Wi-Fi also later, and again after a wrong password. A network that is out of reach at
# the start, or that goes away, is tried again every half minute.
join() {
	done=
	while :; do
		if [ -s wifi ]; then
			now=$(/usr/bin/stat -f %m wifi)
			# A link is not enough: the system can set the card up anew after the first try, and the address is gone.
			case "$now $(/sbin/ifconfig $card 2>/dev/null | /usr/bin/grep -v 'inet 169\.254\.')" in
			"$done "*"inet "*"status: active"*) ;;
			*)	/sbin/ifconfig $card up
				/usr/local/libexec/tablet-wifi-join < wifi || echo "tablet-relay: Wi-Fi join refused"
				done=$now
				/usr/sbin/ipconfig set $card DHCP
				sleep 25;;
			esac
		fi
		sleep 5
	done
}
join &
# The code works once and the network may come later: it stays until the relay has made its device.json.
while :; do
	until [ -s device.json ] || [ -s code ]; do sleep 5; done
	set -- connect --root / --config $D/device.json --name tb371fc-macos --packs minimal --no-auto-update
	if [ -s device.json ]; then rm -f code; else set -- "$@" --code "$(cat code)"; fi
	$B/node $B/cli.cjs "$@"
	sleep 10
done
