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
# configd can assign a different unit after a restore. Match port and device
# values in the same record, independent of the localized field names.
wifi_device() {
	local ports devices interfaces registry
	ports=$(/usr/sbin/networksetup -listallhardwareports 2>/dev/null)
	devices=$(/usr/bin/awk '
		{
			gsub(/：/, ":")
			sub(/^[^:]*:[ \t]*/, "")
			sub(/[ \t\r]+$/, "")
			if (wifi && /^en[0-9]+$/) print
			wifi = /^(Wi-Fi|Wi‑Fi|WiFi|AirPort|WLAN|无线局域网)$/
		}' <<< "$ports") || return 1
	if [ -n "$devices" ]; then
		[[ $devices =~ ^en[0-9]+$ ]] || return 1
		printf '%s\n' "$devices"
		return
	fi

	# ifconfig -v reports the Wi-Fi subfamily even during configd startup.
	interfaces=$(/sbin/ifconfig -av 2>/dev/null) || return 1
	devices=$(/usr/bin/awk '
		/^[^ \t]/ {
			name = ""
			if (/^en[0-9]+:/) {
				name = $1
				sub(/:$/, "", name)
				count++
				only = name
			}
		}
		name && /type: Wi-Fi|media: (IEEE )?802\.11/ { wifi[name] = 1 }
		END {
			for (name in wifi) { found = name; n++ }
			if (n == 1) print found
			else if (!n && count == 1 && only == "en0") print "legacy"
			else exit 1
		}' <<< "$interfaces") || return 1
	if [ "$devices" = legacy ]; then
		# Before AirPortDriver the sole QCA card appeared as Ethernet.
		# The IOKit version is built in, unlike the USB cable. The older
		# direct ifnet has no entry in either configd or IOKit.
		[ "$1" = running ] || return 1
		registry=$(/usr/sbin/ioreg -r -c Tb371fcEthernet -d 2 -l 2>/dev/null) || return 1
		if [[ $registry != *'"BSD Name" = "en0"'* || $registry != *'"IOBuiltin" = Yes'* ]]; then
			[[ ! $ports =~ en[0-9]+ ]] || return 1
			registry=$(/usr/sbin/ioreg -r -c IONetworkInterface -d 1 -l 2>/dev/null) || return 1
			[[ $registry != *'"BSD Name" = "en0"'* ]] || return 1
		fi
	fi
	printf '%s\n' "$devices"
}

wifi_step() {
	local name state radio card info power field value rest link='' address='' current legacy=0
	IFS= read -r name < wifi || :
	[ -n "$name" ] || return
	# Only the first line of tbw_status is relevant. The scan list is private.
	state=$(/usr/sbin/sysctl -n debug.tb371fc_wifi 2>/dev/null | /usr/bin/head -n 1)
	radio=${state%%,*}
	case "$radio" in stopped|"not started"|"no card") return ;; esac
	card=$(wifi_device "$radio") || return
	if [ "$card" = legacy ]; then card=en0; legacy=1; fi
	info=$(/sbin/ifconfig -v "$card" 2>/dev/null) || return
	[[ $info == "$card:"* ]] || return
	while read -r field value rest; do
		case "$field" in
		type:)	[[ $value == Wi-Fi || ( $legacy == 1 && $value == Ethernet ) ]] || return ;;
		media:)	[[ $value$rest != *baseT* ]] || return ;;
		ether)	# UsbNetwork.c also has a synthetic Wi-Fi mode for QEMU.
			[[ $value =~ ^0?2:54:42:37:31:0?2$ ]] && return ;;
		status:) case "$value" in
			active|associated) link=up ;;
			inactive|disassociated) link=down ;;
			no) [ "$rest" = carrier ] && link=down ;;
			esac ;;
		inet)	case "$value" in
			0.*|127.*|169.254.*) ;;
			*.*.*.*) address=yes ;;
			esac ;;
		esac
	done <<< "$info"
	power=$(/usr/sbin/networksetup -getairportpower "$card" 2>/dev/null)
	if [[ $legacy == 1 && $power == "en0 is not a Wi-Fi interface." ]]; then power=''; fi
	power=${power//：/:}
	power=${power##*:}
	case "${power//[[:space:]]/}" in
	On|开启|已开启|开|打开|已打开) ;;
	"") [ "$radio" = running ] || return ;; # Older roots lack the AirPort power query.
	*) return ;; # Off, disabled service, or an unrecognized power reply.
	esac

	# The driver may already be associated while configd rebuilds the service.
	case "$state" in
	"running, "*"link up,"*) link=up ;;
	"running, state AUTH,"*|"running, state ASSOC,"*|"running, state RUN,"*) return ;;
	"running, "*"link down,"*) [ "$link" = up ] || link=down ;;
	esac
	# A positive association also covers a lagging interface status. A
	# redacted or unavailable network name cannot disprove a live link.
	if [[ $link != up || ( -n $previous && $name != "$previous" ) ]]; then
		current=$(/usr/sbin/networksetup -getairportnetwork "$card" 2>/dev/null) || current=
		case "$current" in
		*"：$name"|*": $name"|*"： $name") link=up; previous=$name ;;
		"Current Wi-Fi Network: "?*|"Current AirPort Network: "?*|"当前 Wi-Fi 网络："?*) link=up ;;
		esac
	fi
	[ -n "$link" ] || return
	# Adopt a live link on startup. A rewrite of the same profile or a
	# missing lease is never a reason to restart association.
	if [[ $link == up && ( -z $previous || $name == "$previous" ) ]]; then
		previous=$name
		if [ -n "$address" ]; then
			next_dhcp=0
		elif (( SECONDS >= next_dhcp )); then
			next_dhcp=$((SECONDS + 30))
			/usr/sbin/ipconfig set "$card" DHCP
		fi
	elif (( SECONDS >= next_join )); then
		next_join=$((SECONDS + 30))
		if [ "$link" = down ]; then /sbin/ifconfig "$card" up || return; fi
		# A refused profile change gets one try on a live link. A lost
		# link keeps retrying, including after a corrected profile arrives.
		previous=$name
		if /usr/local/libexec/tablet-wifi-join < wifi; then
			next_dhcp=0
		else
			echo "tablet-relay: Wi-Fi join refused"
		fi
	fi
}

join() {
	local previous='' next_join=0 next_dhcp=0
	export LC_ALL=C LANG=C
	while :; do
		if [ -s wifi ]; then wifi_step; fi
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
