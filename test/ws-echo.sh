#!/bin/sh
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
# Minimal WebSocket echo server for one small-frame client connection.
key=
cr=$(printf '\r')
while IFS= read -r line; do
	line=${line%$cr}
	[ -z "$line" ] && break
	case $line in
	Sec-WebSocket-Key:*)
		key=${line#Sec-WebSocket-Key:}
		while [ "${key# }" != "$key" ]; do key=${key# }; done ;;
	esac
done
[ -n "$key" ] || exit 1
accept=$(printf '%s' "${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11" | sha1sum | awk '{ print $1 }' | xxd -r -p | base64)
printf 'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n' "$accept"

hexread() {
	dd bs=1 count="$1" 2>/dev/null | xxd -p -c 999999 | tr -d '\n'
}

while :; do
	h=$(hexread 2)
	[ ${#h} -eq 4 ] || exit 0
	b0hex=$(printf %s "$h" | cut -c 1-2)
	b1hex=$(printf %s "$h" | cut -c 3-4)
	b0=$((0x$b0hex)) b1=$((0x$b1hex))
	op=$((b0 & 15))
	len=$((b1 & 127))
	[ $len -lt 126 ] || exit 0
	masked=$((b1 & 128))
	mask=
	[ $masked -eq 0 ] || mask=$(hexread 4)
	[ ${#mask} -eq 8 ] || [ $masked -eq 0 ] || exit 0
	payload=
	[ $len -eq 0 ] || payload=$(hexread "$len")
	[ ${#payload} -eq $((len * 2)) ] || exit 0
	out=$payload
	if [ $masked -ne 0 ] && [ $len -gt 0 ]; then
		out= i=0
		while [ $i -lt $len ]; do
			a=$((2 * i + 1)) b=$((2 * i + 2))
			bytehex=$(printf %s "$payload" | cut -c "$a-$b")
			mi=$((i % 4)) ma=$((2 * mi + 1)) mb=$((2 * mi + 2))
			maskhex=$(printf %s "$mask" | cut -c "$ma-$mb")
			byte=$((0x$bytehex)) mbyte=$((0x$maskhex))
			out=$out$(printf '%02x' $((byte ^ mbyte)))
			i=$((i + 1))
		done
	fi
	case $op in
	8)
		frame=$(printf '88%02x%s' "$len" "$out")
		printf %s "$frame" | xxd -r -p
		exit 0 ;;
	9) first=138 ;; # 0x8a: pong
	*) first=$((128 + op)) ;;
	esac
	frame=$(printf '%02x%02x%s' "$first" "$len" "$out")
	printf %s "$frame" | xxd -r -p
done
