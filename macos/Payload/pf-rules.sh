#!/bin/sh
# Pure renderer: prints an anchor ruleset, never opens /dev/pf.
# Optional validated TG WS Proxy DC IPv4 addresses from stdin (one per line).
set -eu
IFACE=${1:?}
case "$IFACE" in *[!A-Za-z0-9]*) exit 1 ;; esac
printf '%s\n' "$IFACE" | /usr/bin/grep -Eq '^(en|bridge|bond|vlan)[0-9]+$' || { echo 'Неподдерживаемый физический интерфейс.' >&2; exit 1; }
# Fixed local/private destinations plus the published Telegram IPv4 ranges.
# https://core.telegram.org/resources/cidr.txt (checked 2026-12-24)
FIXED='0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4, 91.108.56.0/22, 91.108.4.0/22, 91.108.8.0/22, 91.108.16.0/22, 91.108.12.0/22, 149.154.160.0/20, 91.105.192.0/23, 91.108.20.0/22, 185.76.151.0/24'
# Re-validate inputs across the privilege boundary; no raw user strings enter PF.
EXTRA=$(/usr/bin/awk '
    NR>32 {bad=1}
    NF!=1 || $0!~/^[0-9.]+$/ {bad=1; next}
    {
        if(split($0,a,"\\.")!=4) {bad=1; next}
        for(i=1;i<=4;i++) if(a[i]!~/^[0-9]+$/||length(a[i])>3||a[i]+0>255||(length(a[i])>1&&a[i]~/^0/)) bad=1
        if(!bad){ip=sprintf("%d.%d.%d.%d/32",a[1],a[2],a[3],a[4]); if(!seen[ip]++) out=out ", " ip}
    }
    END {if(bad)exit 1;printf "%s",out}
') || { echo 'Некорректный адрес DC; правила не сформированы.' >&2; exit 1; }
printf 'table <zport_bypass4> const { %s%s }\n' "$FIXED" "$EXTRA"
# Excluded destinations do not match this anchor. No early positive pass is
# installed, so unrelated firewall policy and other anchors remain in control.
printf 'pass out quick on %s route-to (utun50 10.77.0.2) inet proto tcp from any to ! <zport_bypass4> port {80,443,2053,2083,2087,2096,8443} user { >root } no state\n' "$IFACE"
printf 'pass out quick on %s route-to (utun50 10.77.0.2) inet proto udp from any to ! <zport_bypass4> port {443,19294:19344,50000:50100} user { >root } no state\n' "$IFACE"
