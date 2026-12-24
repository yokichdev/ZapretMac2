#!/bin/sh
# Read *only* the optional DC address array, with the user's own UID.
# No configuration values other than IPv4 addresses are ever printed.
set -eu
FILE=${1:?}
[ -e "$FILE" ] || exit 0
[ -f "$FILE" ] && [ ! -L "$FILE" ] || exit 1
[ "$(/usr/bin/stat -f %z "$FILE")" -le 65536 ] || exit 1
# Validate a dictionary root; a malformed root array previously looked like a
# missing optional key. No contents (including secrets) leave this user pipe.
/usr/bin/plutil -convert xml1 -o - "$FILE" 2>/dev/null | /usr/bin/awk '
    /^<plist[ >]/ {root=1; next}
    root {sub(/^[[:space:]]+/, ""); ok=($0~/^<dict[\/>]/); exit}
    END {exit !ok}
' || exit 1
# Older proxy versions without a DC array use compiled-in defaults.
TYPE=$(/usr/bin/plutil -type dc_ip "$FILE" 2>/dev/null) || exit 0
[ "$TYPE" = array ] || exit 1
COUNT=$(/usr/bin/plutil -extract dc_ip raw -expect array -o - "$FILE" 2>/dev/null) || exit 1
case "$COUNT" in ''|*[!0-9]*) exit 1 ;; esac
[ "$COUNT" -le 32 ] || exit 1
I=0
while [ "$I" -lt "$COUNT" ]; do
    ITEM=$(/usr/bin/plutil -extract "dc_ip.$I" raw -expect string -o - "$FILE" 2>/dev/null) || exit 1
    I=$((I+1))
    # Flowseal config: DC-number:IPv4. Only IPv4 is intercepted by ZapretPort.
    # Prefix and address literals are strictly checked before emitting.
    IP=$(printf '%s\n' "$ITEM" | /usr/bin/awk '
        NR!=1 {bad=1}
        NR==1 {
            if ($0 !~ /^[0-9]+:[0-9.]+$/) {bad=1; next}
            n=split($0,b,":"); if(n!=2) {bad=1; next}
            if (split(b[2],a,"\\.")!=4) {bad=1; next}
            for(i=1;i<=4;i++) if (a[i]!~/^[0-9]+$/ || length(a[i])>3 || a[i]+0>255 || (length(a[i])>1 && a[i]~/^0/)) bad=1
            if (!bad) out=sprintf("%d.%d.%d.%d",a[1],a[2],a[3],a[4])
        }
        END {if(bad || NR!=1)exit 1; print out}
    ') || exit 1
    printf '%s\n' "$IP"
done
