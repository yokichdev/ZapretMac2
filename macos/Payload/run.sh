#!/bin/sh
set -eu

DATA_ROOT=$1
BASE='/Library/Application Support/ZapretPort'
export LC_ALL=C
. "$BASE/lifecycle.sh"
ENGINE_PID=
WATCHDOG_PID=
DRY_CONFIG=

umask 077
case "$DATA_ROOT" in /Users/*/'Library/Application Support/ZapretPort') ;; *) exit 1 ;; esac
USERNAME=${DATA_ROOT#/Users/}; USERNAME=${USERNAME%%/*}
case "$USERNAME" in ''|*[!A-Za-z0-9._-]*|.|..|-*) exit 1 ;; esac
[ "$DATA_ROOT" = "/Users/$USERNAME/Library/Application Support/ZapretPort" ] || exit 1
OWNER_UID=$(/usr/bin/id -u "$USERNAME")
[ "$OWNER_UID" -ge 500 ] || exit 1
# Never have a privileged process open a user-controlled file for reading.
# The expanded data is bounded; symlinks/invalid files are not treated as settings.
read_user_file() {
    /usr/bin/sudo -n -u "#$OWNER_UID" -H /bin/sh -c '
        [ -f "$1" ] && [ ! -L "$1" ] || exit 1
        [ "$(/usr/bin/stat -f %z "$1")" -lt "$2" ] || exit 1
        /usr/bin/head -c "$2" "$1"
    ' sh "$1" "$2"
}
if /sbin/ifconfig utun50 >/dev/null 2>&1; then echo 'utun50 занят' >&2; exit 1; fi

init_generation() {
    clear_own_rules || return 1
    release_own_token || return 1
    printf '%s\n' "$$" >"$ZPORT_OWNER"
}
cleanup_generation() {
    own_generation "$$" || return 0
    rc=0
    clear_own_rules || rc=1
    release_own_token || rc=1
    /bin/rm -f "$ZPORT_OWNER" || rc=1
    return "$rc"
}
own_child() {
    /bin/ps -p "$1" -o ppid= 2>/dev/null | /usr/bin/awk -v parent="$$" '$1==parent{found=1} END{exit !found}'
}
cleanup() {
    rc=$?
    trap - EXIT INT TERM HUP
    if [ -n "$WATCHDOG_PID" ] && own_child "$WATCHDOG_PID"; then kill "$WATCHDOG_PID" >/dev/null 2>&1 || true; fi
    with_pf_lock cleanup_generation || rc=1
    if [ -n "$ENGINE_PID" ] && own_child "$ENGINE_PID"; then kill "$ENGINE_PID" >/dev/null 2>&1 || true; fi
    if [ -n "$WATCHDOG_PID" ]; then wait "$WATCHDOG_PID" >/dev/null 2>&1 || true; fi
    if [ -n "$ENGINE_PID" ]; then wait "$ENGINE_PID" >/dev/null 2>&1 || true; fi
    if [ -n "$DRY_CONFIG" ]; then /bin/rm -f "$DRY_CONFIG" || rc=1; fi
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP
with_pf_lock init_generation

TEST_ACTIVE=0
if read_test_session; then
    [ "$TEST_SESSION_UID" = "$OWNER_UID" ] || { echo 'Тест относится к другому пользователю.' >&2; exit 1; }
    # During baseline discovery the test intentionally keeps the service stopped.
    [ "$TEST_SESSION_STRATEGY" != - ] || exit 0
    TEST_ACTIVE=1
    ACTIVE_TEST_PID=$TEST_SESSION_PID
    ACTIVE_TEST_IDENTITY=$TEST_SESSION_IDENTITY
    ACTIVE_TEST_WAS_RUNNING=$TEST_SESSION_WAS_RUNNING
else
    TEST_SESSION_RC=$?
    case "$TEST_SESSION_RC" in
        1) ;;
        3) [ "$TEST_SESSION_WAS_RUNNING" = 1 ] || exit 0 ;; # interrupted, originally stopped
        *) echo 'Некорректный маркер теста; перехват не включён.' >&2; exit 0 ;;
    esac
fi

PHYSICAL_IFACE=$(/sbin/route -n get default | /usr/bin/awk '/interface:/{print $2; exit}')
GATEWAY=$(/sbin/route -n get default | /usr/bin/awk '/gateway:/{print $2; exit}')
if [ -z "$PHYSICAL_IFACE" ] || [ -z "$GATEWAY" ]; then exit 1; fi
# TG WS Proxy uses a loopback listener and direct DC TLS sockets. Read its
# optional DC list under the owner's UID; only validated IPv4 literals emerge.
# If parsing fails, leave the network alone instead of risking interception.
TG_CONFIG="/Users/$USERNAME/Library/Application Support/TgWsProxy/config.json"
read_dc() { /usr/bin/sudo -n -u "#$OWNER_UID" -H "$BASE/proxy-dc.sh" "$TG_CONFIG"; }
DC_IPS=$(read_dc) || {
    echo 'Не удалось прочитать список DC TG WS Proxy; перехват не включён.' >&2; exit 1
}
PF_RULES=$(printf '%s' "$DC_IPS" | "$BASE/pf-rules.sh" "$PHYSICAL_IFACE") || exit 1
/sbin/ping -c 1 -t 1 "$GATEWAY" >/dev/null 2>&1 || true
GATEWAY_MAC=$(/usr/sbin/arp -n "$GATEWAY" | /usr/bin/awk '/ at /{print $4; exit}')
case "$GATEWAY_MAC" in
    *:*:*:*:*:*) ;;
    *) exit 1 ;;
esac

GATEWAY6_MAC=
if /sbin/route -n get -inet6 default >/var/run/zapret-port.route6 2>/dev/null; then
    GATEWAY6=$(/usr/bin/awk '/gateway:/{print $2; exit}' /var/run/zapret-port.route6)
    if [ -n "$GATEWAY6" ]; then
        GATEWAY6_MAC=$(/usr/sbin/ndp -n "$GATEWAY6" 2>/dev/null | /usr/bin/awk '/ at |%/{for(i=1;i<=NF;i++) if($i ~ /^([0-9a-f]{1,2}:){5}[0-9a-f]{1,2}$/){print $i; exit}}')
    fi
fi
/bin/rm -f /var/run/zapret-port.route6

if [ "$TEST_ACTIVE" -eq 1 ]; then
    STRATEGY=$TEST_SESSION_STRATEGY
else
    STRATEGY=$(read_user_file "$DATA_ROOT/selected-strategy" 129) || { echo 'Не удалось прочитать профиль.' >&2; exit 1; }
fi
if ! printf '%s\n' "$STRATEGY" | /usr/bin/grep -Eq '^general(-[a-z0-9]+)*$' || [ ! -f "$BASE/strategies/$STRATEGY.conf.in" ]; then
    echo "Неизвестный профиль" >&2; exit 1
fi

if [ -L "$DATA_ROOT" ] || [ -L "$DATA_ROOT/lists" ] || [ ! -d "$DATA_ROOT/lists" ]; then exit 1; fi
RUNTIME_LISTS="$BASE/lists"
[ ! -L "$RUNTIME_LISTS" ] || exit 1
/bin/mkdir -p "$RUNTIME_LISTS"
# The daemon opens UTUN/BPF as root, then drops to the dedicated UID/GID.
# Lists must remain readable after drop, but not world-readable or writable by the engine.
/usr/sbin/chown -n "0:$ZPORT_ENGINE_GID" "$RUNTIME_LISTS"
/bin/chmod 0750 "$RUNTIME_LISTS"
for NAME in list-general.txt list-general-user.txt list-google.txt list-exclude.txt list-exclude-user.txt ipset-all.txt ipset-exclude.txt ipset-exclude-user.txt; do
    SOURCE_LIST="$DATA_ROOT/lists/$NAME"
    if [ -L "$SOURCE_LIST" ] || [ ! -f "$SOURCE_LIST" ]; then exit 1; fi
    read_user_file "$SOURCE_LIST" 33554433 >"$RUNTIME_LISTS/$NAME.tmp" || exit 1
    [ "$(/usr/bin/stat -f %z "$RUNTIME_LISTS/$NAME.tmp")" -le 33554432 ] || exit 1
    /usr/sbin/chown -n "0:$ZPORT_ENGINE_GID" "$RUNTIME_LISTS/$NAME.tmp"
    /bin/chmod 0640 "$RUNTIME_LISTS/$NAME.tmp"
    /bin/mv "$RUNTIME_LISTS/$NAME.tmp" "$RUNTIME_LISTS/$NAME"
done

if [ "$TEST_ACTIVE" -eq 1 ]; then IPSET_MODE=any; else
    IPSET_MODE=$(read_user_file "$DATA_ROOT/ipset-mode" 33) || { echo 'Не удалось прочитать IPSet.' >&2; exit 1; }
fi
case "$IPSET_MODE" in
    loaded) IPSET="$RUNTIME_LISTS/ipset-all.txt" ;;
    any) IPSET="$BASE/ipset-any.txt" ;;
    none) IPSET="$BASE/ipset-none.txt" ;;
    *) exit 1 ;;
esac

# @FILE consumes argv; the UID must be in the actual file, before profile options.
case "$ZPORT_ENGINE_UID:$ZPORT_ENGINE_GID" in 2147483647:2147483647) ;; *) exit 1 ;; esac
{
    printf '%s\n' "--uid=$ZPORT_ENGINE_UID:$ZPORT_ENGINE_GID"
    /usr/bin/sed -e "s|@BASE@|$BASE|g" -e "s|@LISTS@|$RUNTIME_LISTS|g" -e "s|@IPSET@|$IPSET|g" "$BASE/strategies/$STRATEGY.conf.in"
} > /var/run/zapret-port.conf

# Native engine --dry-run as root exercises its real setgid/setuid and
# test_list_files() before opening UTUN/BPF. Offline tests alone cannot do this.
DRY_CONFIG=$(/usr/bin/mktemp /var/run/zapret-port.preflight.XXXXXXXX)
{ printf '%s\n' '--dry-run'; /bin/cat /var/run/zapret-port.conf; } > "$DRY_CONFIG"
if ! "$BASE/bin/zport-engine" @"$DRY_CONFIG" >>"$BASE/engine.log" 2>&1; then
    echo 'Не пройден запуск движка со сбросом привилегий; сеть не изменена.' >&2
    explain_engine_failure
    exit 1
fi
/bin/rm -f "$DRY_CONFIG"
DRY_CONFIG=

export ZAPRET_IFACE="$PHYSICAL_IFACE"
export ZAPRET_GATEWAY_MAC="$GATEWAY_MAC"
export ZAPRET_GATEWAY6_MAC="$GATEWAY6_MAC"
export ZAPRET_UTUN_UNIT=51
"$BASE/bin/zport-engine" @/var/run/zapret-port.conf >>"$BASE/engine.log" 2>&1 &
ENGINE_PID=$!

route_unchanged() {
    current_iface=$(/sbin/route -n get default 2>/dev/null | /usr/bin/awk '/interface:/{print $2; exit}')
    current_gateway=$(/sbin/route -n get default 2>/dev/null | /usr/bin/awk '/gateway:/{print $2; exit}')
    [ "$current_iface" = "$PHYSICAL_IFACE" ] && [ "$current_gateway" = "$GATEWAY" ]
}
I=0
# Opening UTUN/BPF precedes the engine's privilege drop. A different process
# winning the utun50 race must never have its interface configured by us.
while ! engine_ready "$ENGINE_PID" "$$" || ! /sbin/ifconfig utun50 >/dev/null 2>&1; do
    I=$((I + 1))
    if ! kill -0 "$ENGINE_PID" 2>/dev/null || [ "$I" -gt 100 ]; then exit 1; fi
    sleep 0.1
done
engine_ready "$ENGINE_PID" "$$" && route_unchanged || exit 1
/sbin/ifconfig utun50 10.77.0.1 10.77.0.2 netmask 255.255.255.255 up
"$BASE/watchdog.sh" $$ "$ENGINE_PID" &
WATCHDOG_PID=$!

enable_own_intercept() {
    own_generation "$$" && engine_ready "$ENGINE_PID" "$$" && route_unchanged || return 1
    # Syntax-check the exact rules without loading them before acquiring PF.
    printf '%s\n' "$PF_RULES" | /sbin/pfctl -n -a "$ZPORT_ANCHOR" -f - || return 1
    # Always acquire our own PF reference, even if another app enabled PF.
    PF_INFO=$(/sbin/pfctl -E 2>&1) || { echo 'Не удалось включить PF.' >&2; return 1; }
    TOKEN=$(printf '%s\n' "$PF_INFO" | /usr/bin/awk '$1 == "Token" && $2 == ":" {print $3; exit}')
    case "$TOKEN" in ''|*[!0-9]*) echo 'Не удалось определить токен PF.' >&2; return 1 ;; esac
    printf '%s\n' "$TOKEN" >"$ZPORT_TOKEN" || { /sbin/pfctl -X "$TOKEN" >/dev/null 2>&1 || :; return 1; }
    printf '%s\n' "$PF_RULES" | /sbin/pfctl -a "$ZPORT_ANCHOR" -f -
}
with_pf_lock enable_own_intercept

intercept_ready diagnose || exit 1
CHECK_TICK=0
while kill -0 "$ENGINE_PID" 2>/dev/null; do
    sleep 2
    route_unchanged || exit 1
    if [ "$TEST_ACTIVE" -eq 1 ]; then
        if ! read_test_session || [ "$TEST_SESSION_PID" != "$ACTIVE_TEST_PID" ] || [ "$TEST_SESSION_IDENTITY" != "$ACTIVE_TEST_IDENTITY" ]; then
            # The tester was killed or finished. Do not retain its temporary
            # settings. Restore by restart only if the service was initially on.
            [ "$ACTIVE_TEST_WAS_RUNNING" = 1 ] && exit 1
            exit 0
        fi
    fi
    CHECK_TICK=$((CHECK_TICK+1))
    if [ "$CHECK_TICK" -ge 5 ]; then
        CHECK_TICK=0
        intercept_ready diagnose || exit 1
        # When TG WS Proxy changes its DC list, reload the exclusions instead of
        # continuing to intercept the newly selected direct connection.
        NEW_DC=$(read_dc) || { echo 'Конфигурация TG WS Proxy изменилась и не читается.' >&2; exit 1; }
        [ "$NEW_DC" = "$DC_IPS" ] || exit 1
    fi
done
exit 1
