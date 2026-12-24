#!/bin/sh
# Functions shared only by root-owned, verified payload scripts.
ZPORT_LABEL=system/local.yokich.zapretport
ZPORT_ANCHOR=com.apple/zapret-port
ZPORT_BASE='/Library/Application Support/ZapretPort'
ZPORT_TOKEN=/var/run/zapret-port.pf-token
ZPORT_OWNER=/var/run/zapret-port.owner
ZPORT_LOCK=/var/run/zapret-port.lock
# Fixed non-login service identity used by upstream nfqws after opening BPF.
ZPORT_ENGINE_UID=2147483647
ZPORT_ENGINE_GID=2147483647

# Lock only short PF+owner transitions. No daemon or probe inherits this FD.
with_pf_lock() (
    umask 077
    exec 9>"$ZPORT_LOCK"
    /usr/bin/lockf -t 5 9 || { echo 'Не удалось получить блокировку PF ZapretPort.' >&2; exit 1; }
    "$@"
)

# Only our anchor's filter rules; NEVER flush global states, sources or info.
clear_own_rules() {
    /sbin/pfctl -a "$ZPORT_ANCHOR" -F rules >/dev/null 2>&1 || { echo 'Не удалось очистить правила PF ZapretPort.' >&2; return 1; }
    rules=$(/sbin/pfctl -a "$ZPORT_ANCHOR" -sr 2>/dev/null) || { echo 'Не удалось проверить правила PF ZapretPort.' >&2; return 1; }
    [ -z "$rules" ] || { echo 'Правила PF ZapretPort остались активны.' >&2; return 1; }
}

release_own_token() {
    [ -e "$ZPORT_TOKEN" ] || return 0
    [ -s "$ZPORT_TOKEN" ] || { echo 'Пустой файл токена PF ZapretPort.' >&2; return 1; }
    token=$(/bin/cat "$ZPORT_TOKEN") || return 1
    case "$token" in ''|*[!0-9]*) echo 'Недопустимый токен PF ZapretPort.' >&2; return 1 ;; esac
    /sbin/pfctl -X "$token" >/dev/null 2>&1 || { echo 'Не удалось освободить токен PF ZapretPort.' >&2; return 1; }
    /bin/rm -f "$ZPORT_TOKEN"
}

own_generation() {
    [ -f "$ZPORT_OWNER" ] && [ "$(/bin/cat "$ZPORT_OWNER" 2>/dev/null)" = "$1" ]
}

# Return the exact installed process (not an unrelated same-name program).
engine_processes() {
    /bin/ps -axo pid=,ppid=,uid=,comm= | /usr/bin/awk -v uid="$ZPORT_ENGINE_UID" '($3==0 || $3==uid) && $0 ~ /\/Library\/Application Support\/ZapretPort\/bin\/zport-engine$/ {print $1, $2, $3}'
}

loaded_pid() {
    info=$(/bin/launchctl print "$ZPORT_LABEL" 2>/dev/null) || return 1
    printf '%s\n' "$info" | /usr/bin/grep -Eq '^[[:space:]]*state = running[[:space:]]*$' || return 1
    pid=$(printf '%s\n' "$info" | /usr/bin/awk '/^[[:space:]]*pid = [0-9]+[[:space:]]*$/ {print $3; exit}')
    [ -n "$pid" ] || return 1
    printf '%s\n' "$pid"
}

# Distinguish an absent label from other launchctl errors.
label_absent() {
    if info=$(/bin/launchctl print "$ZPORT_LABEL" 2>&1); then return 1; fi
    printf '%s\n' "$info" | /usr/bin/grep -qi 'could not find service'
}

# In verbose mode print only predicate names; no network addresses, user lists,
# configuration contents, or packet logs.
health_fail() {
    [ "${1:-}" = diagnose ] && printf '%s\n' "$2" >&2
    return 1
}
healthy_engine() {
    mode=${1:-quiet}
    supervisor=$(loaded_pid) || { health_fail "$mode" 'launchd: служба не работает'; return 1; }
    engine=$(engine_processes | /usr/bin/awk -v parent="$supervisor" -v uid="$ZPORT_ENGINE_UID" '$2==parent && $3==uid {print $1; exit}')
    [ -n "$engine" ] || { health_fail "$mode" 'Движок не сохраняет рабочий процесс после сброса привилегий'; return 1; }
    own_generation "$supervisor" || { health_fail "$mode" 'Несовпадение поколения службы'; return 1; }
    /sbin/ifconfig utun50 2>/dev/null | /usr/bin/grep -Eq 'inet[[:space:]]+10\.77\.0\.1[[:space:]]+-->[[:space:]]+10\.77\.0\.2([[:space:]]|$)' || { health_fail "$mode" 'UTUN не настроен'; return 1; }
    /sbin/pfctl -s info 2>/dev/null | /usr/bin/grep -q '^Status: Enabled' || { health_fail "$mode" 'PF не включён'; return 1; }
    /sbin/pfctl -sr 2>/dev/null | /usr/bin/grep -Eq 'anchor "com\.apple/(\*|zapret-port)"' || { health_fail "$mode" 'Родительский PF anchor отсутствует'; return 1; }
    rules=$(/sbin/pfctl -a "$ZPORT_ANCHOR" -sr 2>/dev/null) || { health_fail "$mode" 'PF anchor недоступен'; return 1; }
    printf '%s\n' "$rules" | /usr/bin/grep -Eq 'route-to.*utun50.*proto tcp.*to ! <zport_bypass4>' || { health_fail "$mode" 'Правила TCP PF не загружены'; return 1; }
    printf '%s\n' "$rules" | /usr/bin/grep -Eq 'route-to.*utun50.*proto udp.*to ! <zport_bypass4>' || { health_fail "$mode" 'Правила UDP PF не загружены'; return 1; }
    printf '%s\n' "$engine"
}
# The root-only engine log is never copied to the user. Emit approved categories.
explain_engine_failure() {
    engine_log="$ZPORT_BASE/engine.log"
    [ -f "$engine_log" ] || return 0
    if /usr/bin/tail -100 "$engine_log" | /usr/bin/grep -Eiq 'cannot access (hostlist|ipset) file|file_open_test'; then
        echo 'Движок: списки недоступны после сброса привилегий.' >&2
    fi
    if /usr/bin/tail -100 "$engine_log" | /usr/bin/grep -Eiq 'setgroups:|setgid:|setuid:|droproot:'; then
        echo 'Движок: ошибка понижения привилегий.' >&2
    fi
    if /usr/bin/tail -100 "$engine_log" | /usr/bin/grep -Eiq 'open utun:|initialize BPF sender|BPF reinject|read utun:'; then
        echo 'Движок: ошибка открытия или ввода/вывода UTUN/BPF.' >&2
    fi
}
