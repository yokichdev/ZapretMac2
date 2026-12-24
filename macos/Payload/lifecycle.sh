#!/bin/sh
# Functions shared only by root-owned, verified payload scripts.
ZPORT_LABEL=system/local.yokich.zapretport
ZPORT_ANCHOR=com.apple/zapret-port
ZPORT_BASE='/Library/Application Support/ZapretPort'
ZPORT_TOKEN=/var/run/zapret-port.pf-token
ZPORT_OWNER=/var/run/zapret-port.owner
ZPORT_LOCK=/var/run/zapret-port.lock
ZPORT_OPERATION_LOCK=/var/run/zapret-port.operation.lock
ZPORT_TEST_STATE=/var/run/zapret-port.test-session
# Fixed non-login service identity used by upstream nfqws after opening BPF.
ZPORT_ENGINE_UID=2147483647
ZPORT_ENGINE_GID=2147483647

# Serializes install/stop/restart/uninstall and a whole strategy test across
# different GUI instances or CLI administrators. Nested scripts inherit the
# marker from the one root lock holder; daemons never take this operation lock.
operation_guard() {
    [ "$(/usr/bin/id -u)" = 0 ] || { echo 'Требуются права администратора.' >&2; exit 1; }
    [ "${ZPORT_OPERATION_HELD:-}" != 1 ] || return 0
    # BSD lockf can lock an inherited file descriptor. This avoids re-exec
    # of a root-private script with a different real/effective UID.
    op_umask=$(umask)
    umask 077
    exec 8>"$ZPORT_OPERATION_LOCK"
    umask "$op_umask"
    if /usr/bin/lockf -t 2 8; then
        export ZPORT_OPERATION_HELD=1
    else
        op_rc=$?
        [ "$op_rc" != 75 ] || echo 'Другая операция ZapretPort выполняется; дождись её или останови тест.' >&2
        exit "$op_rc"
    fi
}

# Root-owned test session: temporary profile selection never touches the user's
# persistent files. PID + process start time prevents stale PID reuse.
process_identity() {
    case "$1" in ''|*[!0-9]*) return 1 ;; esac
    /bin/ps -p "$1" -o uid=,lstart= 2>/dev/null | /usr/bin/awk '$1==0 {gsub(/^[[:space:]]+/, ""); print; found=1} END{exit !found}'
}
# Returns 0 (active), 1 (absent), 2 (invalid), 3 (stale owner). Values remain
# available for the daemon to choose fail-closed behavior after interruption.
read_test_session() {
    [ -e "$ZPORT_TEST_STATE" ] || return 1
    [ -f "$ZPORT_TEST_STATE" ] && [ ! -L "$ZPORT_TEST_STATE" ] || return 2
    [ "$(/usr/bin/stat -f '%u:%Lp' "$ZPORT_TEST_STATE")" = '0:600' ] || return 2
    [ "$(/usr/bin/stat -f %z "$ZPORT_TEST_STATE")" -le 512 ] || return 2
    {
        IFS= read -r TEST_SESSION_PID && IFS= read -r TEST_SESSION_IDENTITY &&
        IFS= read -r TEST_SESSION_UID && IFS= read -r TEST_SESSION_WAS_RUNNING &&
        IFS= read -r TEST_SESSION_STRATEGY && ! IFS= read -r TEST_SESSION_EXTRA
    } < "$ZPORT_TEST_STATE" || return 2
    case "$TEST_SESSION_PID:$TEST_SESSION_UID" in *[!0-9:]*|:*|*:) return 2 ;; esac
    case "$TEST_SESSION_WAS_RUNNING" in 0|1) ;; *) return 2 ;; esac
    case "$TEST_SESSION_STRATEGY" in -) ;; *) printf '%s\n' "$TEST_SESSION_STRATEGY" | /usr/bin/grep -Eq '^general(-[a-z0-9]+)*$' || return 2 ;; esac
    [ -n "$TEST_SESSION_IDENTITY" ] || return 2
    identity=$(process_identity "$TEST_SESSION_PID") || return 3
    [ "$identity" = "$TEST_SESSION_IDENTITY" ] || return 3
}

# Called only under the operation lock, before an explicit new operation.
# Retain a live session when a nested test invokes stop/restart.
clear_stale_test_session() {
    if read_test_session; then return 0; else session_rc=$?; fi
    case "$session_rc" in 1) return 0 ;; 3) /bin/rm -f "$ZPORT_TEST_STATE" ;; *) echo 'Повреждён локальный маркер теста ZapretPort.' >&2; return 1 ;; esac
}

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
    if ! /sbin/pfctl -X "$token" >/dev/null 2>&1; then
        # A previous release may have succeeded before interruption removed
        # the file. Only discard a stale token after a successful reference
        # query confirms absence; never disable PF globally.
        refs=$(/sbin/pfctl -s References 2>&1) || { echo 'Не удалось освободить токен PF ZapretPort.' >&2; return 1; }
        if printf '%s\n' "$refs" | /usr/bin/grep -q 'No pf_enabled references'; then :
        elif printf '%s\n' "$refs" | /usr/bin/grep -q 'TOKENS:' && printf '%s\n' "$refs" | /usr/bin/grep -Eq 'Process Name.*TOKEN.*TIMESTAMP'; then
            # Compare strings: numeric awk equality can round uint64_t tokens.
            if printf '%s\n' "$refs" | /usr/bin/awk -v token="$token" '/^[[:space:]]*[0-9]+[[:space:]]/{for(i=2;i<=NF;i++) if ("x"$i=="x"token)found=1} END{exit !found}'; then
                echo 'Ссылка PF ZapretPort ещё существует; токен сохранён.' >&2; return 1
            fi
        else echo 'Не удалось проверить существование токена PF ZapretPort.' >&2; return 1
        fi
    fi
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

# The exact child must reach post-drop state before the runner may configure
# utun50. Existence of an interface alone is not ownership.
engine_ready() {
    engine_processes | /usr/bin/awk -v wanted="$1" -v parent="$2" -v uid="$ZPORT_ENGINE_UID" '$1==wanted && $2==parent && $3==uid {found=1} END{exit !found}'
}

# PF expands the renderer's port lists into ten rules. Verify each once,
# including interface, route target, excluded table, user and statelessness.
validate_anchor_rules() {
    /usr/bin/awk -v iface="$1" '
        BEGIN {
            tcp["80"]=1; tcp["443"]=1; tcp["2053"]=1; tcp["2083"]=1; tcp["2087"]=1; tcp["2096"]=1; tcp["8443"]=1;
            udp["443"]=1; udp["19294:19344"]=1; udp["50000:50100"]=1;
        }
        /^[[:space:]]*$/ {next}
        {
            line=$0; gsub(/[[:space:]]+/," ",line); sub(/^ /,"",line); sub(/ $/,"",line)
            if (line !~ /^pass out quick on / || index(line," on "iface" ")==0 || line !~ /route-to \(utun50 10\.77\.0\.2\)/ || line !~ / inet proto (tcp|udp) / || line !~ / from any to ! ?<zport_bypass4> port / || line !~ / user > (0|root) no state$/) {bad=1; next}
            protocol=(line ~ / proto tcp / ? "tcp" : "udp")
            value=line; sub(/^.* port /,"",value); sub(/ user > .*$/,"",value); sub(/^= /,"",value)
            if (protocol=="tcp") {if (!(value in tcp) || seen["t"value]++) bad=1}
            else {if (!(value in udp) || seen["u"value]++) bad=1}
            count++
        }
        END {exit !(count==10 && !bad)}
    '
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
    intercept_ready "$mode" || return 1
    printf '%s\n' "$engine"
}
intercept_ready() {
    mode=${1:-quiet}
    /sbin/ifconfig utun50 2>/dev/null | /usr/bin/grep -Eq 'inet[[:space:]]+10\.77\.0\.1[[:space:]]+-->[[:space:]]+10\.77\.0\.2([[:space:]]|$)' || { health_fail "$mode" 'UTUN не настроен'; return 1; }
    /sbin/pfctl -s info 2>/dev/null | /usr/bin/grep -q '^Status: Enabled' || { health_fail "$mode" 'PF не включён'; return 1; }
    /sbin/pfctl -sr 2>/dev/null | /usr/bin/grep -Eq 'anchor "com\.apple/(\*|zapret-port)"' || { health_fail "$mode" 'Родительский PF anchor отсутствует'; return 1; }
    iface=$(/sbin/route -n get default 2>/dev/null | /usr/bin/awk '/interface:/{print $2; exit}')
    [ -n "$iface" ] || { health_fail "$mode" 'Нет физического интерфейса по умолчанию'; return 1; }
    rules=$(/sbin/pfctl -a "$ZPORT_ANCHOR" -sr 2>/dev/null) || { health_fail "$mode" 'PF anchor недоступен'; return 1; }
    printf '%s\n' "$rules" | validate_anchor_rules "$iface" || { health_fail "$mode" 'PF anchor не содержит полного набора правил ZapretPort'; return 1; }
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
