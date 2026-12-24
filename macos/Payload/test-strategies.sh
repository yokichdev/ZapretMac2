#!/bin/sh
set -u
umask 077
export LC_ALL=C
. "$(/usr/bin/dirname "$0")/lifecycle.sh"
operation_guard "$@"
clear_stale_test_session || exit 1

SOURCE=$1
DATA_ROOT=$2
TEST_UID=$3
TEST_GID=$4
BASE='/Library/Application Support/ZapretPort'
case "$DATA_ROOT" in /Users/*/'Library/Application Support/ZapretPort') ;; *) exit 1 ;; esac
USERNAME=${DATA_ROOT#/Users/}; USERNAME=${USERNAME%%/*}
case "$USERNAME" in ''|*[!A-Za-z0-9._-]*|.|..|-*) exit 1 ;; esac
[ "$DATA_ROOT" = "/Users/$USERNAME/Library/Application Support/ZapretPort" ] || exit 1
[ "$(/usr/bin/id -u "$USERNAME")" = "$TEST_UID" ] && [ "$TEST_UID" -ge 500 ] && [ "$(/usr/bin/id -g "$USERNAME")" = "$TEST_GID" ] || exit 1
# A diagnostic must not create/replace an installation. Install once from the UI first.
[ -x "$BASE/run.sh" ] && [ -x "$BASE/health.sh" ] && [ -f "/Library/LaunchDaemons/local.yokich.zapretport.plist" ] || { echo "Сначала один раз запусти сервис из приложения." >&2; exit 1; }
[ -f "$SOURCE/VERSION" ] && [ -f "$BASE/VERSION" ] && /usr/bin/cmp -s "$SOURCE/VERSION" "$BASE/VERSION" || { echo 'Сначала переустанови службу этой версии.' >&2; exit 1; }
INSTALLED_ROOT=$(/usr/bin/plutil -extract ProgramArguments.1 raw -expect string -o - /Library/LaunchDaemons/local.yokich.zapretport.plist 2>/dev/null) || exit 1
[ "$INSTALLED_ROOT" = "$DATA_ROOT" ] || { echo 'Служба настроена для другого пользователя.' >&2; exit 1; }
SOURCE=$BASE
CANCEL="$DATA_ROOT/strategy-test-cancel"
TMP=$(/usr/bin/mktemp -d /tmp/zapretport-test.XXXXXX) || exit 1
REPORT="$TMP/report"
run_user() { /usr/bin/sudo -n -u "#$TEST_UID" -H "$@"; }
# Publish as the user, replacing the name atomically, never opening a user file as root.
user_write() {
    run_user /bin/sh -c '
        set -eu
        root=$1; name=$2
        [ ! -L "$root" ] && [ -d "$root" ] && [ ! -d "$root/$name" ] || exit 1
        tmp=$(/usr/bin/mktemp "$root/.zport-test.XXXXXX")
        trap "/bin/rm -f -- \"\$tmp\"" EXIT
        /bin/cat > "$tmp"
        /bin/mv -f "$tmp" "$root/$name"
    ' sh "$DATA_ROOT" "$1"
}
ORIGINAL_RUNNING=0
CANCELLED=0
SESSION_STARTED=0
if healthy_engine >/dev/null; then ORIGINAL_RUNNING=1; fi
TEST_IDENTITY=$(process_identity "$$") || { /bin/rm -rf "$TMP"; exit 1; }
write_test_state() {
    session_tmp=$(/usr/bin/mktemp /var/run/zapret-port.test-session.XXXXXXXX) || return 1
    if ! printf '%s\n' "$$" "$TEST_IDENTITY" "$TEST_UID" "$ORIGINAL_RUNNING" "$1" > "$session_tmp" || ! /bin/mv -f "$session_tmp" "$ZPORT_TEST_STATE"; then
        /bin/rm -f "$session_tmp"; return 1
    fi
}
set_progress() { printf '%s\n' "$1" | user_write strategy-test-progress; }
restore() {
    rc=$?
    trap - EXIT INT TERM HUP
    set_progress 'Восстановление исходного состояния' || :
    # Persistent settings were never changed. Stop the test daemon before
    # removing the override; then restore a previously healthy service.
    if [ "$SESSION_STARTED" -eq 1 ]; then
        if "$BASE/stop.sh" >/dev/null 2>&1; then
            /bin/rm -f "$ZPORT_TEST_STATE" || rc=1
            if [ "$ORIGINAL_RUNNING" -eq 1 ]; then "$BASE/restart.sh" >/dev/null 2>&1 || rc=1; fi
        else
            rc=1 # live daemon will detect owner loss and fail closed/recover original mode
        fi
    fi
    if [ -f "$REPORT" ]; then user_write strategy-test.txt < "$REPORT" || rc=1; fi
    run_user /bin/rm -f "$DATA_ROOT/strategy-test-progress" "$CANCEL"
    /bin/rm -rf "$TMP"
    exit "$rc"
}
trap restore EXIT
trap 'exit 1' INT TERM HUP

cancel_requested() {
    [ -e "$CANCEL" ]
}

probe_direct() {
    HOST=$1
    IP=$2
    OUT=$3
    VALUE=$(run_user /usr/bin/curl -q --noproxy '*' --resolve "$HOST:443:$IP" --connect-timeout 2 --max-time 3 --tlsv1.2 --tls-max 1.2 --http1.1 -sS -o /dev/null -w '%{time_connect}\t%{http_code}\t%{time_total}' "https://$HOST/" 2>/dev/null)
    STATUS=$?
    OLD_IFS=$IFS
    IFS="$(printf '\t')"
    set -- $VALUE
    IFS=$OLD_IFS
    CONNECT=${1:-0}
    CODE=${2:-000}
    TOTAL=${3:-0}
    RANK=2
    if [ "$STATUS" -eq 0 ] && printf '%s\n' "$CODE" | /usr/bin/grep -Eq '^[23][0-9][0-9]$'; then
        RANK=0
    elif /usr/bin/awk -v value="$CONNECT" 'BEGIN { exit !(value > 0) }'; then
        RANK=1
    fi
    printf '%s\t%s\t%s\t%s\t%s\n' "$RANK" "$CONNECT" "$IP" "$CODE" "$TOTAL" >"$OUT"
}

discover_target() {
    INDEX=$1
    HOST=$2
    DIR="$TMP/discovery-$INDEX"
    /bin/mkdir -p "$DIR"
    run_user /usr/bin/dig +time=1 +tries=1 +short "$HOST" A >"$DIR/system" 2>/dev/null &
    run_user /usr/bin/dig @1.1.1.1 +time=1 +tries=1 +short "$HOST" A >"$DIR/cloudflare" 2>/dev/null &
    run_user /usr/bin/dig @8.8.8.8 +time=1 +tries=1 +short "$HOST" A >"$DIR/google" 2>/dev/null &
    wait
    /usr/bin/awk '
        /^[0-9.]+$/ { if(split($0,a,"\\.")!=4)next; valid=1; for(i=1;i<=4;i++) if(a[i]!~/^[0-9]+$/ || length(a[i])>3 || a[i]+0>255 || (length(a[i])>1&&a[i]~/^0/))valid=0; if(valid)print }
    ' "$DIR/system" "$DIR/cloudflare" "$DIR/google" 2>/dev/null | /usr/bin/sort -u | /usr/bin/head -8 >"$DIR/ips"
    NUMBER=0
    while IFS= read -r IP; do
        NUMBER=$((NUMBER + 1))
        probe_direct "$HOST" "$IP" "$DIR/probe-$NUMBER" &
    done <"$DIR/ips"
    wait
    if /bin/ls "$DIR"/probe-* >/dev/null 2>&1; then
        /bin/cat "$DIR"/probe-* | /usr/bin/sort -t "$(printf '\t')" -k1,1n -k2,2n >"$DIR/ranked"
        # A baseline failure is precisely what the strategy may repair. Test
        # a resolved IPv4 even if no baseline TCP/TLS probe succeeds.
        LINE=$(/usr/bin/head -1 "$DIR/ranked")
        if [ -n "$LINE" ]; then
            printf '%s\n' "$LINE" >"$TMP/selected-$INDEX"
        fi
    fi
}

curl_test() {
    KIND=$1
    HOST=$2
    IP=$3
    OUT=$4
    PORT=443
    URL="https://$HOST/"
    TLS_ARGS=''
    case "$KIND" in
        http)
            PORT=80
            URL="http://$HOST/"
            ;;
        tls12)
            TLS_ARGS='--tlsv1.2 --tls-max 1.2'
            ;;
        tls13)
            TLS_ARGS='--tlsv1.3 --tls-max 1.3'
            ;;
    esac
    VALUE=$(run_user /usr/bin/curl -q --noproxy '*' --resolve "$HOST:$PORT:$IP" --connect-timeout 2 --max-time 4 --http1.1 $TLS_ARGS -sS -o /dev/null -w '%{http_code}\t%{time_total}' "$URL" 2>/dev/null)
    STATUS=$?
    OLD_IFS=$IFS
    IFS="$(printf '\t')"
    set -- $VALUE
    IFS=$OLD_IFS
    CODE=${1:-000}
    TIME=${2:-0}
    if [ "$STATUS" -eq 0 ] && printf '%s\n' "$CODE" | /usr/bin/grep -Eq '^[23][0-9][0-9]$'; then
        printf 'OK\t%s\t%s\n' "$CODE" "$TIME" >"$OUT"
    else
        printf 'FAIL\t%s\t%s\t%s\n' "$CODE" "$TIME" "$STATUS" >"$OUT"
    fi
}

ping_test() {
    IP=$1
    OUT=$2
    if run_user /sbin/ping -n -c 1 -W 1000 "$IP" >/dev/null 2>&1; then
        printf 'OK\n' >"$OUT"
    else
        printf 'FAIL\n' >"$OUT"
    fi
}

start_strategy() {
    STRATEGY=$1
    write_test_state "$STRATEGY" || return 1
    "$BASE/restart.sh" >"$TMP/restart.log" 2>&1 || return 1
    if cancel_requested; then return 2; fi
    "$BASE/health.sh" >/dev/null
}

TARGETS='discord.com
gateway.discord.gg
cdn.discordapp.com
updates.discord.com
www.youtube.com
youtu.be
i.ytimg.com
redirector.googlevideo.com
www.gstatic.com'

: >"$REPORT"
set_progress 'Подготовка'
write_test_state - || exit 1
SESSION_STARTED=1
"$SOURCE/stop.sh" >/dev/null 2>&1 || { printf 'Ошибка остановки службы\n' >>"$REPORT"; exit 1; }
INDEX=0
while IFS= read -r HOST; do
    INDEX=$((INDEX + 1))
    discover_target "$INDEX" "$HOST" &
done <<EOF
$TARGETS
EOF
wait
if cancel_requested; then
    printf 'Остановлено\n' >>"$REPORT"
    exit 0
fi

TLS13=0
# Detect option availability without requiring an unmodified connection to succeed.
if run_user /usr/bin/curl -q --tlsv1.3 --tls-max 1.3 --version >/dev/null 2>&1; then TLS13=1; fi

{
    /bin/date '+%Y-%m-%d %H:%M:%S %z'
    if [ "$TLS13" -eq 1 ]; then printf 'TLS1.3: yes\n'; else printf 'TLS1.3: no\n'; fi
    printf 'Оценка: HTTP 2xx/3xx; 4xx/5xx не считаются успехом. Ping справочный.\n'
    printf '\nIP:\n'
} >>"$REPORT"

INDEX=0
printf '%s\n' "$TARGETS" | while IFS= read -r HOST; do
    INDEX=$((INDEX + 1))
    if [ -s "$TMP/selected-$INDEX" ]; then
        OLD_IFS=$IFS
        IFS="$(printf '\t')"
        set -- $(/bin/cat "$TMP/selected-$INDEX")
        IFS=$OLD_IFS
        RANK=$1
        CONNECT=$2
        IP=$3
        case "$RANK" in 0) STATE='ok' ;; 1) STATE='tcp' ;; *) STATE='baseline-fail' ;; esac
        printf '%-30s %-15s %s\n' "$HOST" "$IP" "$STATE" >>"$REPORT"
        printf '1\n' >"$TMP/available-$INDEX"
    else
        printf '%-30s -\n' "$HOST" >>"$REPORT"
    fi
done
AVAILABLE_COUNT=$(/bin/ls "$TMP"/available-* 2>/dev/null | /usr/bin/wc -l | /usr/bin/tr -d ' ')

BEST_SCORE=-1
BEST_TLS=-1
BEST_NAMES=''
STRATEGY_NUMBER=0
STRATEGY_TOTAL=$(/usr/bin/wc -l <"$SOURCE/strategies.tsv" | /usr/bin/tr -d ' ')
MAX_TOTAL=$((AVAILABLE_COUNT * (2 + TLS13)))
printf '\n%-34s %7s %7s %7s %7s %7s\n' 'Strategy' 'Score' 'Ping' 'HTTP' 'TLS1.2' 'TLS1.3' >>"$REPORT"
TAB=$(printf '\t')
if [ "$AVAILABLE_COUNT" -eq 0 ]; then
    printf 'Нет доступных IP\n' >>"$REPORT"
fi
while IFS="$TAB" read -r STRATEGY_ID STRATEGY_NAME; do
    [ -n "$STRATEGY_ID" ] || continue
    [ "$AVAILABLE_COUNT" -gt 0 ] || break
    if cancel_requested; then CANCELLED=1; break; fi
    STRATEGY_NUMBER=$((STRATEGY_NUMBER + 1))
    set_progress "Стратегия $STRATEGY_NUMBER/$STRATEGY_TOTAL: $STRATEGY_NAME"
    RESULT_DIR="$TMP/results-$STRATEGY_NUMBER"
    /bin/mkdir -p "$RESULT_DIR"
    if ! start_strategy "$STRATEGY_ID"; then
        if cancel_requested; then CANCELLED=1; break; fi
        printf '%-34s %s\n' "$STRATEGY_NAME" 'ошибка запуска' >>"$REPORT"
        continue
    fi
    INDEX=0
    while IFS= read -r HOST; do
        INDEX=$((INDEX + 1))
        [ -s "$TMP/available-$INDEX" ] || continue
        IP=$(/usr/bin/awk -F "$TAB" '{print $3}' "$TMP/selected-$INDEX")
        ping_test "$IP" "$RESULT_DIR/$INDEX-ping" &
        curl_test http "$HOST" "$IP" "$RESULT_DIR/$INDEX-http" &
        curl_test tls12 "$HOST" "$IP" "$RESULT_DIR/$INDEX-tls12" &
        if [ "$TLS13" -eq 1 ]; then curl_test tls13 "$HOST" "$IP" "$RESULT_DIR/$INDEX-tls13" & fi
    done <<EOF
$TARGETS
EOF
    wait
    if cancel_requested; then CANCELLED=1; break; fi
    SCORE=0
    TLS_SCORE=0
    TOTAL=0
    PING_OK=0
    HTTP_OK=0
    TLS12_OK=0
    TLS13_OK=0
    INDEX=0
    while IFS= read -r HOST; do
        INDEX=$((INDEX + 1))
        [ -s "$TMP/available-$INDEX" ] || continue
        IP=$(/usr/bin/awk -F "$TAB" '{print $3}' "$TMP/selected-$INDEX")
        PING=$(/usr/bin/awk -F "$TAB" '{print $1}' "$RESULT_DIR/$INDEX-ping")
        HTTP=$(/usr/bin/awk -F "$TAB" '{print $1}' "$RESULT_DIR/$INDEX-http")
        TLS12_RESULT=$(/usr/bin/awk -F "$TAB" '{print $1}' "$RESULT_DIR/$INDEX-tls12")
        TLS13_RESULT='N/A'
        if [ "$TLS13" -eq 1 ]; then TLS13_RESULT=$(/usr/bin/awk -F "$TAB" '{print $1}' "$RESULT_DIR/$INDEX-tls13"); fi
        TOTAL=$((TOTAL + 2 + TLS13))
        if [ "$PING" = OK ]; then PING_OK=$((PING_OK + 1)); fi
        if [ "$HTTP" = OK ]; then SCORE=$((SCORE + 1)); HTTP_OK=$((HTTP_OK + 1)); fi
        if [ "$TLS12_RESULT" = OK ]; then SCORE=$((SCORE + 1)); TLS_SCORE=$((TLS_SCORE + 1)); TLS12_OK=$((TLS12_OK + 1)); fi
        if [ "$TLS13_RESULT" = OK ]; then SCORE=$((SCORE + 1)); TLS_SCORE=$((TLS_SCORE + 1)); TLS13_OK=$((TLS13_OK + 1)); fi
    done <<EOF
$TARGETS
EOF
    if [ "$TLS13" -eq 1 ]; then TLS13_TEXT="$TLS13_OK/$AVAILABLE_COUNT"; else TLS13_TEXT='-'; fi
    printf '%-34s %7s %7s %7s %7s %7s\n' "$STRATEGY_NAME" "$SCORE/$TOTAL" "$PING_OK/$AVAILABLE_COUNT" "$HTTP_OK/$AVAILABLE_COUNT" "$TLS12_OK/$AVAILABLE_COUNT" "$TLS13_TEXT" >>"$REPORT"
    if [ "$SCORE" -gt "$BEST_SCORE" ] || { [ "$SCORE" -eq "$BEST_SCORE" ] && [ "$TLS_SCORE" -gt "$BEST_TLS" ]; }; then
        BEST_SCORE=$SCORE
        BEST_TLS=$TLS_SCORE
        BEST_NAMES=$STRATEGY_NAME
    elif [ "$SCORE" -eq "$BEST_SCORE" ] && [ "$TLS_SCORE" -eq "$BEST_TLS" ]; then
        BEST_NAMES="$BEST_NAMES, $STRATEGY_NAME"
    fi
done <"$SOURCE/strategies.tsv"

if [ "$CANCELLED" -eq 1 ] || cancel_requested; then
    printf '\nОстановлено\n' >>"$REPORT"
elif [ "$BEST_SCORE" -ge 0 ]; then
    printf '\nЛучшая: %s (%s/%s)\n' "$BEST_NAMES" "$BEST_SCORE" "$MAX_TOTAL" >>"$REPORT"
else
    printf '\nЛучшая: не определена\n' >>"$REPORT"
fi
printf 'Готово\n'
