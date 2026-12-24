#!/bin/sh
set -u
export LC_ALL=C
[ "$(/usr/bin/id -u)" = 0 ] || { echo 'Требуются права администратора.' >&2; exit 1; }
. "$(/usr/bin/dirname "$0")/lifecycle.sh"
operation_guard "$@"
RC=0
SUPERVISOR=$(loaded_pid || true)
KNOWN_CHILDREN=
if [ -n "$SUPERVISOR" ]; then KNOWN_CHILDREN=$(engine_processes | /usr/bin/awk -v parent="$SUPERVISOR" '$2==parent {print $1}'); fi
# Do not leave a crash-loop re-enabling interception after a claimed stop.
/bin/launchctl disable "$ZPORT_LABEL" >/dev/null 2>&1 || { echo 'Не удалось отключить автозапуск ZapretPort.' >&2; RC=1; }
if ! label_absent; then
    /bin/launchctl bootout "$ZPORT_LABEL" >/dev/null 2>&1 || { echo 'Не удалось выгрузить службу ZapretPort.' >&2; RC=1; }
fi
I=0
while [ "$I" -lt 60 ]; do
    if label_absent && [ -z "$(engine_processes)" ]; then break; fi
    I=$((I+1)); sleep 0.1
done
# launchd normally kills the old process group. If an exact captured child
# survived as an orphan, signal only that known PID/path/UID, never global pkill.
if label_absent; then
    for child in $KNOWN_CHILDREN; do
        if engine_processes | /usr/bin/awk -v pid="$child" -v parent="$SUPERVISOR" '$1==pid && ($2==parent || $2==1){found=1} END{exit !found}'; then
            kill "$child" >/dev/null 2>&1 || :
        fi
    done
fi
I=0
while [ "$I" -lt 20 ] && [ -n "$(engine_processes)" ]; do I=$((I+1)); sleep 0.1; done
cleanup_stopped() {
    rc=0
    clear_own_rules || rc=1
    # Retain token on failure; a future operation can report/retry the release.
    release_own_token || rc=1
    if label_absent && [ -z "$(engine_processes)" ]; then
        /bin/rm -f "$ZPORT_OWNER" || rc=1
        # Nested stop inside a live strategy test retains its override. A stale
        # or invalid marker is not allowed to prevent an explicit clean stop.
        if ! read_test_session; then /bin/rm -f "$ZPORT_TEST_STATE" || rc=1; fi
    else
        echo 'Служба или её движок ещё не остановлены.' >&2; rc=1
    fi
    return "$rc"
}
with_pf_lock cleanup_stopped || RC=1
exit "$RC"
