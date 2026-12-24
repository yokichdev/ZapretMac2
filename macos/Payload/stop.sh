#!/bin/sh
set -u
export LC_ALL=C
[ "$(/usr/bin/id -u)" = 0 ] || { echo 'Требуются права администратора.' >&2; exit 1; }
. "$(/usr/bin/dirname "$0")/lifecycle.sh"
RC=0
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
cleanup_stopped() {
    rc=0
    clear_own_rules || rc=1
    # Retain token on failure; a future operation can report/retry the release.
    release_own_token || rc=1
    if label_absent && [ -z "$(engine_processes)" ]; then
        /bin/rm -f "$ZPORT_OWNER" || rc=1
    else
        echo 'Служба или её движок ещё не остановлены.' >&2; rc=1
    fi
    return "$rc"
}
with_pf_lock cleanup_stopped || RC=1
exit "$RC"
