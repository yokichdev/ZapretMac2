#!/bin/sh
set -u
SUPERVISOR_PID=$1
ENGINE_PID=$2
. "$(/usr/bin/dirname "$0")/lifecycle.sh"
while kill -0 "$SUPERVISOR_PID" 2>/dev/null && kill -0 "$ENGINE_PID" 2>/dev/null; do sleep 0.2; done
# If the supervisor is alive, it owns cleanup; do not race a normal restart.
kill -0 "$SUPERVISOR_PID" 2>/dev/null && exit 0
cleanup_orphan() {
    # A previous watchdog must never clear a newer generation's anchor/token.
    own_generation "$SUPERVISOR_PID" || return 0
    rc=0
    clear_own_rules || rc=1
    release_own_token || rc=1
    /bin/rm -f "$ZPORT_OWNER" || rc=1
    return "$rc"
}
with_pf_lock cleanup_orphan || :
# Kill only its own original engine if it has become orphaned.
if engine_processes | /usr/bin/awk -v pid="$ENGINE_PID" '$1==pid{found=1} END{exit !found}'; then
    kill "$ENGINE_PID" >/dev/null 2>&1 || true
fi
