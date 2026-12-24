#!/bin/sh
set -eu
. "$(/usr/bin/dirname "$0")/lifecycle.sh"
if [ "${1:-}" != wait ]; then healthy_engine; exit $?; fi
OLD_PID=${2:-}
I=0
while [ "$I" -lt 120 ]; do
    PID=$(healthy_engine || true)
    if [ -n "$PID" ] && [ "$PID" != "$OLD_PID" ]; then printf '%s\n' "$PID"; exit 0; fi
    I=$((I+1))
    sleep 0.1
done
healthy_engine diagnose >/dev/null || :
explain_engine_failure
echo 'Служба не достигла рабочего состояния (процесс, UTUN и правила PF).' >&2
exit 1
