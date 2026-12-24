#!/bin/sh
set -eu
. "$(/usr/bin/dirname "$0")/lifecycle.sh"
operation_guard "$@"
clear_stale_test_session
PLIST=/Library/LaunchDaemons/local.yokich.zapretport.plist
[ -f "$PLIST" ] || { echo 'Служба не установлена.' >&2; exit 1; }
# Do not invoke old installed lifecycle scripts as if they were the new version.
SCRIPT_DIR=$(/usr/bin/dirname "$0")
[ -x "$ZPORT_BASE/health.sh" ] && [ -f "$SCRIPT_DIR/VERSION" ] && [ -f "$ZPORT_BASE/VERSION" ] && /usr/bin/cmp -s "$SCRIPT_DIR/VERSION" "$ZPORT_BASE/VERSION" || { echo 'Обнови установленную службу: останови и запусти из новой версии.' >&2; exit 1; }
OLD_PID=$(healthy_engine || true)
/bin/launchctl enable "$ZPORT_LABEL"
if label_absent; then
    if ! /bin/launchctl bootstrap system "$PLIST"; then /bin/sh "$SCRIPT_DIR/stop.sh" || :; exit 1; fi
else
    if ! /bin/launchctl kickstart -k "$ZPORT_LABEL"; then /bin/sh "$SCRIPT_DIR/stop.sh" || :; exit 1; fi
fi
if ! /bin/sh "$(/usr/bin/dirname "$0")/health.sh" wait "$OLD_PID" >/dev/null; then
    # Never report success with a loaded but unhealthy or crash-looping daemon.
    /bin/sh "$(/usr/bin/dirname "$0")/stop.sh" || :
    exit 1
fi
