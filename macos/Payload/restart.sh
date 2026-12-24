#!/bin/sh
set -eu
. "$(/usr/bin/dirname "$0")/lifecycle.sh"
PLIST=/Library/LaunchDaemons/local.yokich.zapretport.plist
[ -f "$PLIST" ] || { echo 'Служба не установлена.' >&2; exit 1; }
# Do not invoke old installed lifecycle scripts as if they were the new version.
[ -x "$ZPORT_BASE/health.sh" ] || { echo 'Обнови установленную службу: останови и запусти из новой версии.' >&2; exit 1; }
OLD_PID=$(healthy_engine || true)
/bin/launchctl enable "$ZPORT_LABEL"
if label_absent; then
    /bin/launchctl bootstrap system "$PLIST"
else
    /bin/launchctl kickstart -k "$ZPORT_LABEL"
fi
if ! /bin/sh "$(/usr/bin/dirname "$0")/health.sh" wait "$OLD_PID" >/dev/null; then
    # Never report success with a loaded but unhealthy or crash-looping daemon.
    /bin/sh "$(/usr/bin/dirname "$0")/stop.sh" || :
    exit 1
fi
