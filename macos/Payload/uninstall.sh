#!/bin/sh
# Invoked via explicit GUI confirmation; only this fork's system files.
set -eu
[ "$(/usr/bin/id -u)" = 0 ] || exit 1
. "$(/usr/bin/dirname "$0")/lifecycle.sh"
operation_guard "$@"
ROOT='/Library/Application Support/ZapretPort'
PLIST=/Library/LaunchDaemons/local.yokich.zapretport.plist
[ ! -L "$ROOT" ] && [ ! -L "$PLIST" ] || { echo "Неожиданная символическая ссылка: отмена"; exit 1; }
if [ ! -d "$ROOT" ] && [ ! -f "$PLIST" ]; then exit 0; fi
if [ -d "$ROOT" ]; then
    [ "$(/usr/bin/stat -f %u "$ROOT")" = 0 ] && [ -f "$ROOT/io.github.flowseal.zapretmac.plist.in" ] || { echo "Неизвестный каталог: отмена"; exit 1; }
fi
/bin/sh "$(dirname "$0")/stop.sh"
if /bin/launchctl print system/local.yokich.zapretport >/dev/null 2>&1; then echo "Служба не остановлена"; exit 1; fi
/bin/rm -f "$PLIST" /var/run/zapret-port.conf /var/run/zapret-port.route6
# User lists and unrelated applications never live under ROOT.
/bin/rm -rf "$ROOT"
