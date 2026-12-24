#!/bin/sh
set -eu
umask 022
[ "$(/usr/bin/id -u)" = 0 ] || { echo 'Требуются права администратора' >&2; exit 1; }
SOURCE=$1
DATA_ROOT=$2
BASE='/Library/Application Support/ZapretPort'
LABEL=local.yokich.zapretport
PLIST=/Library/LaunchDaemons/$LABEL.plist
case "$DATA_ROOT" in /Users/*/'Library/Application Support/ZapretPort') ;; *) exit 1 ;; esac
USERNAME=${DATA_ROOT#/Users/}; USERNAME=${USERNAME%%/*}
case "$USERNAME" in ''|*[!A-Za-z0-9._-]*|.|..|-*) exit 1 ;; esac
[ "$DATA_ROOT" = "/Users/$USERNAME/Library/Application Support/ZapretPort" ] || exit 1
UID_NUM=$(/usr/bin/id -u "$USERNAME")
[ "$UID_NUM" -ge 500 ] || exit 1
[ -d "$SOURCE" ] && [ ! -L "$SOURCE" ] && [ ! -L "$BASE" ] && [ ! -L "$PLIST" ] || exit 1
if /bin/launchctl print system/io.github.flowseal.zapretmac >/dev/null 2>&1 || /usr/bin/pgrep -x utunws >/dev/null 2>&1; then
    echo 'Сначала останови оригинальный ZapretMac.' >&2; exit 1
fi
case "$SOURCE" in /private/var/tmp/zapretport.*) ;; *) echo 'Нет проверенной исходной копии.' >&2; exit 1 ;; esac
[ "$(/usr/bin/stat -f '%u:%Lp' "$SOURCE")" = '0:700' ] || { echo 'Исходная копия должна принадлежать root и иметь права 0700.' >&2; exit 1; }
[ -f "$SOURCE/bin/zport-engine" ] && [ -f "$SOURCE/io.github.flowseal.zapretmac.plist.in" ] || exit 1
# Only freshly verified staged scripts; old installations may have buggy cleanup.
/bin/sh "$SOURCE/stop.sh"
if /sbin/ifconfig utun50 >/dev/null 2>&1; then echo 'utun50 занят; запуск отменён.' >&2; exit 1; fi
# SOURCE was built by the app from exact-size, SHA-256 checked, allowlisted
# files inside a newly created root-private directory. Do not copy it a second
# time or ask /usr/bin/find to traverse another private directory under an
# AuthorizationExecuteWithPrivileges process (real/effective UID differ).
if [ -e "$BASE" ]; then
    [ -d "$BASE" ] && [ "$(/usr/bin/stat -f %u "$BASE")" = 0 ] || { echo 'Неизвестный каталог службы; отмена.' >&2; exit 1; }
fi
/bin/mkdir -p "$BASE"
/usr/bin/rsync -rlt --delete "$SOURCE/" "$BASE/"
/usr/sbin/chown -R root:wheel "$BASE"
/bin/chmod -R go-w "$BASE"
/bin/chmod 0755 "$BASE"
/bin/chmod 0644 "$BASE/ipset-any.txt" "$BASE/ipset-none.txt"
/bin/chmod 755 "$BASE/"*.sh "$BASE/bin/zport-engine"
/usr/bin/sed "s|@DATA_ROOT@|$DATA_ROOT|g" "$BASE/io.github.flowseal.zapretmac.plist.in" >"$PLIST"
/usr/bin/plutil -lint "$PLIST" >/dev/null
/usr/sbin/chown root:wheel "$PLIST"; /bin/chmod 644 "$PLIST"
/bin/launchctl enable "system/$LABEL"
if ! /bin/launchctl bootstrap system "$PLIST"; then /bin/sh "$SOURCE/stop.sh" || :; exit 1; fi
if ! "$BASE/health.sh" wait >/dev/null; then
    /bin/sh "$SOURCE/stop.sh" || :
    echo 'Не удалось запустить рабочую службу.' >&2; exit 1
fi
