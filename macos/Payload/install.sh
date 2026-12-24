#!/bin/sh
set -eu
umask 022
[ "$(/usr/bin/id -u)" = 0 ] || { echo 'Требуются права администратора' >&2; exit 1; }
. "$(/usr/bin/dirname "$0")/lifecycle.sh"
operation_guard "$@"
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
# Verify an existing destination belongs to this project before any stop/move.
if [ -e "$BASE" ]; then
    [ -d "$BASE" ] && [ "$(/usr/bin/stat -f %u "$BASE")" = 0 ] && [ -f "$BASE/io.github.flowseal.zapretmac.plist.in" ] || { echo 'Неизвестный каталог службы; отмена.' >&2; exit 1; }
fi
if [ -e "$PLIST" ]; then
    [ -f "$PLIST" ] && [ "$(/usr/bin/stat -f %u "$PLIST")" = 0 ] || exit 1
    [ "$(/usr/bin/plutil -extract Label raw -expect string -o - "$PLIST")" = "$LABEL" ] || exit 1
    [ "$(/usr/bin/plutil -extract ProgramArguments.0 raw -expect string -o - "$PLIST")" = "$BASE/run.sh" ] || exit 1
fi
[ -f "$SOURCE/VERSION" ] || { echo 'Нет версии проверенного пакета.' >&2; exit 1; }
# Prepare a root-private candidate BEFORE disturbing the installed payload.
# Atomic renames on the same filesystem preserve the previous payload/plist
# until the new daemon passes the health gate. Do not traverse with find.
PARENT='/Library/Application Support'
CANDIDATE=
BACKUP=
OLD_PAYLOAD_SAVED=0
OLD_PLIST_SAVED=0
NEW_PAYLOAD_MOVED=0
NEW_PLIST_MOVED=0
OLD_STOPPED=0
WAS_HEALTHY=0
if healthy_engine >/dev/null; then WAS_HEALTHY=1; fi

finish_install() {
    rc=$?
    trap - EXIT INT TERM HUP
    KEEP_BACKUP=0
    if [ "$rc" -ne 0 ] && [ "$OLD_STOPPED" -eq 1 ]; then
        safe=1
        if [ "$NEW_PAYLOAD_MOVED" -eq 1 ] || [ "$NEW_PLIST_MOVED" -eq 1 ]; then
            /bin/sh "$SOURCE/stop.sh" || safe=0
        fi
        if [ "$safe" -eq 1 ]; then
            # Only remove the candidate that this invocation moved into BASE.
            if [ "$NEW_PAYLOAD_MOVED" -eq 1 ]; then /bin/rm -rf "$BASE" || safe=0; fi
            if [ "$NEW_PLIST_MOVED" -eq 1 ]; then /bin/rm -f "$PLIST" || safe=0; fi
            if [ "$OLD_PAYLOAD_SAVED" -eq 1 ]; then
                [ ! -e "$BASE" ] && /bin/mv "$BACKUP/payload" "$BASE" || safe=0
            fi
            if [ "$OLD_PLIST_SAVED" -eq 1 ]; then
                [ ! -e "$PLIST" ] && /bin/mv "$BACKUP/service.plist" "$PLIST" || safe=0
            fi
        fi
        if [ "$safe" -eq 1 ] && [ "$WAS_HEALTHY" -eq 1 ] && [ -f "$PLIST" ] && [ -x "$BASE/health.sh" ]; then
            if ! /sbin/ifconfig utun50 >/dev/null 2>&1 && /bin/launchctl enable "system/$LABEL" && /bin/launchctl bootstrap system "$PLIST" && "$BASE/health.sh" wait >/dev/null; then
                echo 'Предыдущая рабочая версия восстановлена.' >&2
            else
                /bin/sh "$SOURCE/stop.sh" || :
                echo 'Предыдущие файлы восстановлены; служба оставлена остановленной.' >&2
            fi
        elif [ "$safe" -eq 1 ]; then
            echo 'Предыдущее состояние файлов восстановлено; служба остановлена.' >&2
        else
            KEEP_BACKUP=1
            echo "Автоматический откат не завершён; сохранена закрытая резервная копия: $BACKUP" >&2
        fi
    fi
    [ -z "$CANDIDATE" ] || /bin/rm -rf "$CANDIDATE" || rc=1
    if [ "$KEEP_BACKUP" -eq 0 ] && [ -n "$BACKUP" ]; then /bin/rm -rf "$BACKUP" || rc=1; fi
    exit "$rc"
}
trap finish_install EXIT
trap 'exit 1' INT TERM HUP
CANDIDATE=$(/usr/bin/mktemp -d "$PARENT/.zapretport-next.XXXXXXXX")
BACKUP=$(/usr/bin/mktemp -d "$PARENT/.zapretport-backup.XXXXXXXX")
/usr/bin/rsync -rlt "$SOURCE/" "$CANDIDATE/"
/usr/sbin/chown -R root:wheel "$CANDIDATE"
/bin/chmod -R go-w "$CANDIDATE"
/bin/chmod 0755 "$CANDIDATE"
/bin/chmod 0644 "$CANDIDATE/ipset-any.txt" "$CANDIDATE/ipset-none.txt" "$CANDIDATE/VERSION"
/bin/chmod 755 "$CANDIDATE/"*.sh "$CANDIDATE/bin/zport-engine"
/usr/bin/sed "s|@DATA_ROOT@|$DATA_ROOT|g" "$CANDIDATE/io.github.flowseal.zapretmac.plist.in" >"$BACKUP/new.plist"
/usr/bin/plutil -lint - < "$BACKUP/new.plist" >/dev/null
/usr/sbin/chown root:wheel "$BACKUP/new.plist"; /bin/chmod 644 "$BACKUP/new.plist"

# Only freshly verified staged scripts; old installations may have buggy cleanup.
/bin/sh "$SOURCE/stop.sh"
OLD_STOPPED=1
if /sbin/ifconfig utun50 >/dev/null 2>&1; then echo 'utun50 занят; запуск отменён.' >&2; exit 1; fi
if [ -e "$BASE" ]; then /bin/mv "$BASE" "$BACKUP/payload"; OLD_PAYLOAD_SAVED=1; fi
if [ -e "$PLIST" ]; then /bin/mv "$PLIST" "$BACKUP/service.plist"; OLD_PLIST_SAVED=1; fi
[ ! -e "$BASE" ] && [ ! -e "$PLIST" ] || exit 1
/bin/mv "$CANDIDATE" "$BASE"; CANDIDATE=; NEW_PAYLOAD_MOVED=1
/bin/mv "$BACKUP/new.plist" "$PLIST"; NEW_PLIST_MOVED=1
/bin/launchctl enable "system/$LABEL"
/bin/launchctl bootstrap system "$PLIST"
if ! "$BASE/health.sh" wait >/dev/null; then
    echo 'Не удалось запустить рабочую службу.' >&2; exit 1
fi
