# ZapretPort 0.1.3-preview

Независимый экспериментальный форк для macOS 14+ на базе Flowseal/zapret-mac-discord-youtube и классического nfqws. **Не полная реализация Windows winws2/Lua.**

## Управление
- Меню «Запустить» требует обычной авторизации администратора. Оригинальный ZapretMac должен быть остановлен; не запускаются два экземпляра службы.
- «Остановить» убирает перехват; «Выход» закрывает только интерфейс.
- «Удалить службу…» удаляет системные компоненты и сохраняет пользовательские списки.
- Аварийная остановка: `sudo "/Library/Application Support/ZapretPort/stop.sh"`.
- При изменении пользовательских списков или адресов DC в TG WS Proxy перезапустите ZapretPort.

Настройки и списки: `~/Library/Application Support/ZapretPort`. При первом запуске создаются нативные списки; затем они не затираются. Офлайн-диагностика: `--doctor`, `--catalog`, `--limits`, `--audit-windows DIR`, `--check-list KIND FILE`.

## Ограничения
21 нативный профиль, 24 Windows BAT только в отчёте. Windows Lua API, GameFilter и YouTube WS не перенесены. Перехват IPv4 через физический интерфейс, UTUN и собственный PF anchor; совместимость произвольных VPN/фильтров/Cloudflare fallback не гарантируется. TG WS Proxy: исключены локальные и Telegram IPv4-сети, проверенные DC из его конфигурации.

Полные инструкции, результаты тестов, история и лицензии: https://github.com/yokichdev/zapret-mac-discord-youtube
Исходные проекты: https://github.com/Flowseal/zapret-mac-discord-youtube и https://github.com/bol-van/zapret.
