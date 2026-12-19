# Changelog

## [0.4.16] - 2026-12-19
- Исправлен опрос списка репозиториев (`list_workspace_folders`) со спящими (`evicted`) индексами в серверном режиме: вытесненные в SQLite-кэш проекты теперь включаются в ответ `list_workspace_folders` (JSON и SSE, с сортировкой по URI и дедупликацией) без их пробуждения в память JVM, а пробуждение по-прежнему происходит лениво (`wakeEvicted`) при первом целевом обращении.

## [0.4.15] - 2026-12-14
- Добавлено подключение живых информационных баз 1С в режиме чтения (инструменты `bsl_data_list`, `bsl_data_info`, `bsl_data_query` через расширение `BSLDataMCP.cfe`): локальный и серверный WebSocket-ретранслятор, а также прямые HTTPS-подключения пользователей с защитой от SSRF и allowlist.
- Исправлено подключение Streamable HTTP MCP-клиентов (включая Antigravity и Go MCP SDK): `GET /mcp` теперь отвечает `405 Method Not Allowed` (`Allow: POST, DELETE`) вместо удержания открытого SSE-потока без заголовков.
- В шаблоне `deploy/.env.tmpl` пути каталогов переведены с `/opt/bsl/prototype` на `/opt/bsl/system`.

## [0.4.14] - 2026-12-08
- Добавлена поддержка репозитория справки платформы 1С (`platform_help` / `platform-help`, файлы `shcntx_ru.hbk` и опциональные `shcntx_root`/`shlang_*`/`shquery_*`) в серверном и локальном режимах: репозиторий справки не занимает память JVM, скрыт из `list_workspace_folders` и автоматически привязывается ко всем BSL-проектам владельца через `platformHelpPath` и `fast-restore`.

## [0.4.13] - 2026-12-06
- Исправлена ошибка `401 Unauthorized` на локальном MCP-маршруте `http://127.0.0.1:39500/mcp`: снят middleware `guard` (`X-BSL-Hub-Token`) с `/mcp` в локальном режиме (`BSL_HUB_LOCAL=1`), при этом сохранены проверки loopback `Host`/`Origin`, требование `X-BSL-Hub-Token` на управляющих маршрутах (`/healthz`, `/local/v1/projects/*`) и проброс токена в `bslls-sqlite.jar`.

## [0.4.12] - 2026-12-05
- `hubVersion` вынесен в переменную и подставляется из тега релиза через `-ldflags` в CI, чтобы `/bsl/sync` возвращал актуальную версию сборки.

## [0.4.11] - 2026-12-04
- Обновлен шаблон `deploy/compose.yaml` под `bslls-sqlite.jar`, добавлены `LICENSE` (GNU LGPL v3.0), `AUTHORS.md` и обновленный `README.md`.

## [0.4.10] - 2026-12-04
- Шаблон `deploy/compose.yaml` переведен на `bsl-semeru-jlink:25.0.5.0` (OpenJ9 `jlink`, persistent SCC, `IdleTuning`).

## [0.4.9] - 2026-12-03
- Асинхронный `release()` с поллингом, точный учет стоимости дельт в `memory_budget`, упреждающее вытеснение idle-проектов, `wakeEvicted` через `fast-restore` и проброс прогресса в `/sync/v1/status`.
- Вынесены шаблоны развертывания в `deploy/`, убраны стендовые скрипты и хардкод доменов.

## [0.4.8] - 2026-12-03
- Локальный режим (`BSL_HUB_LOCAL=1`), инкрементальные дельты `localDelta`, быстрый старт `BSL_LOCAL_VERIFY_ON_START=0`, поддержка Windows junction.

## [0.4.6] - 2026-12-01
- Управляемый адаптер анализатора `/_hub/v1`, очередь публикаций/удалений, изоляция по владельцам (Casdoor Directory API) и контроль бюджета памяти.
