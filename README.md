# BSL Hub

Серверная часть 1Cbots. Hub принимает изменения исходников 1С через HTTPS Sync API, хранит опубликованные ревизии и обновляет индекс одного BSL Language Server. Через MCP он показывает проекты пользователя и анализирует BSL-модули. Пользователей удостоверяет общий Casdoor, а права на анализ и синхронизацию проверяются отдельно.

- `/bsl/mcp` предоставляет инструменты `list_projects` и `document_symbols` с правом `bsl:read`.
- `/sync` публикует параметры входа для BSL Sync Client. `/sync/v1/` принимает операции с правом `sync:write`.

## Структура проекта

- [`src/hub/`](src/hub/) — Go-модуль, тесты и Dockerfile.
- [`src/compose.yaml`](src/compose.yaml) и [`src/compose.sync.yaml`](src/compose.sync.yaml) — службы Hub и BSL LS и настройки Sync API.
- [`src/nginx/`](src/nginx/) — маршруты HTTPS, прокси OAuth и лимиты запросов.
- [`src/casador/`](src/casador/) — конфигурация общего Casdoor, шаблон регистрации публичного Windows-клиента и скрипты OAuth-интеграции InvestBots.
- [`src/demo/`](src/demo/) — учебный модуль для проверок MCP. Скрипты в `src/` хранят сценарии развёртывания и проверки на `aitest`.
- `dist/` — результаты локальной сборки.

## Сборка и проверка

Тесты запускаются из корня репозитория с Go 1.27 или новее.

```sh
go -C src/hub test -mod=readonly ./...
```

`build.ps1` собирает статический бинарник Linux amd64 в `dist/bsl-sync-hub`. Параметр `-GoExecutable` задаёт путь к Go, `-OutputDirectory` — каталог сборки.

Серверный контейнер собирается из `src/hub/Dockerfile`. Серверная поставка использует содержимое `src/` в каталоге `/opt/bsl/prototype` на `aitest`. Для Sync API Compose читает `compose.yaml` вместе с `compose.sync.yaml`. Требуются действующая сеть `casdoor-auth`, публичный `BSL_SYNC_CLIENT_ID`, конфигурация доступа Hub к справочнику Casdoor в `private/directory.json`, дистрибутив BSL LS и каталоги данных.

Git хранит исходники, тесты и шаблоны конфигурации. Ключи, локальные настройки, дистрибутив BSL LS, рабочие копии проектов и данные сервисов исключены через `.gitignore`.
