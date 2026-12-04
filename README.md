# BSLHub (`bsl-sync-hub`)

Легкий Go-шлюз для маршрутизации MCP-запросов, OAuth 2.0 авторизации, дельта-синхронизации исходников 1С и управления бюджетом памяти анализатора `bslls-sqlite`.

[![Go](https://img.shields.io/badge/Go-1.25%2B-00add8)](#как-собрать-самому)
[![Platforms](https://img.shields.io/badge/OS-Linux%20%7C%20Windows%20x64-slate)](#как-собрать-самому)

Часть экосистемы **[1c-bsl-mcp-suite](https://github.com/tetraren/1c-bsl-mcp-suite)** (готовые Windows-архивы и подробная документация по серверному Docker/Kubernetes-развертыванию находятся там).

---

## Ключевые особенности

- **Два режима в одном бинарнике** - локальный loopback-режим (`BSL_HUB_LOCAL=1`) для Windows Desktop и многопользовательский серверный режим с OAuth 2.0 (Casdoor или любой внешний OIDC).
- **Изоляция пользователей** - каждый владелец работает только в своем дереве `/workspaces/<owner-uuid>/<project>` (до 32 проектов), перекрестный доступ отклоняется с `HTTP 403`.
- **Контроль бюджета памяти и LRU-вытеснение** - читает метрики cgroup/heap от `bsl-budget.jar`, автоматически вытесняет простаивающие проекты при нехватке RAM и прозрачно поднимает их из SQLite-кэша (`wakeEvicted` / `fast-restore` за ~0.5-1 с).
- **Надежная дельта-синхронизация** - очередь публикаций `/bsl/sync/v1`, цепочка SHA-256, защита от гонок и фоновое удаление проектов.
- **Минимальный footprint** - статический Go-бинарник, работает в контейнере `read_only`, non-root `65532:65532`, лимит памяти 96 MiB.

---

## Быстрый старт (попробовать локально без OAuth и Casdoor)

Чтобы запустить `bsl-sync-hub` самостоятельно на локальной машине без Casdoor, OAuth и HTTPS, используется локальный режим `BSL_HUB_LOCAL=1` (слушает только `127.0.0.1`):

```bash
# 1. Создайте общий файл токена и пустую служебную папку managed
mkdir -p ./managed ./cache ./hub-data
echo "dev-token-1234567890" > ./control.token

# 2. В первом терминале запустите анализатор bslls-sqlite на 127.0.0.1:8080
java --enable-native-access=ALL-UNNAMED -Xmx2400m -Dfile.encoding=UTF-8 \
  -jar bslls-sqlite.jar mcp --protocol streamable --hub-managed --hub-external-roots \
  --hub-workspace-root=./managed --hub-cache-root=./cache \
  --hub-control-token-file=./control.token --server.port=8080

# 3. Во втором терминале запустите bsl-sync-hub
BSL_HUB_LOCAL=1 \
HUB_ADDR=127.0.0.1:39500 \
BSL_ENDPOINT=http://127.0.0.1:8080/mcp \
BSL_HUB_CONTROL_URL=http://127.0.0.1:8080/_hub/v1 \
BSL_HUB_CONTROL_TOKEN_FILE=./control.token \
BSL_LOCAL_DATA_DIR=./hub-data \
./bsl-sync-hub
```

Что делает этот запуск: поднимает локальный MCP-шлюз на `http://127.0.0.1:39500/mcp` (можно сразу подключить ИИ-агента) и локальный REST API управления проектами `/local/v1/projects/{id}` с авторизацией по заголовку `X-BSL-Hub-Token`. Состояние проектов хранится в `./hub-data`. Проверить готовность можно запросом:

```bash
curl -H "X-BSL-Hub-Token: dev-token-1234567890" http://127.0.0.1:39500/local/v1/health
```

---

## Справка по переменным окружения

CLI-флагов нет - настройка выполняется через переменные окружения.

### Основные переменные окружения

| Переменная | По умолчанию | Назначение |
|---|---|---|
| `BSL_HUB_LOCAL` | `0` | `1` - локальный режим без OAuth (для `BSLSyncClient`) |
| `HUB_ADDR` | `:8080` | Адрес прослушивания HTTP |
| `BSL_ENDPOINT` | - | URL MCP-анализатора (например `http://bsl:8080/mcp`) |
| `BSL_HUB_CONTROL_URL` | - | URL управляющего API анализатора (`http://bsl:8080/_hub/v1`) |
| `BSL_HUB_CONTROL_TOKEN_FILE` | - | Файл общего токена для `/_hub/v1` |
| `WORKSPACE_ROOT` | - | Корень рабочих деревьев (в серверном режиме) |
| `SYNC_STATE_ROOT` | - | Каталог состояния Sync и журнала ревизий |
| `BSL_LOCAL_DATA_DIR` | - | Каталог данных в локальном режиме |
| `BSL_MEMORY_SAMPLE` | - | Путь к `sample.json` от `bsl-budget.jar` |
| `BSL_HUB_EXCLUSIVE_SYNC_ROOT` | `0` | `1` - эксклюзивная запись Hub в `/workspaces` (включает `fast-restore`) |
| `RESOURCE` / `SYNC_RESOURCE` | - | Внешние HTTPS URL для MCP и Sync (серверный режим) |
| `ISSUER` / `JWKS` / `USERINFO` | - | Конечные точки OAuth 2.0 / OIDC (Casdoor или внешний IdP) |
| `DIRECTORY_CREDENTIALS` | `/run/bsl-directory.json` | JSON с учетными данными Casdoor Directory API |
| `BSL_ENDPOINT_OWNER` | - | UUID владельца профиля по умолчанию |
| `BSL_ALTERNATIVES` | `[]` | JSON-список дополнительных профилей анализаторов |

Шаблоны развертывания лежат в [deploy/](deploy/).

---

## Как собрать самому

Требования: Go 1.25+.

```powershell
# Сборка для Linux amd64 (по умолчанию)
.\build.ps1 -TargetOS linux

# Сборка для Windows amd64
.\build.ps1 -TargetOS windows

# Запуск юнит-тестов
go -C .\src\hub test ./...
```

Готовый бинарник помещается в `dist/bsl-sync-hub` (или `dist/bsl-sync-hub.exe`).

---

## Благодарности и лицензия

- **[modelcontextprotocol/go-sdk](https://github.com/modelcontextprotocol/go-sdk)** - официальный Go SDK для MCP.
- **[1c-syntax/bsl-language-server](https://github.com/1c-syntax/bsl-language-server)** - основа анализатора BSL.
- **Casdoor** - OAuth 2.0 / OIDC провайдер и Directory API.

См. файл `LICENSE` в корне репозитория и общие уведомления в [1c-bsl-mcp-suite](https://github.com/tetraren/1c-bsl-mcp-suite).
