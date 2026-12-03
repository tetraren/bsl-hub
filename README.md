# BSL Hub

Шлюз синхронизации исходников 1С/BSL и управляемого MCP (Streamable HTTP) поверх `BSLLSmod`. Работает в двух режимах:

- **Локальный режим (`BSL_HUB_LOCAL=1`)** — запускается рядом с `BSLSyncClient` на Windows (`127.0.0.1`), индексирует локальные проекты напрямую (`--hub-external-roots`) и отдаёт локальный MCP без OAuth.
- **Серверный режим (Linux Docker)** — принимает файлы от `BSLSyncClient` через HTTPS Sync API (`https://<remote BSL server>/sync`), управляет публикацией/удалением ревизий, бюджетом памяти JVM (вытеснение неактивных репозиториев и горячий старт) и проксирует OAuth MCP (`https://<remote BSL server>/bsl/mcp` или `https://<remote BSL server>/mcp`) к `BSLLSmod`.

## Структура проекта

- [`src/hub/`](src/hub/) — исходный код Go, юнит-тесты и `Dockerfile`.
- [`src/budget/`](src/budget/) — Java-агент измерения памяти JVM и cgroup (`BudgetAgent.java`, `build.ps1`).
- [`deploy/`](deploy/) — шаблоны развёртывания (секреты и локальные пути не хранятся в git):
  - [`deploy/compose.yaml`](deploy/compose.yaml) — Docker Compose для `bsl-sync-hub` + `BSLLSmod --hub-managed`.
  - [`deploy/.env.tmpl`](deploy/.env.tmpl) — шаблон переменных окружения (скопируйте в `deploy/.env`).
  - [`deploy/directory.json.tmpl`](deploy/directory.json.tmpl) — шаблон секретов каталога Casdoor (скопируйте в `deploy/private/directory.json`).
  - [`deploy/nginx/`](deploy/nginx/) — шаблоны конфигов Nginx (`*.conf.tmpl`; скопируйте в `*.conf` и подставьте свой домен вместо `<remote BSL server>`).
- [`build.ps1`](build.ps1) — сборка статического бинарника `dist/bsl-sync-hub` (Linux) или `dist/bsl-sync-hub.exe` (Windows).

## Сборка и тестирование

Требуется Go 1.27 или новее:

```sh
go -C src/hub test -mod=readonly ./...
```

Сборка бинарников (PowerShell):

```powershell
# Linux amd64 (для Docker-контейнера)
.\build.ps1 -TargetOS linux

# Windows amd64 (для локального MCP в BSLSuite All-in-One)
.\build.ps1 -TargetOS windows
```

Сборка Java-агента бюджета памяти (`src/budget/build.ps1`, JDK 17+):

```powershell
.\src\budget\build.ps1
```

## Развёртывание на сервере

1. Скопируйте шаблоны и заполните реальные значения (локальные файлы исключены через `.gitignore`):
   - `deploy/.env.tmpl` → `deploy/.env` (укажите `BSL_ORIGIN=https://<remote BSL server>`, OAuth-параметры и пути к JAR/кэшу)
   - `deploy/directory.json.tmpl` → `deploy/private/directory.json`
   - `deploy/nginx/*.conf.tmpl` → `*.conf` на прокси-сервере Nginx
2. Соберите образ из `src/hub/Dockerfile` и запустите `docker compose -f deploy/compose.yaml --env-file deploy/.env up -d`.
