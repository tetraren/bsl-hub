# Changelog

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
