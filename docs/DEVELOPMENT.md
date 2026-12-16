# Разработка

[Документация](README.md) · [SDK](INTEGRATION.md)

## Сборка и проверки

Базовые проверки из корня репозитория требуют Go 1.27.5 или новее.

```sh
go build -o vetroff ./cmd/vetroff
go test -race ./... -count=1 -timeout=120s
go vet ./...
go mod tidy -diff
python3 scripts/check_docs_links.py
python3 scripts/check_core_boundaries.py
python3 scripts/check_sdk_module_boundary.py
python3 -m unittest discover -s scripts -p 'test_*.py'
(cd integration/external && go test -race ./... -count=1 -timeout=90s)
```

Linux NSS: установите `libnss3-dev libnspr4-dev pkg-config`, затем
`go build -tags nss -o vetroff ./cmd/vetroff`.
Для Mozilla на Linux/amd64 установите Rust и Cargo согласно
`rust/neqo-bridge/rust-toolchain.toml`, а также `libclang-dev`, `gcc`, `g++`,
`binutils`, `unzip` и `libnss3-tools`. Для сервера требуется запись в tmpfs
на `/dev/shm`. В оболочке сборки и запуска используйте переменные из `env.sh`.

```sh
python3 scripts/build_neqo.py
. rust/neqo-bridge/target/vetroff-build/env.sh
python3 scripts/check_core_boundaries.py --tags nss,neqo,mozilla
go build -tags nss,neqo,mozilla -o vetroff ./cmd/vetroff
./vetroff version --json
```

Версии и происхождение: [Neqo lock](../scripts/neqo.lock.json),
[Mozilla lock](../scripts/mozilla-runtime.lock.json), Cargo.lock и rust-toolchain.toml.
Полная сборка: `python3 scripts/build_mozilla.py --version v0.0.0-ci`; она не публикует релиз.

## Структура и контракты

`cmd/vetroff` — CLI; `vetroff*.go` и `processhost` — SDK;
`internal` — ядро; `experiments` — native runtime и исследовательские стенды.
Runtime не импортирует исследовательские инструменты; исключение — библиотека Necko.

Go module zip содержит только SDK и нужные исходники. `docs/`, `scripts/`, Android diagnostic fixtures и Necko validation evidence остаются в Git, но изолированы вложенными data-only `go.mod`; это предотвращает скачивание исследовательских данных вместе с SDK.
[Wire draft](reference/WIRE-DRAFT-0.md), [negotiation](reference/WIRE-NEGOTIATION.md),
[SDK-контракт](reference/SDK.md) версионируются отдельно от релиза.

## Сборка Mozilla

Вариант `nss,neqo,mozilla` поддерживается на Linux/amd64 с CGO. Проверяйте
`build_flavor` со значением `mozilla` и по одному элементу в `tls_backends`
и `quic_backends` — `nss` и `neqo`. Клиент и сервер используют NSS для
TLS 1.3 поверх TCP и Neqo для HTTP/3. При выборе Go TLS или quic-go
конфигурация отклоняется. Резервный HTTP/2 использует NSS до отправки
HTTP-запроса, с сохранением правил проверки сертификата.

Тег `mozilla` исключает старые сетевые реализации из сборки. Скрипт
`check_core_boundaries.py` проверяет зависимости SDK, CLI и `processhost`.
Типы `crypto/tls` остаются в интерфейсах конфигурации и описании соединений.
Сборка без тегов нужна для переносимых клиентов, `nss` — для Linux без Neqo,
`nss,neqo` — для сравнительных тестов. В этих вариантах доступны старые
транспорты. Для тестов совместимости также используется отдельный узел quic-go.

Серверный адаптер `nsstls.AcceptTLSContext` принимает TCP-соединение,
загружает сертификат в NSS и выбирает H2 или HTTP/1.1 по ALPN. CLI проверяет
ключ через NSS перед публикацией новой пары при SIGHUP. Счётчик соединений
включает незавершённые рукопожатия. Отмена контекста останавливает H2,
HTTP/1.1 и открытые WebSocket-соединения.

## Стабильность XHTTP и TCP Bond

[Обязательный CI](../.github/workflows/stable-xhttp-bond.yml) проверяет Go/NSS,
carriers/scheduling, сбои и ACK, half-close, TLS policy, backpressure и cleanup.
Полная матрица: `VETROFF_STABLE_MATRIX=full`; длительные сессии:
`VETROFF_STABLE_SECONDS=180`. Обычные короткие тесты не заменяют её.
Изменение framing требует новой версии endpoint/capability.

## Выпуски и измерения

[Release workflow](../.github/workflows/release.yml) публикует после version request
в `.github/release-request.json` или тега. Повторная запись существующего релиза запрещена.
Обычный push документации не создаёт новый выпуск.

[Измерения](measurements/) и [реестр evidence](evidence/registry.json) относятся к своим
исходникам и стендам. Loopback не подтверждает WAN/DPI. Экспорт проверенного реестра:
`python3 scripts/evidence_bundle.py --out /private/new-report.json`.

### Сервер HTTP/3 на Neqo

`--h3-listen` в CLI и `Server.ServeHTTP3Context` в SDK передают запросы в
общий обработчик. Используются те же правила авторизации и доступа к
назначениям. Neqo проверяет адрес через QUIC Retry и ограничивает число
соединений до выделения состояния TLS. Учитываются и незавершённые
рукопожатия. 0-RTT выключен. На сокете допускается до 512 соединений,
на соединении до 32 потоков, одновременно до 1024 обработчиков на сокет.

Один цикл обслуживает Rust-движок на закреплённом потоке ОС. Очередь
входных пакетов вмещает восемь датаграмм. Обработчики запрашивают тело
по мере чтения, порциями до 32 КиБ. В запрос передаются адрес QUIC-пути,
версия TLS, шифр и ALPN. Имя SNI из HTTP-заголовков не восстанавливается.
Для привязки ко всем интерфейсам требуется UDP-сокет с информацией об
адресе назначения пакета.

Сертификат и ключ регистрируются в зашифрованном токене NSS на tmpfs с
одноразовым случайным PIN. Одинаковые пары нескольких слушателей используют
один токен. После смены сертификата прежний токен сохраняется до закрытия
всех связанных соединений. При остановке сервер отменяет контексты запросов
и ждёт обработчики до четырёх секунд. Если они не завершились, возвращается
`ErrServerShutdown`.
