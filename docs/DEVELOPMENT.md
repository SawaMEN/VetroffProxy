# Разработка

[Документация](README.md) · [SDK](INTEGRATION.md)

## Сборка и проверки

Go 1.26.12+, из корня репозитория:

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
Для NSS/Neqo дополнительно установите `binutils` и выполните:

```sh
python3 scripts/build_neqo.py
. rust/neqo-bridge/target/vetroff-build/env.sh
go build -tags nss,neqo -o vetroff ./cmd/vetroff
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

## Переход на Mozilla-only

Цель — убрать Go TLS/quic-go как сетевые бэкенды, не потеряв существующие режимы. uTLS/REALITY не входят в этот переход. Go SDK и типы из `crypto/tls` для локального контракта проверки сертификатов сами по себе не означают использование Go TLS в сети.

| Участок | Что необходимо перед удалением старого бэкенда |
| --- | --- |
| `internal/transportengine`, `internal/tunnel/client.go` | Выбор нативного транспорта без неявного возврата к Go; атомарная настройка TLS/QUIC и корректные ошибки без доступного runtime. |
| `internal/nsstls`, `internal/tunnel/native.go` | NSS для TCP-транспортов, тесты H2/WSS/XHTTP, UDP, Bond и multi-node; проверка добавленного NSS dialer для интеграторов. |
| `internal/neqo`, `internal/tunnel/h3.go` | Проверенный клиент и сервер H3, переход на NSS H2 без повторной отправки запроса. |
| `cmd/vetroff`, `internal/tlsidentity` | Серверные TLS-listeners NSS, TLS-политика, перезагрузка сертификатов, штатная остановка и совместимость HTTP-обработчиков. |
| `experiments/firefox-necko`, Android | Нативные режимы и сборки на поддерживаемых архитектурах, интеграционные тесты, явные ошибки для неподдерживаемых сочетаний. |
| SDK, CLI, CI и зависимости | После функционального паритета убрать legacy backend, обновить контракты и убрать ставшие ненужными зависимости. |

Промежуточный этап: автоматический клиентский выбор на NSS-сборках не подменяет отсутствующий Neqo на Go QUIC. При резервном переходе с Neqo на NSS H2 измеренный профиль используется только на NSS 3.130; на других версиях используются нативные настройки по умолчанию. NSS-клиент создаёт только выбранный TLS backend; конфигурация NSS/Neqo с TLS identity и профилями устанавливается одним шагом, без промежуточного Go HTTP/3. При ошибке настройки сохраняется предыдущий carrier. Неизвестный TLS backend отклоняется. SDK OuterDialContext поддерживает NSS H2 CONNECT/POST по умолчанию, без автоматического возврата к Go TLS при отсутствии NSS. Проверки TLS identity остаются внутри SDK; callback отвечает только за TCP-сокет. Сборки с NSS используют Mozilla по умолчанию в клиентских CLI (`client`, `doctor`, `check-config`), SDK без явного выбора engine и на серверном TCP-listener. Явно выбранный legacy-клиент и TCP TLS в сборках без NSS пока остаются для совместимости; серверный UDP/HTTP/3 пока обслуживает quic-go.

Серверный адаптер `nsstls.AcceptTLSContext` принимает уже открытый TCP-сокет и одну неизменяемую пару сертификат/ключ (RSA или ECDSA) с DER-цепочкой. TLS 1.3 выполняет NSS; ALPN `h2` или `http/1.1` выбирает обработчик, отсутствие ALPN допустимо только при разрешённом HTTP/1.1. SNI сохраняется в состоянии соединения, но не используется для выбора сертификата или авторизации. Возобновление сессий и 0-RTT выключены. `CertificateStore` проверяет нативный импорт ключа при старте и SIGHUP, до атомарной публикации. `cmd/vetroff` передаёт HTTP/2 в `http2.Server.ServeConn`, HTTP/1.1 — в `net/http` через listener завершённых NSS-соединений; `Request.TLS` берётся из фактического состояния NSS. Общий лимит TCP включает незавершённые handshakes, отмена и ограниченный drain освобождают в том числе H2 и hijacked WebSocket-сокеты. Интеграционные тесты запускают реальный серверный listener, проверяют H1/H2/H3, reload, shutdown, NSS H2 CONNECT/POST, WSS, XHTTP и UDP-over-H2. HTTP/3 сервер требуется перенести на Neqo отдельно.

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

### Neqo server identity preflight (experimental)

The NSS TCP server continues to use transient per-socket certificate/key
configuration. The pinned nss-rs server constructor used by Neqo instead
requires a named PKCS#11 certificate and associated private key. The
internal NSS identity registration preflight creates an isolated encrypted
token on Linux `/dev/shm` (tmpfs required; no disk fallback), with a random
PIN and untrusted intermediate certificates. The owner must close it only
after native users are destroyed; close removes the token and its temporary
database. No default NSS trust store is modified. Tests exercise ECDSA/RSA
registration, independent token cleanup and the actual nss-rs constructor.
This is a prerequisite for native QUIC server work, not an HTTP/3 server:
the existing H3 listener continues using quic-go until the Neqo server
datagram and HTTP stream lifecycle are implemented and verified.

### Experimental Neqo server protocol core

The Rust server ABI now accepts UDP packets with explicit peer addresses,
returns packets with their destinations and timer deadlines, and yields
request headers/data, FIN, writable and reset events to one Go actor. Stream
handles use globally unique IDs rather than raw QUIC stream IDs. The engine
rejects 0-RTT, requires QUIC address validation, bounds admitted established
connections and per-connection streams, and retains the NSS identity until
destruction. A loopback-only experiment exercises native Neqo client to
native Neqo server POST/CONNECT echo across independent connections.

The Go metadata codec validates pseudo-header ordering, classic CONNECT\nauthority, the verified TLS state, content length and forbidden connection\nheaders before constructing a net/http request or serializing response headers.\nThe production actor still needs actual peer/TLS metadata and DATA length checks.\n\nThis is not yet a production listener. Remaining work includes pre-handshake
admission limits, bounded application backpressure, wildcard UDP destination
metadata, HTTP handler adaptation, cover/auth/egress
integration, certificate rotation and graceful draining. The existing
production HTTP/3 listener remains unchanged.
