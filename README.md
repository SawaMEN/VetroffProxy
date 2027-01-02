# VetroffProxy

[English](README.en.md)

TCP и UDP через HTTPS. Клиент поднимает SOCKS5, сервер передаёт трафик к назначениям.
VetroffProxy — встраиваемое ядро протокола, не самостоятельный VPN-клиент.
Основной интерфейс — Go SDK; CLI `vetroff` служит процессным адаптером.
TUN, маршрутизация, DNS, UI и VPN-разрешения принадлежат приложению-хосту.
Диагностический APK 0.15 находится в `experiments/necko-bootstrap/` исключительно для локальных проверок; это не клиент VPN и не часть поставляемого SDK.
Устаревший отдельный диагностический APK 0.5 и его сборка удалены.
Для [Android ARM64](docs/ANDROID_MOZILLA.md) доступна экспериментальная сборка SDK и TUN в одном AAR с NSS и Neqo. Адаптеры Necko поставляются отдельно.

## Быстрый старт

Используйте клиент и сервер из одной сборки. Первоначальные архивы v0.1.0
до очистки namespace несовместимы с main; точный коммит указан в описании релиза.

Для встраивания в приложение используйте Go SDK напрямую — CLI и TUN не нужны.
В новых [Releases](https://github.com/SawaMEN/VetroffProxy/releases) публикуется только полный Linux-архив `vetroff_VERSION_linux_ARCH.tar.gz` с NSS/Necko. Отдельные `_go.tar.gz` больше не выпускаются.

Для Linux/amd64 рекомендую сборку Mozilla из `main`. Понадобятся Go 1.27.5+, CGO и [зависимости для NSS и Neqo](docs/DEVELOPMENT.md).

```sh
python3 scripts/build_neqo.py
. rust/neqo-bridge/target/vetroff-build/env.sh
go build -tags nss,neqo,mozilla -o vetroff ./cmd/vetroff
./vetroff version --json
```

Проверьте `build_flavor` со значением `mozilla`. В списках `tls_backends` и `quic_backends` должны быть только `nss` и `neqo` соответственно. Сборка без тегов сохраняет Go TLS и quic-go для совместимости. Далее см. [запуск сервера и клиента](docs/START.md).

## Возможности

- [Управление перегрузкой TCP и QUIC](docs/CONGESTION.md). Для HTTP/3 доступны BBR с тремя профилями, Brutal с компенсацией потерь и без неё, Vegas и другие режимы. Команда `./vetroff congestion` показывает доступные варианты и рекомендации.
- HTTP/2, HTTP/3, WebSocket и XHTTP. В клиенте с HTTP/3 можно [включить резервный HTTP/2](docs/FEATURES.md#резервный-http2-для-http3).
- [VAT](docs/VAT.md) сохраняет TCP-сессию и, по выбору, ассоциацию UDP при смене HTTP/3 и HTTP/2. Оба транспорта должны вести на общий Bond Hub.
- UDP, несколько нод, Bonding и выход через SOCKS5-каскад. См. [сочетания настроек и порядок обновления](docs/COMBINATIONS.md).
- В сборке Mozilla клиент и сервер используют NSS для TCP и Neqo для HTTP/3.
- [Профиль Firefox 162.0.1](docs/FEATURES.md#профиль-firefox-16201) включается флагом `--browser-profile firefox-162` для HTTP/2, XHTTP и HTTP/3. Работает с обычными сертификатами и с REALITY.
- [Ссылка и QR для VPN](docs/REALITY.md#одна-ссылка-и-qr-для-vpn) переносят клиентские параметры REALITY и профиль Firefox в памяти. Старые ссылки v1 поддерживаются.
- [Mozilla NSS + REALITY](docs/REALITY.md) доступен в отдельной экспериментальной сборке для H2, XHTTP и HTTP/3. Режим REALITY QUIC v1 требует VetroffProxy с обеих сторон.

[Документация](docs/README.md) · [Настройки](docs/FEATURES.md) · [Go SDK](docs/INTEGRATION.md)

Экспериментальный [TUN-режим Linux](docs/TUN.md) использует отдельный tun2socks.
Для SDK TUN и маршрутизацию настраивает приложение-хост. Протокол и SDK экспериментальные;
обход DPI и совпадение с Firefox не гарантируются.

[MIT](LICENSE)
