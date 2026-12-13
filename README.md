# VetroffProxy

[English](README.en.md)

TCP и UDP через HTTPS. Клиент поднимает SOCKS5, сервер передаёт трафик к назначениям.
VetroffProxy — встраиваемое ядро протокола, не самостоятельный VPN-клиент.
Основной интерфейс — Go SDK; CLI `vetroff` служит процессным адаптером.
TUN, маршрутизация, DNS, UI и VPN-разрешения принадлежат приложению-хосту.
Диагностический APK 0.15 находится в `experiments/necko-bootstrap/` исключительно для локальных проверок; это не клиент VPN и не часть поставляемого SDK.
Устаревший отдельный диагностический APK 0.5 и его сборка удалены.
Библиотеки Android и адаптеры Necko остаются отдельными экспериментальными компонентами.

## Быстрый старт

Используйте клиент и сервер из одной сборки. Первоначальные архивы v0.1.0
до очистки namespace несовместимы с main; точный коммит указан в описании релиза.

Для встраивания в приложение используйте Go SDK напрямую — CLI и TUN не нужны.
С версии v0.1.4 доступен компактный архив
`vetroff_VERSION_linux_ARCH_go.tar.gz` в [Releases](https://github.com/SawaMEN/VetroffProxy/releases):
он собран без CGO и использует Go TLS/quic-go. Полный архив без суффикса `_go`
нужен только для дополнительного NSS/Necko backend.

```sh
go build -o vetroff ./cmd/vetroff
./vetroff version
```

Для сборки нужен Go 1.26.12+. Далее — [запуск сервера и клиента](docs/START.md).

## Возможности

- HTTP/2, HTTP/3, WebSocket и XHTTP. Для Go-клиента с HTTP/3 можно [включить резервный HTTP/2](docs/FEATURES.md#резервный-http2-для-quic-go).
- UDP, несколько нод, Bonding и выход через SOCKS5-каскад.
- Go TLS/quic-go; NSS и Necko в соответствующих Linux-сборках.

[Документация](docs/README.md) · [Настройки](docs/FEATURES.md) · [Go SDK](docs/INTEGRATION.md)

Экспериментальный [TUN-режим Linux](docs/TUN.md) использует отдельный tun2socks.
Для SDK TUN и маршрутизацию настраивает приложение-хост. Протокол и SDK экспериментальные;
обход DPI и совпадение с Firefox не гарантируются.

[MIT](LICENSE)
