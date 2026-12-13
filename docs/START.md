# Запуск

[Документация](README.md) · [Настройки](FEATURES.md) · [Диагностика](CONFIGURATION.md)

Нужны домен с DNS-записью на сервер, открытый TCP 443 и действительный
TLS-сертификат. Для HTTP/3 также откройте UDP-порт сервера.

Для встраивания протокола в приложение используйте Go SDK из `docs/INTEGRATION.md`.
Приложение-хост само владеет VPN-разрешением, TUN, маршрутами и DNS.

Следующий версионированный выпуск добавит компактный архив
`vetroff_VERSION_linux_ARCH_go.tar.gz` в [Releases](https://github.com/SawaMEN/VetroffProxy/releases).
Он не содержит NSS, Necko или TUN и использует Go TLS/quic-go. До публикации можно собрать
тот же вариант локально командой `go build -o vetroff ./cmd/vetroff`.

Полный архив без суффикса `_go` содержит дополнительный NSS/Necko runtime.
Сохраняйте его целиком: `vetroff`, `lib/`, `runtime/`, `vetroff-necko` и метаданные.
[Проверка происхождения и обновление](OPERATIONS.md).

Обычная Go-сборка без нативного Mozilla runtime (Go 1.26.12+):

```sh
go build -o vetroff ./cmd/vetroff
```

## Сервер

Замените домен и пути на свои; каталог `server-config` ещё не должен существовать.

```sh
./vetroff setup --server https://vpn.example.com \
  --cert /etc/ssl/vetroff/fullchain.pem --key /etc/ssl/vetroff/privkey.pem \
  --out server-config
./vetroff check-config --config server-config/server.json
./vetroff server --config server-config/server.json
```

`server.json` — приватная конфигурация; `connection.txt` — профиль клиента с паролем.
`node.json` и `cluster.json` описывают ноды для Bond/discovery; второй сервер не нужен.
Сохраните созданный каталог целиком.
Храните файлы вне публичного сайта; постоянный сервер запускайте через службу ОС.

## Клиент

Передайте `connection.txt` клиенту по защищённому каналу и ограничьте доступ владельцем.

```sh
./vetroff check-config --link-file connection.txt
./vetroff client --link-file connection.txt
curl --socks5-hostname 127.0.0.1:1080 https://example.com/
```

Укажите в приложении SOCKS5 `127.0.0.1:1080` и DNS через прокси.
Для Linux доступен экспериментальный [TUN-режим](TUN.md) с отдельным tun2socks.
Для остальных платформ нужен VPN-клиент с TUN и маршрутизацией.
Параметры транспорта задаются при `setup`; доступные флаги — `./vetroff client --help`.
