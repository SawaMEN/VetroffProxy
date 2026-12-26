# Go SDK и отдельный процесс

[Документация](README.md) · [Полный контракт API](reference/SDK.md)

Go-модуль — `github.com/SawaMEN/VetroffProxy`, пакет — `vetroff`.
Закрепляйте проверенный тег/коммит. TUN, маршрутизация и DNS принадлежат приложению-хосту.

## Go

```go
client, err := vetroff.NewClient(vetroff.ClientConfig{
    ServerURL: "https://vpn.example.com",
    Credentials: vetroff.Credentials{Username: "user", Password: secret},
})
if err != nil { return err }
defer client.Close()
conn, err := client.DialContext(ctx, "tcp", "example.com:443")
if err != nil { return err }
defer conn.Close()
```

Примеры: [клиент](../examples/embed/main.go), [управление процессом](../examples/process-host/main.go).
`NewServer` возвращает HTTP handler. Для нативного серверного TCP TLS используйте
`Server.ServeHTTPSContext` (NSS, HTTP/2 и HTTP/1.1); без NSS метод возвращает ошибку,
без перехода на Go TLS. Прямой вызов `ServeHTTP` по-прежнему требует защищённого
listener от приложения-хоста.
UDP: `ExchangeUDP` — запрос/ответ, `OpenUDP` — постоянная ассоциация.
Состояние: `Status`, `Snapshot`, `WatchStatus`; смена сети: `NotifyNetworkChange`.
Закрывайте соединения/ассоциации. После неоднозначного сетевого сбоя данные не переигрываются.

### Серверный HTTPS на Mozilla NSS

```go
server, err := vetroff.NewServer(vetroff.ServerConfig{
    Credentials: vetroff.Credentials{Username: "user", Password: secret},
})
if err != nil { return err }
listener, err := net.Listen("tcp", ":443")
if err != nil { return err }
return server.ServeHTTPSContext(ctx, listener, vetroff.ServerHTTPSConfig{
    CertificateFile: "/private/cert.pem",
    PrivateKeyFile: "/private/key.pem",
    MaxConnections: 256,
})
```

Метод владеет listener, принимает TLS 1.3, ограничивает число соединений
включая незавершённые рукопожатия и останавливается по отмене `ctx`.
Поддерживает H2, WSS, XHTTP и включённый UDP поверх HTTPS. Для смены
сертификата перезапустите обслуживание; CLI сохраняет свой SIGHUP reload.
### Серверный HTTP/3 на Mozilla Neqo

В сборке `nss,neqo,mozilla` запустите HTTP/3 на UDP-сокете. Можно одновременно
вызвать оба метода одного `Server` из разных горутин с общим контекстом.
Для резервного H2 используйте одинаковый номер порта TCP и UDP.

```go
socket, err := net.ListenPacket("udp", ":443")
if err != nil { return err }
return server.ServeHTTP3Context(ctx, socket, vetroff.ServerHTTPSConfig{
    CertificateFile: "/private/cert.pem",
    PrivateKeyFile: "/private/key.pem",
    MaxConnections: 256,
})
```

Метод закрывает переданный сокет при выходе, в том числе при ошибке запуска.
Нулевой `MaxConnections` означает 256. Верхний предел равен 512 с учётом
незавершённых рукопожатий. Успешная остановка по отмене контекста возвращает
`nil`. Для ключа нужен доступный процессу tmpfs в `/dev/shm`. SDK загружает
сертификат при запуске. Для смены ключа перезапустите обработчик.

### Импорт профиля VPN

Входом служит строка `vetroff://`, полученная из защищённого хранилища или локального сканера QR. Не меняйте регистр и не передавайте строку в журнал. [Экспорт из CLI](REALITY.md#одна-ссылка-и-qr-для-vpn) создаёт такой же профиль, как SDK.

```go
func openVPN(link string, protect func(int) bool) (*vetroff.Client, error) {
    cfg, err := vetroff.ClientConfigFromLink(link)
    if err != nil {
        return nil, err
    }
    if protect == nil {
        return nil, errors.New("socket protector required")
    }
    cfg.ProtectSocket = protect
    if err := vetroff.ValidateClientConfig(cfg); err != nil {
        return nil, err
    }
    return vetroff.NewClient(cfg)
}
```

Для проверки исходной ссылки достаточно `ValidateClientLink`. Проверка учитывает возможности установленной сборки и локальные настройки. Сетевой обмен начинается при использовании клиента. `Status()` сообщает `security`, `browser_profile`, `tls_backend`, `quic_backend` и применимые параметры TLS и H2. На H3 пресет задаёт только поддерживаемые лимиты Neqo. Состояние настроенного клиента само по себе не подтверждает доступность сервера.

Для экспорта используйте `ClientConfigToLink(cfg)`, затем `LinkQRCodePNG(link)`. Ссылка переносит параметры подключения и данные клиента REALITY. Локальные функции, ограничения ресурсов и тайм-аут QUIC остаются у приложения. Для Bond ссылка сохраняет разрешение UDP. Для файловых CA и набора закреплённых ключей узлов экспорт вернёт ошибку.

`ProtectSocket` получает заимствованный дескриптор перед подключением каждого TCP- или UDP-сокета. Возвращайте результат `VpnService.protect(fd)` и не закрывайте дескриптор. При отказе этот сокет не подключается. Хост отвечает за разрешение адреса сервера до установления туннеля. Для собственного разрешения имён и маршрутизации можно задать `OuterDialContext` вместо `ProtectSocket`. Функция должна передавать SDK открытое соединение с указанным узлом, включая подключённый UDP-сокет для H3. Оба варианта работают с явно заданными входами Bond и с управляемым Necko на Linux. См. [требования к имени сервера и сокетам](COMBINATIONS.md).

### Резервный HTTP/2 в Go SDK

Для сервера с TCP и UDP на одном порту включите [переход с HTTP/3](FEATURES.md#резервный-http2-для-http3)
локально при создании клиента. Пример использует готовый профиль `h3-connect` или
`h3-post` с TLS `auto` или `nss` и сохраняет все параметры проверки сервера.

```go
cfg, err := vetroff.ClientConfigFromLink(link)
if err != nil { return err }
cfg.Engine = "mozilla"
cfg.QUICBackend = "neqo"
cfg.H3Fallback = "h2"
cfg.QUICHandshakeTimeout = 2 * time.Second
client, err := vetroff.NewClient(cfg)
if err != nil { return err }
defer client.Close()
```

В ссылку записывается явное значение `H3Fallback`. При подтверждённой
смене сети вызовите `client.NotifyNetworkChange()`. Для диагностики используйте
`client.Status().LastRoute` и `client.Status().LastReason`.

## Отдельный процесс

```sh
./vetroff client --link-file /private/connection.txt \
  --listen 127.0.0.1:1080 --events-json --shutdown-on-stdin-eof
```

`processhost.StartClient` управляет дочерним процессом; native-библиотеки остаются вне хоста.
Профиль — приватный обычный файл. Читайте stdout непрерывно: это JSON Lines событий;
диагностика идёт в stderr. `ready` подтверждает локальный bind, а не доступ к интернету.
Закрытие stdin запрашивает остановку; после завершения дождитесь выхода процесса.

Схемы, UDP-лимиты, lifecycle, ошибки и обязанности хоста — в [SDK-контракте](reference/SDK.md).
Имена `VETROFF_*`, `vetroff://` и wire identifiers используются без прежних алиасов.
