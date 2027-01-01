# Mozilla NSS и Neqo для Android ARM64

Для VPN-клиента используйте одну библиотеку `vetroff-mozilla-arm64.aar`. Она содержит SDK, TUN, NSS 3.135 с расширениями Vetroff REALITY, NSPR 4.41, Neqo 0.37.0 и необходимые зависимости для `arm64-v8a`. Минимальная версия Android 7.0 (API 24). Сборка экспериментальная. Для подключения по REALITY требуется совместимый сервер VetroffProxy.

## Подключение

Скопируйте AAR в `app/libs`. Исключите другие варианты Vetroff AAR, чтобы приложение загружало один экземпляр `libgojni.so`. Для зависимостей со своей копией NSS или `libc++_shared.so` сначала проверьте совместимость. Не выбирайте библиотеку по случайному порядку упаковки.

```kotlin
dependencies {
    implementation(files("libs/vetroff-mozilla-arm64.aar"))
}
android {
    packaging {
        jniLibs.useLegacyPackaging = true
    }
}
```

Этот вариант распаковывает библиотеки на устройство для модулей, которые NSS загружает динамически. При включённом R8 сохраните нативные привязки и обратные вызовы.

```proguard
-keep class go.** { *; }
-keep class com.vetroff.androidsdk.** { *; }
-keep class com.vetroff.androidtun.** { *; }
```

## Импорт ссылки

Сканер приложения возвращает исходную строку `vetroff://`. Для v2 параметры REALITY уже в ссылке. Временный JSON на телефоне не требуется. Профиль храните в защищённом хранилище приложения. Ссылка и QR содержат пароль.

Вызовите на рабочем потоке после получения системного разрешения VPN. Пример предполагает, что хост уже запустил `VpnService` и создал `ParcelFileDescriptor` с MTU 1500. Объявите разрешение INTERNET, задайте маршруты, DNS, IPv6 и политику переподключения в хосте.

```kotlin
import android.net.VpnService
import android.os.ParcelFileDescriptor
import com.vetroff.androidsdk.Androidsdk
import com.vetroff.androidtun.Androidtun
import com.vetroff.androidtun.Session

fun openTunnel(service: VpnService, tun: ParcelFileDescriptor, link: String): Session {
    Androidsdk.validateLink(link)
    return Androidtun.startProtected(link, tun.fd, 1500, "", "", false) { fd ->
        service.protect(fd)
    }
}
```

Хост сохраняет исходный дескриптор до остановки сессии. Вызовите `session.stop()`, затем закройте `tun`, в том числе при отзыве разрешения. При ошибке запуска закройте исходный дескриптор. При смене сети вызовите `session.notifyNetworkChange()`. Для приложения с собственным TUN-стеком есть `Androidsdk.newProtectedSession(link) { fd -> service.protect(fd) }` и `startSOCKS()`. Обычные методы `start` и `newSession` требуют обхода VPN на стороне хоста.

`protect` вызывается перед подключением каждого TCP- и UDP-сокета транспорта. Дескриптор принадлежит SDK. Возвращайте фактический результат Android. При отказе сокет закрывается. Для первичного разрешения адреса сервера используйте базовую сеть или числовой адрес сервера и отдельное имя REALITY. В этом режиме Bond требует явно перечисленных входов. Динамическое обнаружение узлов отключено. Управляемый процесс Necko доступен только на Linux.

Для создания ссылки в памяти используйте `Androidsdk.createRealityLink(serverURL, username, password, transport, serverName, publicKey, shortID, "firefox-162")`. Метод `Androidsdk.linkQRCodePNG(link)` возвращает PNG. `moduleInfoJSON()` сообщает возможности сборки. `session.statusJSON()` показывает выбранные параметры без пароля и ключей. Профиль Firefox 162.0.1 задаёт настройки TLS и HTTP/2 в H2 и XHTTP. В HTTP/3 применяются поддерживаемые лимиты Neqo.

## Управление перегрузкой

Для двух списков «TCP» и «UDP (QUIC)» используйте `Androidsdk.congestionProfilesJSON("ru")`.
Метод возвращает массив с полями `transport`, `id`, `name`, `description`, `recommendation`,
`available` и для QUIC — `backends`. При `available=false` отключайте пункт. Выбор храните локально,
отдельно от ссылки. Пустая строка и `auto` сохраняют штатные настройки.

Для HTTP/3 в сборке Mozilla пример с HyStart++ выглядит так.

```kotlin
val session = Androidtun.startProtectedWithCongestion(
    link, tun.fd, 1500, "", "", false, "auto", "cubic-hystart"
) { fd -> service.protect(fd) }
```

Если приложение само обслуживает TUN, вызовите
`Androidsdk.newProtectedSessionWithCongestion(link, tcp, quic) { fd -> service.protect(fd) }`.
Для HTTP/2, WSS и XHTTP передавайте `"auto"` в параметре QUIC.
При HTTP/3 без резерва задайте `"auto"` для TCP. Для VAT и HTTP/3 с резервным HTTP/2
доступны обе настройки. Параметр `tcpOnly` влияет на пакеты внутри TUN и не отключает QUIC.

В диагностическом APK нажмите «TCP» или «UDP (QUIC)» до запуска проверки. Список показывает
описание и рекомендацию, галочка отмечает выбор. Приложение запомнит его для следующих запусков.
Проверка подтверждает применение настроек в SDK и отправку первого пакета.
Для оценки скорости и задержки нужен рабочий сервер. См. [подбор профиля](CONGESTION.md).

## Проверка на устройстве

GitHub Actions собирает два варианта из одних исходников. В архив входит только ARM64. Для чистого эмулятора Android 11 собирается временный вариант x86_64, чтобы проверить VPN без трансляции инструкций ARM. Тест проходит системный диалог, проверяет TUN, вызов `protect` и первый пакет каждого транспорта. Затем на эмуляторе запускаются тесты SDK с локальным сервером. Этот результат не подтверждает работу на физическом телефоне ARM64. Для такой проверки выполните следующие действия.

1. Сверьте `SHA256SUMS` в распакованном каталоге командой `sha256sum -c SHA256SUMS`.
2. Для проверки протокола с ADB запустите `bash test_android_mozilla_device.sh СЕРИЙНЫЙ_НОМЕР .`. Скрипт копирует тесты и библиотеки во временный каталог, проверяет семь транспортов с локальным сервером и удаляет каталог. Он не включает системный VPN.
3. Для проверки реального `VpnService` установите диагностический `vetroff-vpn-check-arm64.apk`. Нажмите «Запустить проверку» и подтвердите запрос Android. Проверка заменит текущий VPN. По окончании при необходимости запустите свой VPN заново.

APK направляет в TUN только трафик своего приложения к тестовому адресу `192.0.2.2/32`. Для каждого режима он проверяет возврат `protect(fd)` и получение первого пакета TLS или QUIC на локальном порту. Сетевой обмен с рабочим сервером, авторизацию и пропускную способность проверяйте отдельно. Тестовый APK подписывается одноразовым ключом. Для установки следующей тестовой сборки может понадобиться удалить предыдущую.

## Сборка из исходников

Подготовьте чистую копию репозитория на Linux x86-64 с Go 1.27.5, Rust 1.100.1, JDK 17 или 21, Python 3.11+, Git, libclang, gyp, ninja, pkg-config, binutils, zip и unzip. Установите Android SDK Platform 28 и NDK r30 (30.0.16248370). Задайте `ANDROID_HOME` и `ANDROID_NDK_HOME`. Для APK дополнительно нужны Build Tools 37.0.0.

```sh
rustup target add aarch64-linux-android --toolchain 1.100.1
bash scripts/build_android_mozilla.sh ../android-mozilla
bash scripts/build_android_vpn_smoke.sh ../android-mozilla/package
```

Первый скрипт собирает библиотеку и тесты в новом каталоге `../android-mozilla/package`. Второй добавляет диагностический APK. Исходники и изменения Mozilla указаны в `THIRD_PARTY_NOTICES.txt` и `licenses/`. Сохраните их при распространении. Обычная Android-сборка без тега Mozilla остаётся отдельной.
