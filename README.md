# quic-bridge

Локальный мост на Rust, который принимает HTTP/1.1 и HTTP/2 от приложений и пересылает запросы на HTTP/3-серверы через QUIC.

```
Браузер / HTTP-клиент
      │  HTTP/1.1 или HTTP/2 (plain, TLS, CONNECT-туннель)
      ▼
quic-bridge  127.0.0.1:8443 (TCP)
  ├─ inbound:  определение TLS по первому байту, TLS-терминация (ALPN h2/http1.1), hyper
  ├─ bridge:   преобразование на уровне HTTP-семантики (метод, URI, заголовки, статус, тело)
  └─ outbound: HTTP/3 (h3 + h3-quinn), пул QUIC-соединений, TLS 1.3, ALPN h3
      │  QUIC / UDP
      ▼
HTTP/3 origin
```

Между HTTP/2 и HTTP/3 мост работает только с декодированными сообщениями: HPACK декодирует hyper, QPACK кодирует h3. Кадры HTTP/2 никогда не пишутся в QUIC-потоки.

**Важное ограничение.** Сервер, который умеет только HTTP/1.1 или HTTP/2 поверх TCP, принять QUIC не может. Для таких серверов есть режим `http3_gateway`: мост туннелирует CONNECT через QUIC к авторизованному HTTP/3 CONNECT-шлюзу (`quic-bridge gateway`), а уже шлюз открывает TCP к сайту (см. «Шлюз: сайты без HTTP/3»). Мост **никогда** не переходит на TCP молча: если QUIC недоступен, клиент получает `502` с заголовком `x-bridge-error: quic-connect-failed`.

## Сборка

Нужен Rust 1.88+ (edition 2024, let-chains; проверено на 1.99.1) и C-компилятор: криптопровайдер rustls `aws-lc-rs` собирает C-код.

| Платформа | Подготовка |
|---|---|
| macOS (Apple Silicon / Intel) | `xcode-select --install` |
| Linux (Debian/Ubuntu) | `sudo apt install build-essential` (если сборка `aws-lc-sys` попросит — ещё `cmake`) |
| Linux (Fedora) | `sudo dnf install gcc make` |
| Windows 10/11 (x86_64) | [Rust](https://rustup.rs) (toolchain MSVC), Visual Studio Build Tools с компонентом «Разработка классических приложений на C++», [NASM](https://www.nasm.us) в `PATH` (если сборка `aws-lc-sys` попросит — ещё CMake) |

```bash
cd quic-bridge
cargo build --release
```

> Вручную проверено на macOS ARM64. Linux и Windows проверяет CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)) на `ubuntu-latest`, `macos-latest` и `windows-latest`: clippy, все тесты, release-сборка и smoke-тест бинарников (шлюз и мост на реальных сокетах). Результаты смотрите во вкладке Actions репозитория. В браузере на Linux и Windows мост не проверялся.

## Как запустить: ChatGPT и Qwen в Chrome (macOS, Linux)

Для Windows см. раздел [«Как запустить на Windows»](#как-запустить-на-windows).

Нужны два терминала. Все команды выполняются из папки `quic-bridge`.

**Шаг 1. Запустить шлюз и мост** (терминал 1):

```bash
./scripts/run-gateway-local.sh
```

Скрипт делает всё сам:

- собирает проект (`cargo build --release`);
- при первом запуске создаёт тестовые сертификаты в `certs/` и токен шлюза в `certs/gateway-token`;
- запускает шлюз на UDP `127.0.0.1:4434` и мост на TCP `127.0.0.1:8444` с конфигом [config.gateway.toml](config.gateway.toml).

Когда всё готово, скрипт печатает:

```
gateway: UDP 127.0.0.1:4434   bridge: TCP 127.0.0.1:8444
```

Окно терминала не закрывайте: в нём идут логи.

**Шаг 2. Открыть Chrome через мост** (терминал 2):

```bash
CONFIG=config.gateway.toml ./scripts/chrome.sh https://chatgpt.com/ https://chat.qwen.ai/
```

Откроется **отдельное окно Chrome со своим профилем** (`~/.quic-bridge-chrome-profile`). Ваш обычный Chrome и его профиль не затрагиваются, и оба можно держать открытыми одновременно.

В этом окне:

- через мост идут только домены из [config.gateway.toml](config.gateway.toml): `*.chatgpt.com`, `*.openai.com`, `*.oaistatic.com`, `*.oaiusercontent.com`, `*.qwen.ai`, `*.alicdn.com`, `*.aliyuncs.com`, `*.darkvision-sec.com`;
- остальные сайты открываются напрямую.

Профиль сохраняется между запусками. Войти в ChatGPT и Qwen нужно один раз, при первом запуске.

**Шаг 3. Убедиться, что трафик идёт через мост.** Это можно сделать двумя способами.

В терминале 1 на каждую вкладку появляются строки `tunnel closed` с адресом сайта и `transport_out="TCP"`. Здесь TCP — это участок шлюз → сайт, а мост и шлюз связаны по QUIC.

Или откройте счётчики моста в любом третьем терминале:

```bash
curl -s http://127.0.0.1:8444/__bridge/metrics | grep -E 'connect_tunnels|quic_connections|udp'
```

`quic_bridge_connect_tunnels_total` растёт с каждым открытым туннелем. Все туннели идут внутри одного QUIC-соединения, поэтому `quic_connections_opened_total` остаётся равным 1.

**Остановка.**

1. Закройте окно Chrome.
2. В терминале 1 нажмите `Ctrl+C`: остановятся и мост, и шлюз.

**Добавить сайт.** Допишите в [config.gateway.toml](config.gateway.toml):

```toml
[[route]]
domain = "*.example.com"
```

Затем перезапустите оба шага: и `run-gateway-local.sh`, и `chrome.sh`. Список доменов для Chrome строится из конфига при запуске.

**Если не работает:**

| Симптом | Причина и что делать |
|---|---|
| `ERR_PROXY_CONNECTION_FAILED` в Chrome | Мост не запущен или упал: проверьте терминал 1 и перезапустите шаг 1. |
| Chrome открылся в обычном профиле без прокси | Окно с профилем `~/.quic-bridge-chrome-profile` уже было открыто, и Chrome отдал URL ему с прежними флагами. Закройте это окно и повторите шаг 2. |
| `Address already in use` при старте | Порт занят прошлым запуском. Найти процесс: `lsof -nP -iTCP:8444 -iUDP:4434`. Завершите его и повторите шаг 1. |
| В логе `tunnel refused … reason="bad-token"` | Мост и шлюз запущены с разными токенами. Запускайте их только через `run-gateway-local.sh` или задайте одинаковый `QUIC_BRIDGE_GATEWAY_TOKEN` обоим. |
| В логе `TCP connect failed … Cannot allocate memory` | Защитное ПО macOS отклоняет всплески подключений (подробнее ниже, в разделе про шлюз). Chrome повторит запрос сам; если страница не догрузилась, обновите её. |
| Сайт показывает «доступ запрещён» или капчу | Это анти-бот защита самого сайта, мост к этому отношения не имеет. Пройдите проверку вручную или подождите. |

> Пока шлюз запущен на этом же компьютере, к сайтам по-прежнему уходит TCP из вашей сети. Чтобы наружу шёл только QUIC, шлюз нужно вынести на внешний сервер (см. «Шлюз: сайты без HTTP/3»).

## Как запустить на Windows

> На Windows проект целиком ещё не запускался. Сборку, тесты и запуск шлюза с мостом проверяет CI на `windows-latest` (вкладка Actions репозитория). Работа с Chrome и сами `.ps1`-скрипты вживую не проверялись. Если что-то не так, пришлите текст ошибки.

Нужен Windows 10 или 11 (x86_64). Все команды выполняются в **PowerShell**.

### Шаг 0. Подготовка (один раз)

**1. Установите инструменты.** Проще всего через `winget`:

```powershell
winget install Git.Git
winget install Rustlang.Rustup
winget install NASM.NASM
winget install Microsoft.VisualStudio.2022.BuildTools --override "--quiet --wait --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
```

Зачем каждый:

- Git — скачать проект.
- Rust — компилятор. Нужен toolchain MSVC, он ставится по умолчанию.
- NASM и Visual Studio Build Tools (компилятор C++) — для сборки криптобиблиотеки `aws-lc-rs`.

Без `winget` всё это можно поставить вручную с сайтов: [git-scm.com](https://git-scm.com), [rustup.rs](https://rustup.rs), [nasm.us](https://www.nasm.us) и Visual Studio Build Tools (компонент «Разработка классических приложений на C++»).

**2. Добавьте NASM в `PATH`.** Его установщик сам этого не делает:

```powershell
[Environment]::SetEnvironmentVariable('Path', [Environment]::GetEnvironmentVariable('Path','User') + ';C:\Program Files\NASM', 'User')
```

**3. Закройте и откройте PowerShell заново**, чтобы подхватились новые `PATH`. Проверьте:

```powershell
cargo --version
nasm -v
```

**4. Скачайте и соберите проект:**

```powershell
git clone https://github.com/OlegDurandin/quic.git
cd quic
cargo build --release
```

Первая сборка занимает несколько минут.

**5. Разрешите запуск скриптов.** По умолчанию PowerShell не запускает скрипты из файлов. Достаточно разрешить их для текущего пользователя:

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

Если не хотите менять настройку насовсем, выполняйте в каждом новом окне `Set-ExecutionPolicy -Scope Process Bypass`.

### Шаг 1. Запустить шлюз и мост (окно PowerShell 1)

```powershell
cd путь\к\quic
.\scripts\run-gateway-local.ps1
```

Скрипт:

- пересобирает проект;
- при первом запуске создаёт тестовые сертификаты в `certs\` и токен шлюза в `certs\gateway-token` (доступ к файлу ограничен вашим пользователем);
- запускает шлюз на UDP `127.0.0.1:4434` и мост на TCP `127.0.0.1:8444`.

Когда всё готово, скрипт печатает:

```
gateway: UDP 127.0.0.1:4434   bridge: TCP 127.0.0.1:8444
```

Окно не закрывайте: в нём идут логи. Если брандмауэр Windows спросит про доступ к сети, можно отказать: мост и шлюз слушают только `127.0.0.1`, а сетевой доступ к ним не нужен.

### Шаг 2. Открыть Chrome через мост (окно PowerShell 2)

```powershell
cd путь\к\quic
.\scripts\chrome.ps1 -Config config.gateway.toml https://chatgpt.com/ https://chat.qwen.ai/
```

Откроется **отдельное окно Chrome со своим профилем** `%USERPROFILE%\.quic-bridge-chrome-profile`. Обычный Chrome и его профиль не затрагиваются. Через мост идут только домены из [config.gateway.toml](config.gateway.toml), остальные сайты открываются напрямую. Войти в аккаунты нужно один раз, при первом запуске.

Chrome скрипт ищет в `Program Files` и `%LOCALAPPDATA%`. Если он установлен в другом месте, укажите путь:

```powershell
.\scripts\chrome.ps1 -Config config.gateway.toml -Chrome 'D:\Apps\Chrome\chrome.exe' https://chatgpt.com/
```

### Шаг 3. Убедиться, что трафик идёт через мост

В окне 1 на каждую вкладку появляются строки `tunnel closed`. Или посмотрите счётчики в третьем окне:

```powershell
curl.exe -s http://127.0.0.1:8444/__bridge/metrics | findstr "connect_tunnels quic_connections udp"
```

Значение `quic_bridge_connect_tunnels_total` растёт с каждым туннелем, а `quic_connections_opened_total` остаётся равным 1.

### Остановка

1. Закройте окно Chrome.
2. В окне 1 нажмите `Ctrl+C`: остановятся и мост, и шлюз.

### Если не работает

| Симптом | Что делать |
|---|---|
| `...cannot be loaded because running scripts is disabled` | Не разрешён запуск скриптов, см. шаг 0, пункт 5. |
| `link.exe not found` при сборке | Не установлены Visual Studio Build Tools с компонентом C++ (шаг 0, пункт 1). |
| Ошибка сборки `aws-lc-sys`, упоминается `nasm` | NASM не найден: проверьте `nasm -v` в **новом** окне PowerShell (шаг 0, пункт 2). Если в ошибке упоминается CMake, выполните `winget install Kitware.CMake`. |
| `ERR_PROXY_CONNECTION_FAILED` в Chrome | Мост не запущен или упал: посмотрите окно 1 и повторите шаг 1. |
| Chrome открылся без прокси | Окно с профилем `.quic-bridge-chrome-profile` уже было открыто. Закройте его и повторите шаг 2. |
| Порт занят при старте | Найдите процесс командой `Get-NetTCPConnection -LocalPort 8444; Get-NetUDPEndpoint -LocalPort 4434`, завершите его через `Stop-Process -Id <OwningProcess>` и повторите шаг 1. |
| В логе `tunnel refused … reason="bad-token"` | Мост и шлюз запущены с разными токенами. Запускайте их только через `run-gateway-local.ps1`. |
| Сайт показывает «доступ запрещён» или капчу | Это защита самого сайта. Пройдите проверку вручную или подождите. |

**Пути в конфиге.** В TOML обратный слэш внутри двойных кавычек начинает escape-последовательность, поэтому `cert = "C:\Users\me\bridge.pem"` даст ошибку разбора. Пишите пути с прямыми слэшами (`"C:/Users/me/bridge.pem"`) или в одинарных кавычках (`'C:\Users\me\bridge.pem'`). Встроенные конфиги используют относительные пути с `/`, они работают как есть.

Обход ошибок ENOMEM в шлюзе (см. «Защитное ПО на macOS») рассчитан на macOS: коды ошибок Windows он не распознаёт и на Windows просто не срабатывает.

## Быстрый старт (локально, без VPS)

```bash
# 1. Тестовый CA и сертификаты. В системное хранилище ничего не устанавливается.
./target/release/quic-bridge gen-certs --out certs --domain test.local

# 2. Тестовый HTTP/3 origin: только UDP, TCP-порта нет
./target/release/quic-bridge origin --listen 127.0.0.1:4433

# 3. Мост (в другом терминале)
./target/release/quic-bridge run --config config.toml
```

Запросы (в третьем терминале):

```bash
B=127.0.0.1:8443
# HTTP/1.1, мост как HTTP-прокси (absolute-form)
curl --http1.1 -x http://$B http://test.local/
# HTTP/2 без TLS (prior knowledge, h2c)
curl --http2-prior-knowledge -H 'Host: test.local' http://$B/
# Прямой TLS к мосту, ALPN http/1.1 и h2
curl --http1.1 --cacert certs/ca.pem --resolve test.local:8443:127.0.0.1 https://test.local:8443/
curl --http2   --cacert certs/ca.pem --resolve test.local:8443:127.0.0.1 https://test.local:8443/
# HTTPS через CONNECT: мост терминирует TLS внутри туннеля
curl --http2 --cacert certs/ca.pem -x http://$B https://test.local/
# POST / большие ответы
curl -x http://$B -X POST --data-binary @somefile http://test.local/echo
curl -x http://$B -o /dev/null "http://test.local/large?bytes=104857600"
```

Всё это сразу выполняет `scripts/demo.sh`: собирает проект, запускает origin и мост, прогоняет curl-примеры и показывает доказательства использования QUIC (сокеты процессов, метрики, диагностические логи).

Эндпоинты тестового origin: `/`, `/echo` (возвращает тело запроса потоком), `/large?bytes=N`, `/delay?ms=N`, `/headers` (полученные заголовки), `/status/NNN`.

### Google Chrome

```bash
./target/release/quic-bridge origin --listen 127.0.0.1:4433   # терминал 1 (для test.local)
./target/release/quic-bridge run --config config.toml          # терминал 2
./scripts/chrome.sh https://test.local/                        # терминал 3
```

`scripts/chrome.sh` запускает Chrome в **отдельном профиле** (`~/.quic-bridge-chrome-profile`):

- PAC-скрипт направляет в мост только домены из `[[route]]` в `config.toml`, остальной трафик идёт напрямую;
- сертификат моста считается доверенным только в этом профиле, по хешу открытого ключа (`--ignore-certificate-errors-spki-list`; Chrome принимает этот флаг только вместе с отдельным `--user-data-dir`). Системный Keychain и основной профиль Chrome не затрагиваются.

Чтобы открыть через мост реальный HTTP/3-сайт, добавьте его в `[[route]]` и **перевыпустите сертификат моста** с этим доменом (`gen-certs --domain test.local --domain example.org`), затем перезапустите мост и `chrome.sh`.

Проверено headless-запуском Chrome 158 на macOS: `https://test.local/` и `/headers` открываются по цепочке CONNECT → TLS (ALPN h2) → HTTP/3 → QUIC.

Другие браузеры: укажите HTTP-прокси `127.0.0.1:8443` и импортируйте `certs/ca.pem` только в отдельный профиль браузера (например, в собственное хранилище Firefox). Домены вне `[[route]]` получают `403`.

## Шлюз: сайты без HTTP/3 (ChatGPT, Qwen)

chatgpt.com и chat.qwen.ai HTTP/3 не поддерживают (проверено: у chatgpt.com Cloudflare обрывает QUIC-handshake, Qwen не отвечает по UDP), поэтому для них используется шлюз:

```
Chrome ──CONNECT──▶ мост 127.0.0.1:8444 ══ QUIC / HTTP/3 CONNECT ══▶ шлюз ──TCP──▶ chatgpt.com:443
```

- TLS браузера идёт от Chrome до сайта насквозь: мост и шлюз видят только зашифрованный поток. Сертификаты на сайты не нужны, флаг с плашкой в Chrome не нужен, работают WebSocket, вход в аккаунт и стриминг ответов.
- Все туннели мультиплексируются в одном QUIC-соединении мост → шлюз.
- Шлюз — не открытый прокси: обязателен токен (`QUIC_BRIDGE_GATEWAY_TOKEN`, сравнивается за постоянное время и не логируется), по умолчанию разрешён только порт 443, адреса loopback и частных сетей запрещены (`--allow-private` только для тестов), есть необязательный allow-list `--allow-host '*.chatgpt.com'`.

Локальный запуск (шлюз и мост на этом же компьютере):

```bash
./scripts/run-gateway-local.sh                                     # терминал 1: шлюз UDP :4434 + мост :8444
CONFIG=config.gateway.toml ./scripts/chrome.sh https://chatgpt.com/  # терминал 2
```

Скрипт сам создаёт токен в `certs/gateway-token` (права 0600). Домены задаются в [config.gateway.toml](config.gateway.toml) шаблонами `*.chatgpt.com`; шаблон покрывает и сам домен, и все поддомены.

> **Важно.** Пока шлюз запущен на том же компьютере, к сайтам по-прежнему уходит TCP из этого компьютера: локальный режим годится только для разработки и проверки цепочки. Чтобы через вашу сеть проходил только QUIC/UDP, шлюз нужно запустить на сервере вне вашей сети и указать его адрес:
>
> ```bash
> # на сервере (Linux): сертификат с именем/IP сервера, тот же токен
> QUIC_BRIDGE_GATEWAY_TOKEN=... quic-bridge gateway --listen 0.0.0.0:443 --cert gw.pem --key gw-key.pem
> ```
> ```toml
> # config.gateway.toml на вашем компьютере
> [outbound.gateway]
> addr = "203.0.113.10:443"
> server_name = "gw.example.org"
> ```

Проверено на этом Mac:

- headless Chrome 158: chat.qwen.ai загружается через цепочку полностью (около 1,7 МБ DOM);
- chatgpt.com в headless-режиме показывает проверку Cloudflare «Один момент…»: Cloudflare распознаёт headless Chrome;
- в обычном окне Chrome, запущенном через `chrome.sh`, chatgpt.com и chat.qwen.ai открываются (проверено вручную пользователем).

**Защитное ПО на macOS.** На машине с системными расширениями Kaspersky и ManageEngine `connect()` у шлюза при всплеске новых подключений получает `ENOMEM` («Cannot allocate memory»). То же воспроизводится из Python: из 15 одновременных подключений 3 сразу получают ENOMEM. Шлюз повторяет такие подключения с паузой (до ~5 с) и держит не больше 4 одновременных `connect()`. Это помогает частично: часть туннелей всё равно отклоняется (`connect-failed`), и Chrome открывает их заново. На сервере без таких фильтров проблемы нет; локально может помочь исключение `quic-bridge` в настройках защитного ПО (на корпоративном Mac это решает администратор).

### Публичные HTTP/3-сайты

```toml
[[route]]
domain = "cloudflare-quic.com"   # QUIC на cloudflare-quic.com:443, сертификат проверяется по webpki-roots
```

Проверено вручную: `cloudflare-quic.com` и `www.google.com` отвечают `200` через мост (ALPN h3, handshake около 165 мс).

## Конфигурация

Все параметры с комментариями — в [config.toml](config.toml). Главное:

- `listen.addr` — только loopback. Адрес не на loopback отклоняется без `allow_non_loopback = true`.
- `[[route]]` — allow-list доменов: `domain` (точное имя или шаблон `*.example.com`), необязательные `mode` (транспорт для маршрута), `connect_ports` (по умолчанию `[443]`), `upstream = "host:port"` (адрес для QUIC) и `server_name` (имя для проверки сертификата). Пустой список не принимается: открытого прокси нет.
- `outbound.mode` — транспорт по умолчанию: `direct_http3`, `http3_gateway` (нужна секция `[outbound.gateway]` с `addr`, `server_name`, `token_env`), `direct_tcp` (принимается только вместе с `allow_tcp = true`; в этой сборке не реализован, 501).
- `outbound.extra_ca` / `use_webpki_roots` — доверенные корни. Отключить проверку сертификатов нельзя.
- `connect_timeout_ms` (DNS + QUIC handshake), `response_timeout_ms` (ожидание заголовков ответа), `idle_timeout_ms`, `keep_alive_ms`.
- `limits.body_buffer_chunks` — сколько фрагментов тела буферизуется до включения backpressure.
- `limits.tunnel_idle_timeout_ms` (по умолчанию 30000) — CONNECT-туннель: после того как одна сторона закрыла передачу, вторая закрывается, если столько времени не передавала данных. Активная передача не обрывается.
- Если DNS вернул несколько адресов, QUIC-попытки запускаются с интервалом 250 мс или сразу после неудачи предыдущей; побеждает первый успешный handshake. Общий срок по-прежнему `connect_timeout_ms`.

## Диагностика

На каждый запрос пишется одна строка `quic_bridge::request`:

```
request finished conn=5 in_proto="HTTP/2" in_alpn="h2" out_proto="HTTP/3" transport="QUIC" out_alpn="h3"
  remote="127.0.0.1:4433" upstream_conn=1 reused=true connect_ms=0 method=GET host=test.local path=/large
  status=200 req_bytes=0 resp_bytes=10485760 duration_ms=178 error="-"
```

На каждое QUIC-соединение — `QUIC connection established` (адрес, ALPN, `handshake_ms`) и `QUIC connection closed` (байты UDP). На каждое входящее TLS-соединение — SNI, ALPN и время handshake.

Значения заголовков, cookies, query-строки и тела в логи не попадают: пишется только путь.

Метрики в формате Prometheus: `curl http://127.0.0.1:8443/__bridge/metrics`. Отдаются только plain-запросам с `Host: 127.0.0.1:<port>` или `localhost:<port>`. Там есть, в частности, `quic_bridge_udp_tx_bytes_total` и `udp_rx_bytes_total` (счётчики quinn по реально отправленным и полученным UDP-датаграммам) и `quic_connections_reused_total`.

Уровень логов: `RUST_LOG=debug ./target/release/quic-bridge run`.

Проверка на уровне пакетов: `sudo tcpdump -ni lo0 udp port 4433` (на Linux `-i lo`).

## Тесты

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

`tests/e2e.rs` поднимает в одном процессе настоящий HTTP/3 origin (quinn, UDP) и мост и проверяет его настоящими HTTP/1.1 и HTTP/2 клиентами hyper:

| Тест | Что проверяет |
|---|---|
| `http1_client_gets_response_from_h3_origin` | HTTP/1.1 → HTTP/3 |
| `http2_prior_knowledge_client_gets_response_from_h3_origin` | HTTP/2 (h2c) → HTTP/3 |
| `tls_alpn_http1_and_h2_direct` | TLS-терминация, ALPN `http/1.1` и `h2` |
| `connect_tunnel_with_h2_and_http1` | CONNECT + TLS внутри туннеля |
| `connect_to_non_allowlisted_host_is_refused` | 403, не открытый прокси |
| `headers_are_translated_and_hop_by_hop_removed` | `:authority`/URI, удаление hop-by-hop и `Connection`-номинированных заголовков |
| `post_put_delete_bodies_are_streamed_both_ways` | POST/PUT (5 МиБ, HTTP/1.1 и HTTP/2), DELETE |
| `large_response_is_streamed` | ответ 32 МиБ, H1 и H2 |
| `parallel_requests_do_not_block_and_share_one_quic_connection` | 36 параллельных запросов по 400 мс укладываются меньше чем в 1,6 с; одно QUIC-соединение, мультиплексирование |
| `traffic_really_goes_over_udp_quic` | счётчики UDP quinn > 1 МиБ, эндпоинт метрик |
| `untrusted_origin_certificate_is_rejected` | чужой CA → 502 `upstream-certificate` |
| `certificate_name_mismatch_is_rejected` | несовпадение имени → 502 `upstream-certificate` |
| `quic_unreachable_gives_diagnostic_and_no_tcp_fallback` | 502 `quic-connect-failed`; на тот же порт поставлен TCP-listener-ловушка, и он не получает ни одного соединения |
| `direct_tcp_mode_reports_not_implemented` | 501 для `direct_tcp` |
| `client_cancellation_does_not_break_the_bridge` | отмена клиентом доходит до origin как STOP_SENDING, соединение продолжает работать |
| `upstream_status_codes_are_preserved` | статусы 201/404/418/503 |
| `connect_port_is_used_as_the_quic_destination` | CONNECT на нестандартный порт без `upstream`: QUIC идёт на этот порт, а не на 443 |
| `udp_counters_do_not_drop_when_a_quic_connection_closes` | UDP-счётчики (байты и датаграммы) не уменьшаются, когда QUIC-соединение закрывается |

`tests/gateway.rs` — режим шлюза (туннель мост → QUIC → шлюз → TCP):

| Тест | Что проверяет |
|---|---|
| `tunnel_relays_bytes_over_quic_gateway` | 2 МиБ туда и обратно через эхо-сервер; UDP-счётчики |
| `https_is_end_to_end_and_tunnels_share_one_quic_connection` | 5 параллельных HTTPS-туннелей: TLS-handshake с самим сервером (его сертификат, а не сертификат моста); одно QUIC-соединение |
| `wrong_token_is_refused_by_gateway` | неверный токен → 502 `gateway-refused`, до сервера не доходит |
| `private_destinations_are_refused_by_default` | loopback запрещён без `--allow-private` |
| `disallowed_port_is_refused_by_bridge` | порт вне `connect_ports` → 403 |
| `unreachable_gateway_gives_diagnostic_without_tcp_fallback` | 502 `quic-connect-failed`, TCP к серверу не открывается |
| `plain_http_on_gateway_route_is_not_supported` | `http://` на маршруте шлюза → 501 |
| `active_upload_survives_after_server_finished_sending` | сервер закрыл свою сторону, клиент 2 с отправляет данные при тайм-ауте бездействия 300 мс: все данные доходят |
| `idle_half_closed_tunnel_is_closed` | та же ситуация, но клиент молчит: туннель закрывается примерно через тайм-аут бездействия |

Unit-тесты `outbound::quic`: первый адрес из DNS молчит, а подключение всё равно устанавливается со вторым; если отказывают все адреса, возвращается ошибка последней попытки.

## Структура

```
src/
  main.rs            CLI: run | origin | gateway | chrome-flags | gen-certs
  lib.rs
  config.rs          TOML-конфиг и валидация
  error.rs           BridgeError → HTTP-статус + x-bridge-error
  metrics.rs         счётчики, RequestTracker (диагностика на каждый запрос)
  certs.rs           генерация тестового CA и сертификатов (rcgen)
  chrome.rs          флаги Chrome: PAC и SPKI (`quic-bridge chrome-flags`)
  gateway.rs         HTTP/3 CONNECT-шлюз (`quic-bridge gateway`)
  origin.rs          тестовый HTTP/3 origin
  proxy/             Bridge, accept loop + определение протокола, CONNECT
  inbound/           TLS (SNI-allow-list, ALPN), HTTP-сервер hyper-util auto
  outbound/          QUIC-коннектор, пул, HTTP/3-клиент, туннели через шлюз
  bridge/            заголовки, преобразование запроса и ответа, типы тел
tests/e2e.rs, tests/gateway.rs
scripts/demo.sh, scripts/chrome.sh, scripts/run-gateway-local.sh
scripts/chrome.ps1, scripts/run-gateway-local.ps1   (Windows)
.github/workflows/ci.yml                            CI: Linux, macOS, Windows
```

Отличия от предложенной структуры:

- `inbound/http1.rs` и `http2.rs` объединены в `inbound/mod.rs`. `hyper_util::server::conn::auto` определяет протокол по преамбуле, и один путь кода обслуживает HTTP/1.1, h2 по ALPN и h2c.
- Добавлены `certs.rs`, `origin.rs` и `bridge/body.rs`.

## Ограничения и что дальше

- `direct_tcp` есть только как конфигурация и интерфейс: отвечает 501.
- Маршруты шлюза поддерживают только HTTPS (CONNECT); `http://` на них → 501.
- h3 0.0.8 добавляет к CONNECT псевдозаголовки `:scheme` и `:path`, чего RFC 9114 §4.4 не допускает. Наш шлюз их игнорирует, но со сторонними строгими HTTP/3-прокси совместимость не гарантирована.
- Шлюз на этом компьютере не меняет того, что уходит в сеть (там всё равно TCP); для этого нужен внешний сервер.
- Plain-HTTP запросы (`http://…`) всегда уходят upstream как `https://` по HTTP/3: другого HTTP/3 не бывает.
- Порт назначения: внутри CONNECT-туннеля — порт из CONNECT (если он не 443, он попадает и в `:authority`); для обычных запросов и прямого TLS к мосту — 443. `route.upstream` переопределяет адрес подключения целиком.
- CONNECT разрешён только на порт 443 разрешённых доменов. WebSocket и extended CONNECT (RFC 8441 / RFC 9220) не поддерживаются.
- Upstream-соединение на каждый маршрут одно (RFC 9114 §3.3). Лимит одновременных потоков задаёт сервер (`MAX_STREAMS`); сверх него запросы ждут.
- 0-RTT, миграция соединений, Alt-Svc discovery и HTTP/3 server push не реализованы.
