# Slipstream Turbo (Server v5 + Client v15)

Высокопроизводительный форк **QUIC-over-DNS (`slipstream-rust`)**, доработанный для работы в условиях жёстких операторских ограничений, низкого лимита QPS на системных DNS-резолверах и «белых списков» (whitelists) без прямого доступа к IP VPN-сервера.

Репозиторий объединяет **серверную часть (`slipstream-server`)**, **клиентскую часть (`slipstream-client`)**, пропатченное ядро **`picoquic`**, а также **C-FFI библиотеку-мост (`crates/vitrum-slipstream`)** с поддержкой **DoT (`:853`) + DoH (`:443`) 6-IP пул-агрегаторов** и автоматического подбора транспорта.

---

## Что улучшено по сравнению с оригинальным `slipstream-rust`

### 1. Протокол и кодирование (`crates/slipstream-dns`)
- **`COBS-255` (8-битный бинарный QNAME, префикс `_`):** кодирует произвольные байты в DNS-метки с накладными расходами ровно **+1 байт** (без единой лишней точки `.`). Для 10-символьного домена вроде `t.test.org` в один DNS-запрос помещается **237 байт** полезного QUIC-пакета (против `149 Б` в `Base32` и `178 Б` в `Base64-CI`) — **+59% к upload** на тех же QPS.
- **`Base64-CI` (префикс `8` / `1`):** 6-битное регистронезависимое кодирование (`178 Б` на 10-символьном домене) для резолверов, которые не пропускают не-ASCII байты.
- **Автоматические пробы за 1 RTT на старте:**
  - `9probe` — проверка базовой пропускной способности и поддержки длинных TXT-ответов.
  - `9c64` — проверка 6-битного `Base64-CI` алфавита.
  - `9r8` — проверка полной 8-битной прозрачности `0x00..=0xFF` для включения `COBS-255`.
  - `9big3850` — проверка пропуска увеличенных UDP-ответов при `EDNS = 4096`.
- **Обратная совместимость:** сервер одновременно принимает `COBS-255` (`_`), `Base64-CI` (`8`/`1`) и классический `Base32` (`0` или без префикса).

### 2. Multi-Packet QUIC Batching (`"SB"` + `EDNS 4096`)
- Когда резолвер/клиент передаёт `EDNS UDPsize >= 3950`, сервер (`crates/slipstream-server/src/server.rs`) упаковывает до **3 полных QUIC-пакетов (`3 × 1180 Б`)** в один DNS TXT-ответ (`"SB" + count + [len + pkt]*`) общим размером до **3 920 Б UDP** без `TC=1` и без дополнительного RTT.
- Клиент распаковывает батч (`unpack_batch_ranges`) и скармливает каждый QUIC-пакет в `picoquic` — это даёт **×3+ к скорости download** при тех же QPS.
- Для резолверов с `EDNS <= 1232` сервер автоматически ограничивает ответ до `<= 1224 Б` (без IP-фрагментации).

### 3. Пул-агрегаторы Яндекс DoT (`:853`) + DoH (`:443`) с Pre-Warm (`crates/vitrum-slipstream`)
Если системный DNS оператора жёстко режет QPS (например, до 100 QPS) или не отвечает:
- **6-IP Pooled Aggregators (`dot_bridge.rs` + `doh_bridge.rs`):** 8 параллельных QUIC-сессий чередуются между пулом **DoT `:853`** и пулом **DoH `:443`** сразу по всем 6 IP Яндекса (`77.88.8.8`, `77.88.8.1`, `77.88.8.88`, `77.88.8.2`, `77.88.8.7`, `77.88.8.3`). Даже 1–4 TCP-потока клиента утилизируют пропускную способность всех 6 IP одновременно.
- **Фоновый `Pre-Warm` и ротация сокетов:** обходит лимиты на количество запросов на одно TLS/H2-соединение без пауз на повторный handshake (`0 мс` переключение) и с нулевой активностью в простое (Standby CPU `< 0.15%`).
- **Режим `Turbo` для быстрых системных DNS:** если стартовый burst-тест системного DNS проходит без троттлинга, клиент остаётся напрямую на системных резолверах (без мостов DoT/DoH).

### 4. Исправления ядра `picoquic` (`vendor/picoquic`) и сервера
- **Исправлен баг заморозки `smoothed_rtt` (`timing.c`):** устранён сбой расчёта RTT на первом хендшейке (`UINT64_MAX` и знак таймера), из-за которого завышенный RTT держался всю жизнь сессии и зажимал `pacing_rate`.
- **RACK-защита от reordering (`loss_recovery.c`):** при распараллеливании запросов по 6 IP пакеты приходят с разбросом 5–20 мс; исправление предотвращает ложное срабатывание потерь и сброс `cwin`.
- **Настройка `dcubic` и flow control:** увеличены окна для высокого мобильного RTT (`250–300 мс`) — `cwin` для DoT/DoH до `64 КБ / 40 КБ`, QUIC receive window `4 МБ / 1 МБ` (`0 flow_blocked`), а серверный `slipstream_server_cc` работает без искусственного ограничения pacing.
- **RFC 2308 `SOA TTL=0`:** пустые ответы и `NXDOMAIN` возвращаются с `SOA minimum=0` и `TTL=0`, чтобы промежуточные рекурсивные резолверы не кэшировали отрицательные ответы и не устраивали retry-шторм.

---

## Быстрая схема работы

```text
[Клиент: Xray / SOCKS5]
         │ (TCP -> 127.0.0.1:7000)
         ▼
[slipstream-client / vitrum-slipstream]
   ├─ Быстрый системный DNS ──► UDP:53 (Turbo, до 30+ Мбит/с)
   └─ Ограниченный DNS ──────► 6-IP DoT (:853) + DoH (:443) + COBS-255 + Batch-3850
         │
         ▼
[Авторитативный NS: ваш сервер :53/udp]
         │ (slipstream-server + NOTRACK)
         ▼
[127.0.0.1:10806: Xray VLESS / SOCKS5 сервер] ──► Интернет
```

---

## Шаг 1. Настройка DNS-записей

У вашего домена (например, `example.com`) создайте две записи у регистратора или в Cloudflare (**проксирование Cloudflare / оранжевое облако должно быть ВЫКЛЮЧЕНО**):

| Тип | Имя | Значение | TTL |
| :--- | :--- | :--- | :--- |
| `A` | `ns1.example.com` | `YOUR_SERVER_IP` | Auto / 300 |
| `NS` | `t.example.com` | `ns1.example.com` | Auto / 300 |

> **Совет по задержке и потерям:** чем ближе сервер авторитативного NS к резолверам (например, в РФ/СНГ для пользователей в РФ или в Европе для европейских), тем меньше потерь и повторных запросов на промежуточных узлах.
> **Длина домена:** чем короче зона (например, `t.example.com` или `d.ex.io`), тем больше байт полезной нагрузки помещается в один QNAME.

Проверка делегирования с любого компьютера:
```bash
dig +short NS t.example.com
# Должно вернуть: ns1.example.com.
dig +short A ns1.example.com
# Должно вернуть: YOUR_SERVER_IP
```

---

## Шаг 2. Сборка и запуск серверной части (Linux)

### Вариант А: Сборка бинарника в Docker (рекомендуется)
На сервере или локальной Linux-машине (требуется только Docker):

```bash
git clone https://github.com/pulaskin/slipstream-turbo.git
cd slipstream-turbo
./deploy/build-server-docker.sh
```
Готовый бинарник появится в `dist/slipstream-server-linux-amd64`.

### Вариант Б: Сборка напрямую на сервере (Ubuntu / Debian)
Требуется Rust `1.88+`, `cmake`, `pkg-config`, `libssl-dev`, `build-essential`:

```bash
sudo apt update && sudo apt install -y cmake pkg-config libssl-dev git build-essential
cargo build --release -p slipstream-server
sudo mkdir -p /opt/dnstunnel
sudo cp target/release/slipstream-server /opt/dnstunnel/slipstream-server
```

### Генерация ключей и настройка ОС

1. Скопируйте бинарник в `/opt/dnstunnel/slipstream-server` и создайте TLS-сертификат для QUIC + `reset.seed`:
```bash
sudo mkdir -p /opt/dnstunnel
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -keyout /opt/dnstunnel/slip.key -out /opt/dnstunnel/slip.crt \
  -days 3650 -nodes -subj "/CN=t.example.com"
head -c 32 /dev/urandom > /opt/dnstunnel/reset.seed
chmod 600 /opt/dnstunnel/slip.key /opt/dnstunnel/reset.seed
```

2. Освободите порт `53/udp`, если его занимает `systemd-resolved` (`DNSStubListener=no` в `/etc/systemd/resolved.conf`), и откройте порт в фаерволе:
```bash
sudo ufw allow 53/udp
```

3. Примените сетевой тюнинг (`sysctl`) и `NOTRACK` (обязательно для высоких QPS, чтобы не переполнялась таблица `nf_conntrack`):
```bash
sudo cp deploy/99-dnstunnel.conf /etc/sysctl.d/99-dnstunnel.conf
sudo sysctl --system

sudo cp deploy/slipstream-server.service /etc/systemd/system/slipstream-server.service
# Отредактируйте --domain t.example.com на ваш домен!
sudo nano /etc/systemd/system/slipstream-server.service

sudo mkdir -p /etc/systemd/system/slipstream-server.service.d
sudo cp deploy/notrack.conf /etc/systemd/system/slipstream-server.service.d/notrack.conf

sudo systemctl daemon-reload
sudo systemctl enable --now slipstream-server
sudo systemctl status slipstream-server
```

### Настройка прокси за сервером (`127.0.0.1:10806`)
`slipstream-server` пробрасывает TCP-соединения на `--target-address 127.0.0.1:10806`. Туда можно поставить `Xray` (VLESS без шифрования на localhost, так как туннель уже защищён TLS 1.3 внутри QUIC) или любой SOCKS5-сервер.

Пример конфига `Xray` лежит в [`deploy/xray-config.example.json`](deploy/xray-config.example.json):
- `noKernelTun: true` и `keepAlive: 25` — обязательно, если за сервером используется WireGuard/WARP (kernel TUN конфликтует с некоторыми сырыми IP-соединениями).
- `sniffing.routeOnly: true` — чтобы домены не перезаписывали IP назначения при маршрутизации.
- Инвертированная маршрутизация: локальный трафик `direct`, `udp:443` (QUIC поверх туннеля) в `block`, остальной зарубежный трафик в `warp` или внешний VLESS.

---

## Шаг 3. Сборка и запуск клиентской части

### Вариант 1: CLI-клиент (`slipstream-client`) для Linux / macOS
Собирает стандартный локальный TCP-прокси (слушает, например, `127.0.0.1:7000` и пробрасывает трафик к `target-address` на сервере через DNS):

```bash
cargo build --release -p slipstream-client
./target/release/slipstream-client \
  --domain t.example.com \
  --resolver YOUR_RESOLVER_IP:53 \
  --tcp-listen-port 7000 \
  --congestion-control dcubic
```
> Поверх `127.0.0.1:7000` подключается ваш клиент Xray / sing-box / v2ray с сервером `127.0.0.1:7000` (VLESS plain с тем же UUID, что на сервере).

### Вариант 2: C-FFI библиотека с DoT/DoH агрегаторами (`crates/vitrum-slipstream`)
Именно этот модуль даёт максимальную скорость на мобильных сетях с лимитами QPS, объединяя:
- автотест системного DNS (`Turbo` при быстром резолвере),
- **6-IP пулы Яндекс DoT (`:853`) + DoH (`:443`)** с фоновым `Pre-Warm`,
- автоматическое включение **`COBS-255`** и **`Batch-3850`**.

Сборка статической библиотеки на macOS/iOS:
```bash
cargo build --release -p vitrum-slipstream
# Заголовочный файл и modulemap лежат в:
# crates/vitrum-slipstream/include/vitrum_slipstream.h
# crates/vitrum-slipstream/include/module.modulemap
```
Конфигурация передаётся в `vitrum_slipstream_start(json_config)` — см. формат JSON в [`crates/vitrum-slipstream/include/vitrum_slipstream.h`](crates/vitrum-slipstream/include/vitrum_slipstream.h).

---

## Шаг 4. Проверка работы и диагностика

1. **Проверка живых проб сервера с любой машины:**
   - `9probe.<nonce>.t.example.com` (`TXT`) → должен вернуть 900 байт (`SLIPOK9:...`).
   - `9r8.<raw_bytes>.<nonce>.t.example.com` (`TXT`) → проверка 8-битной прозрачности (`SLIP8OK:...`).
   - `9big3850.<nonce>.t.example.com` (`TXT`, `EDNS=4096`) → должен вернуть 3 850 байт (`SLIPBIG:...`).

2. **Логи сервера:**
   ```bash
   journalctl -u slipstream-server -f
   ```
   Если в логах появляется `flow_blocked=true` — увеличьте приёмные окна QUIC на стороне клиента (`initial_max_data` / `initial_max_stream_data`).

3. **Переполнение `conntrack`:**
   Убедитесь, что `deploy/notrack.conf` применён:
   ```bash
   sudo iptables -t raw -L -n -v | grep 53
   ```

---

## Благодарности и лицензия

Основано на [`Mygod/slipstream-rust`](https://github.com/Mygod/slipstream-rust) и [`picoquic`](https://github.com/private-octopus/picoquic). Оригинальная документация сохранена в [`README.upstream.md`](README.upstream.md).
Лицензия: [`LICENSE`](LICENSE) (Apache-2.0).
