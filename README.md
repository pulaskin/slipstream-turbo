# Slipstream Turbo (Server v8.3 + Client v17.4)

Высокопроизводительный форк **QUIC-over-DNS (`slipstream-rust`)**, доработанный для работы в условиях жёстких операторских ограничений, низких лимитов QPS на системных DNS-резолверах и «белых списков» (whitelists) без прямого доступа к IP VPN-сервера.

Репозиторий объединяет **серверную часть (`slipstream-server`)**, **клиентскую часть (`slipstream-client`)**, пропатченное ядро **`picoquic`**, а также **кроссплатформенную C-FFI библиотеку-мост (`crates/vitrum-slipstream`)** с поддержкой **Adaptive `TC=1` → TCP/53 Big-Batch (~26 КБ)**, **Dual-Stack IPv4 + IPv6 Multi-NS**, **6-IP пул-агрегаторов (`TCP:1253` / `DoT:853` / `DoH:443` / `TCP:53` / `UDP`)** и автоматического подбора транспорта.

> **Хотите выжать 47–67 Мбит/с на мобильном LTE или встроить библиотеку в свой клиент?**
> Читайте подробное практическое руководство: **[`docs/PERFORMANCE.md`](docs/PERFORMANCE.md)** (Dual-Stack IPv6 Multi-NS, тюнинг Linux/Xray/WARP, балансировка портов `roundRobin`, настройка `hev-socks5-tunnel` и выживание в 50 МБ Jetsam на iOS).

---

## Реальные результаты (мобильный LTE, 100% через DNS)

| Профиль сети | Download | Upload | Пинг | Активный режим |
| :--- | :--- | :--- | :--- | :--- |
| Мобильный оператор A (LTE) | **66.9 Мбит/с** | 1.17 Мбит/с | 145 мс | Adaptive TCP/53 Big-Batch + IPv6 Multi-NS |
| Мобильный оператор B (LTE, высокий RTT) | **47.5 Мбит/с** | 0.64–0.70 Мбит/с | 155 мс | DoT:853 6-IP Pool + High-RTT Big-Batch RACK + IPv6 Multi-NS |
| Мобильный оператор C (LTE) | **27.2 Мбит/с** | 2.28 Мбит/с | 477 мс | Hybrid Big-Batch + Multi-NS |

---

## Что улучшено по сравнению с оригинальным `slipstream-rust`

### 1. Adaptive `TC=1` → TCP/53 Big-Batch + Dual-Stack IPv6 Multi-NS (`Server v8.3` + `Client v17.4`)
- **TCP/53 Big-Batch (префиксы `~` / `!`):** когда у сервера есть активный трафик скачивания, он отвечает на UDP-запрос коротким флагом `TC=1` (Truncated), а рекурсивный резолвер автоматически переспрашивает этот запрос по **TCP/53**, где сервер упаковывает за 1 транзакцию **до 20 полных QUIC-пакетов (~26 КБ)** в один DNS TXT-ответ. Это снимает потолок UDP QPS и разгоняет download в **5–10 раз** (до **67 Мбит/с** на LTE).
- **Low-rate Upload Detection (`Server v8.3`):** сервер отслеживает входящий аплоад (`>= 1024 Б / 250 мс`) и не выставляет ложный `TC=1` во время медленных мобильных аплоадов — upload остаётся стабильным без лишних TCP-повторов.
- **High-RTT Mobile LTE Big-Batch RACK (`vendor/picoquic/picoquic/loss_recovery.c`):** в режиме `slipstream_tcp_batch_mode` расширено окно RACK (`delta_seq >= 160`, `rack_delay` 350–900 мс, `base_retx >= 750 мс`), что полностью устраняет ложные ретрансмит-штормы при кросс-IP джиттере 240–360 мс на LTE (подняло скорость на проблемных сетях с `3.9` до `47.5 Мбит/с`).
- **Dual-Stack IPv4 + IPv6 Multi-NS:** клиент (`vitrum-slipstream`) за 1 RTT проверяет компаньон-домен (`secondaryDomain`, например `t2.example.com` с AAAA-only NS) и делит Big-Batch сессии 50/50 между IPv4 и IPv6 авторитативными NS — **×1.6–2 к download**.

### 2. Протокол, кодирование и защита от дублей (`crates/slipstream-dns` + `slipstream-server`)
- **`COBS-255` (8-битный бинарный QNAME, префиксы `_` / `~`):** кодирует произвольные байты в DNS-метки с накладными расходами ровно **+1 байт** (без лишних точек `.`). Для 10-символьного домена (`t.exmpl.io`) в один запрос помещается **237 байт** полезного QUIC-пакета (против `149 Б` в `Base32` и `178 Б` в `Base64-CI`) — **+59% к upload**.
- **`Base64-CI` (префиксы `8` / `1` / `!`):** 6-битное регистронезависимое кодирование (`178 Б` на 10-символьном домене) для резолверов без 8-битной прозрачности.
- **Multi-Packet UDP Batching (`"SB"` + `EDNS 4096`):** если TCP/53 недоступен, но резолвер пропускает `EDNS=4096`, сервер упаковывает до **3 QUIC-пакетов (~3 920 Б)** в один UDP-ответ. Для резолверов с `EDNS <= 1232` ответы строго `<= 1224 Б` (без IP-фрагментации).
- **`DedupCache` (`Server v8.2+`):** 128-битный дедупликатор входящих DNS-запросов (TTL 2с, до 2048 записей / 4 МБ) устраняет зависания хендшейка (`0xc`) на сыром UDP при параллельных ретраях операторских форвардеров.
- **Стартовые 1-RTT пробы:** `9probe`, `9c64`, `9r8`, `9big3850`, `9tcp24000`. Полная обратная совместимость с классическим `Base32`.
- **RFC 2308 `SOA TTL=0`:** пустые ответы и `NXDOMAIN` возвращаются с `SOA minimum=0`, предотвращая негативное кеширование рекурсивными резолверами.

### 3. Гибридные 6-IP пул-агрегаторы и оптимизация под iOS 50 МБ (`crates/vitrum-slipstream`)
- **Многоуровневый автовыбор транспорта:** `System DNS Turbo` → `TCP:1253` / `DoT:853` → `DoH:443` → `TCP:53` → `UDP:53/:1253` сразу по всем 6 IP-адресам пула с 2 слотами/IP и фоновым `Pre-Warm` (ротация до лимитов резолвера за `0 мс`).
- **Оптимизация памяти для iOS NetworkExtension (50 МБ Jetsam):**
  - Исправлен double-free в upstream `picoquic` (`frames.c`).
  - Size-classed `mmap` slab allocator на Apple (`quicctx.c`) с мгновенным возвратом освободившихся 64 КБ слабов через `munmap()`.
  - Автосброс дополнительных слотов моста после 10с простоя и нулевое потребление CPU в Standby (`standbyIdleSecs`).
  - Итоговый пик памяти `libvitrum_slipstream` на iOS: **`13–18 МБ`**.

---

## Быстрая схема работы

```text
[Клиент: Xray (roundRobin по всем ports) / hev-socks5-tunnel]
          │ (TCP -> 127.0.0.1:<port_0..N>, plain VLESS без TLS)
          ▼
[vitrum-slipstream / slipstream-client]
   ├─ Быстрый системный DNS ──► UDP:53 (Turbo)
   └─ Ограниченный DNS ──────► 6-IP DoT:853 / TCP:1253 / DoH:443 + COBS-255 + Big-Batch
          │                                       │
          ▼ (t.example.com -> A IPv4)             ▼ (t2.example.com -> AAAA IPv6, опционально)
[slipstream-server IPv4 :53/udp+tcp]     [slipstream-server IPv6 :53/udp+tcp]
          └───────────────┬───────────────────────┘
                          ▼
         [127.0.0.1:10806: Xray VLESS plain] ──► direct / WARP ──► Интернет
```

---

## Шаг 1. Настройка DNS-записей

У вашего домена (например, `example.com`) создайте записи у регистратора или в Cloudflare (**проксирование / оранжевое облако должно быть ВЫКЛЮЧЕНО**):

| Тип | Имя | Значение | TTL |
| :--- | :--- | :--- | :--- |
| `A` | `ns1.example.com` | `YOUR_SERVER_IPV4` | Auto / 300 |
| `NS` | `t.example.com` | `ns1.example.com` | Auto / 300 |
| `AAAA` *(рекомендуется для ×2 скорости)* | `ns2.example.com` | `YOUR_SERVER_IPV6` | Auto / 300 |
| `NS` *(рекомендуется для ×2 скорости)* | `t2.example.com` | `ns2.example.com` | Auto / 300 |

Проверка делегирования:
```bash
dig +short NS t.example.com
dig +short A ns1.example.com
dig +short NS t2.example.com
dig +short AAAA ns2.example.com
```

---

## Шаг 2. Сборка и запуск серверной части (Linux)

### Вариант А: Сборка бинарника в Docker (рекомендуется)
```bash
git clone https://github.com/pulaskin/slipstream-turbo.git
cd slipstream-turbo
./deploy/build-server-docker.sh
# Готовый бинарник: dist/slipstream-server-linux-amd64
```

### Вариант Б: Сборка напрямую на сервере (Ubuntu / Debian)
Требуется Rust `1.88+`, `cmake`, `pkg-config`, `libssl-dev`, `build-essential`:
```bash
sudo apt update && sudo apt install -y cmake pkg-config libssl-dev git build-essential
cargo build --release -p slipstream-server
sudo mkdir -p /opt/dnstunnel
sudo cp target/release/slipstream-server /opt/dnstunnel/slipstream-server
```

### Генерация ключей, фаервол и запуск systemd

1. Создайте компактный ECDSA P-256 сертификат для QUIC и `reset.seed`:
```bash
sudo mkdir -p /opt/dnstunnel
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -keyout /opt/dnstunnel/slip.key -out /opt/dnstunnel/slip.crt \
  -days 3650 -nodes -subj "/CN=t.example.com"
head -c 32 /dev/urandom > /opt/dnstunnel/reset.seed
chmod 600 /opt/dnstunnel/slip.key /opt/dnstunnel/reset.seed
```

2. Освободите порт `53` (если занят `systemd-resolved`, задайте `DNSStubListener=no` в `/etc/systemd/resolved.conf`) и откройте **UDP и TCP порт 53** (TCP/53 обязателен для Big-Batch!):
```bash
sudo ufw allow 53/udp
sudo ufw allow 53/tcp
```

3. Примените `sysctl`, `NOTRACK` (IPv4 + IPv6) и запустите сервисы:
```bash
sudo cp deploy/99-dnstunnel.conf /etc/sysctl.d/99-dnstunnel.conf
sudo sysctl --system

sudo cp deploy/slipstream-server.service /etc/systemd/system/slipstream-server.service
# Замените t.example.com на ваш домен:
sudo nano /etc/systemd/system/slipstream-server.service

sudo mkdir -p /etc/systemd/system/slipstream-server.service.d
sudo cp deploy/notrack.conf /etc/systemd/system/slipstream-server.service.d/notrack.conf

# Опционально (рекомендуется): второй IPv6 Multi-NS инстанс для удвоения скорости
sudo cp deploy/slipstream-server-ipv6.service /etc/systemd/system/slipstream-server-ipv6.service
# Замените YOUR_SERVER_IPV6 и t2.example.com:
sudo nano /etc/systemd/system/slipstream-server-ipv6.service

sudo systemctl daemon-reload
sudo systemctl enable --now slipstream-server
# Если настроили IPv6 Multi-NS:
sudo systemctl enable --now slipstream-server-ipv6
```

### Настройка прокси за сервером (`127.0.0.1:10806`)
Пример конфига `Xray` (VLESS без шифрования на localhost + маршрутизация заблокированного трафика через WARP) лежит в [`deploy/xray-config.example.json`](deploy/xray-config.example.json). Подробности выбора параметров — в [`docs/PERFORMANCE.md`](docs/PERFORMANCE.md).

---

## Шаг 3. Сборка и встраивание клиентской части

### Вариант 1: C-FFI библиотека с 6-IP DoT/DoH/TCP агрегаторами (`crates/vitrum-slipstream`, рекомендуется)
Оптимальна для встраивания в iOS, macOS, Android и десктопные VPN-приложения:
```bash
cargo build --release -p vitrum-slipstream
```
Заголовочный файл и modulemap:
- [`crates/vitrum-slipstream/include/vitrum_slipstream.h`](crates/vitrum-slipstream/include/vitrum_slipstream.h)
- [`crates/vitrum-slipstream/include/module.modulemap`](crates/vitrum-slipstream/include/module.modulemap)

Подробная инструкция по интеграции (JSON-конфиг, `roundRobin` балансировка портов в Xray, параметры `hev-socks5-tunnel`, iOS 50 МБ Jetsam) — в **[`docs/PERFORMANCE.md`](docs/PERFORMANCE.md)**.

### Вариант 2: CLI-клиент (`slipstream-client`) для Linux / macOS / Windows
```bash
cargo build --release -p slipstream-client
./target/release/slipstream-client \
  --domain t.example.com \
  --resolver YOUR_RESOLVER_IP:53 \
  --tcp-listen-port 7000 \
  --congestion-control dcubic
```
Поверх `127.0.0.1:7000` подключается ваш клиент Xray / sing-box (VLESS plain, `"security": "none"`).

---

## Шаг 4. Быстрая проверка и диагностика

1. **Проверка живых проб сервера:**
   - `9probe.<nonce>.t.example.com` (`TXT`) → 900 Б (`SLIPOK9:...`).
   - `9r8.<raw_bytes>.<nonce>.t.example.com` (`TXT`) → проверка 8-битной прозрачности (`SLIP8OK:...`).
   - `9big3850.<nonce>.t.example.com` (`TXT`, `EDNS=4096`) → 3 850 Б (`SLIPBIG:...`).
   - `9tcp24000.<nonce>.t.example.com` (`TXT`) → `TC=1` по UDP и 24 000 Б по TCP/53 (`SLIPTCP:...`).
2. **Логи сервера:** `journalctl -u slipstream-server -f`
3. **Проверка `NOTRACK`:** `sudo iptables -t raw -L -n -v | grep 53` и `sudo ip6tables -t raw -L -n -v | grep 53`

---

## Благодарности и лицензия

Основано на [`Mygod/slipstream-rust`](https://github.com/Mygod/slipstream-rust) и [`picoquic`](https://github.com/private-octopus/picoquic). Оригинальная документация сохранена в [`README.upstream.md`](README.upstream.md), изменения в `vendor/picoquic` задокументированы в [`docs/picoquic-changes.md`](docs/picoquic-changes.md).
Лицензия: [`LICENSE`](LICENSE) (Apache-2.0).
