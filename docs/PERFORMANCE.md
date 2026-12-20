# Руководство по достижению максимальной скорости (Server v8.3 + Client v17.4)

Это практическое руководство для тех, кто разворачивает свой сервер **`slipstream-server`** и/или встраивает клиентскую библиотеку **`vitrum-slipstream`** (`slipstream-client`) в собственные VPN-клиенты (iOS, macOS, Android, Linux, Windows).

При соблюдении всех рекомендаций ниже на реальных мобильных сетях LTE (с жёсткими ограничениями QPS и whitelists) система показывает:
- **Download:** `27–67 Мбит/с` (в зависимости от оператора и радиоканала)
- **Upload:** `0.6–5.4 Мбит/с` (часто упирается уже в физический/операторский аплоад DNS)
- **Память клиента на iOS:** `13–18 МБ` пикового RSS (безопасно в пределах 50 МБ Jetsam NetworkExtension)
- **CPU в простое (Standby):** `~0%`

---

## Часть 1. Серверная сторона: как выжать максимум

### 1. Обязательно откройте **TCP/53** вместе с **UDP/53**

Главная фича `Server v8.3` — **Adaptive `TC=1` → TCP/53 Big-Batch**.
Когда клиент поддерживает режим Big-Batch (`~` / `!`), сервер при активном скачивании отвечает коротким UDP-ответом с флагом `TC=1` (Truncated), после чего рекурсивный резолвер (например, DoT/DoH пулы) автоматически переспрашивает этот запрос по **TCP/53**, где сервер отдаёт за 1 запрос **до 19 QUIC-пакетов (~24.5 КБ)** вместо 1–3 пакетов по UDP!

- Если порт **TCP/53 закрыт** в фаерволе, `Big-Batch` не пройдёт пробу `9tcp24000`, и скорость скачивания упадёт в **5–10 раз** (до ~3–6 Мбит/с).
- Проверьте фаервол и `systemd-resolved`:
```bash
sudo ufw allow 53/udp
sudo ufw allow 53/tcp
```
- Убедитесь, что `systemd-resolved` не занимает `:53` (`DNSStubListener=no` в `/etc/systemd/resolved.conf`).

### 2. Dual-Stack IPv4 + IPv6 Multi-NS (**×1.6–2 к download**)

Рекурсивные резолверы (в том числе крупные публичные пулы) часто применяют лимиты на число параллельных TCP/53-соединений или полосу **на один IP авторитативного NS**.

Если у вашего сервера есть публичные **IPv4 и IPv6** (или два разных IP), поднимите **две зоны и два инстанса `slipstream-server`**:

| Тип | Имя | Значение | Назначение |
| :--- | :--- | :--- | :--- |
| `A` | `ns1.example.com` | `YOUR_SERVER_IPV4` | Основной IPv4 NS |
| `NS` | `t.example.com` | `ns1.example.com` | Основная зона (`domain`) |
| `AAAA` | `ns2.example.com` | `YOUR_SERVER_IPV6` | Второй IPv6 NS |
| `NS` | `t2.example.com` | `ns2.example.com` | Компаньон-зона (`secondaryDomain`) |

> **Важно:**
> 1. У `ns1` должна быть **только** `A`-запись, а у `ns2` — **только** `AAAA`-запись. Так вы гарантируете, что трафик `t.example.com` всегда пойдёт по IPv4, а `t2.example.com` — по IPv6, создавая два полностью независимых TCP/53-пайпа от резолвера до вашего сервера.
> 2. В `deploy/slipstream-server-ipv6.service` указывайте **конкретный IPv6-адрес сервера** (`--dns-listen-host YOUR_SERVER_IPV6`), а не `::`, иначе dual-stack сокет `::` займёт и IPv4 и не даст запуститься первому сервису на `0.0.0.0:53`.
> 3. Оба сервиса используют **один и тот же** `--cert`, `--key`, `--reset-seed` и `--target-address 127.0.0.1:10806` — никаких дополнительных Xray-инстансов не требуется!
> 4. **Автоподхват на клиенте:** `vitrum-slipstream` автоматически пробует компаньон-домен (если задан `secondaryDomain` в JSON, либо авто-вывод `t.<base>` → `t2.<base>`) за 1 RTT на старте. Если IPv6 NS отвечает на `9probe` + `9tcp24000`, клиент автоматически делит Big-Batch сессии 50/50 между IPv4 и IPv6 NS.

Проверка делегирования обеих зон:
```bash
dig +short NS t.example.com      # ns1.example.com.
dig +short A ns1.example.com     # YOUR_SERVER_IPV4
dig +short NS t2.example.com     # ns2.example.com.
dig +short AAAA ns2.example.com  # YOUR_SERVER_IPV6
```

### 3. Длина домена и география сервера

- **Чем короче домен, тем выше upload:** длина DNS QNAME ограничена 253 байтами.
  - На 10-символьном домене (`t.exmpl.io`) в один запрос `COBS-255` влезает **237 Б** полезного QUIC-пакета (`Base64-CI`: 178 Б, `Base32`: 149 Б).
  - На 25-символьном домене (`tunnel.my-domain.example`) — уже заметно меньше (~222 Б).
  - Выбирайте короткое имя зоны (`t.домен` и `t2.домен`).
- **Минимальный RTT до резолверов:** ставьте авторитативный сервер географически ближе к резолверам пользователей (например, в том же регионе/стране, где сидят резолверы, а трафик к заблокированным ресурсам уже уводите с сервера через WARP или внешний прокси). Чем ниже RTT между резолвером и вашим NS, тем выше пропускная способность TCP/53 Big-Batch и тем меньше ретрансмитов на LTE.

### 4. Сетевой тюнинг Linux, `NOTRACK` и сертификаты

1. **`sysctl` (`deploy/99-dnstunnel.conf`):**
   ```ini
   net.core.rmem_max = 16777216
   net.core.wmem_max = 16777216
   net.core.rmem_default = 4194304
   net.core.wmem_default = 4194304
   net.core.netdev_max_backlog = 16384
   net.core.default_qdisc = fq
   net.ipv4.tcp_congestion_control = bbr
   ```
   При высоких QPS маленькие дефолтные UDP-буферы ядра (`212 КБ`) мгновенно переполняются и вызывают `RcvbufErrors` (тихие дропы пакетов ещё до приложения).

2. **`iptables` + `ip6tables` `NOTRACK` (`deploy/notrack.conf`):**
   Каждый UDP/53-запрос в DNS-туннеле создаёт запись в `nf_conntrack`. При 1000–5000 QPS таблица conntrack забивается за секунды и ядро начинает сбрасывать пакеты. Drop-in `deploy/notrack.conf` полностью отключает conntrack для `udp/53` на IPv4 и IPv6.

3. **Лимиты и стабильный рестарт:**
   - `LimitNOFILE=65536` в systemd unit (важно при большом числе TCP/53 соединений и целевых потоков к Xray).
   - Обязательно передавайте `--reset-seed /opt/dnstunnel/reset.seed` (32 случайных байта): при перезапуске сервера клиенты мгновенно получат QUIC Stateless Reset и переподключатся за 250 мс вместо того, чтобы висеть до idle-таймаута.
   - Используйте **ECDSA P-256** (`prime256v1`) для сертификата `slip.crt` — он компактнее RSA-2048/4096, поэтому QUIC ServerHello помещается в меньшее число DNS-пакетов (ускоряет хендшейк в 2 раза!).

### 5. Переменные окружения сервера (`v8.3`)

Сервер работает оптимально «из коробки», но параметры Big-Batch можно при необходимости подстроить через env-переменные в systemd unit:

| Переменная | Дефолт (`v8.3`) | Назначение |
| :--- | :--- | :--- |
| `SLIPSTREAM_TC_ENABLE` | `1` (`true`) | Включает Adaptive `TC=1` → TCP/53 Big-Batch. `0` откатывает только на UDP-батчи. |
| `SLIPSTREAM_MAX_TCP_PKTS` | `20` (1..40) | Максимум QUIC-пакетов в одном TCP/53 ответе. `~19–20` (~24–26 КБ) — оптимум под буферы рекурсивных резолверов без head-of-line блокировки. |
| `SLIPSTREAM_TCP_BUDGET` | `26000` (2000..60000) | Бюджет байтов на один TCP/53 TXT-ответ. |
| `SLIPSTREAM_MAX_TC_INFLIGHT` | `0` (без жёсткого потолка) | Максимум одновременных `TC=1` транзакций в полёте на одну QUIC-сессию (`0` = без искусственного ограничения). |
| `SLIPSTREAM_TCP_MAX_CONNS` | `4096` | Максимум одновременных входящих TCP/53-соединений на сервер. |

### 6. Бэкенд-прокси за сервером (`127.0.0.1:10806`): без двойного шифрования!

`slipstream-server` сам шифрует весь трафик туннеля с помощью **QUIC TLS 1.3** (пикоквик).
Поэтому за сервером на `127.0.0.1:10806` ставьте:
- **VLESS с `"decryption": "none"` и без TLS/Reality** (см. `deploy/xray-config.example.json`), либо
- простой локальный SOCKS5.

**Почему НЕ нужно ставить TLS / Reality / WebSocket / gRPC поверх Slipstream:**
1. Двойное шифрование добавляет +1–2 лишних RTT на каждое новое TCP-соединение (а при DNS RTT 150–250 мс это +300–500 мс на открытие каждого сайта!).
2. Лишние заголовки TLS/WS/gRPC съедают полезный MTU в каждом пакете.
3. Дополнительный CPU и память на мобильном устройстве.

Если нужно обходить геоблокировки с российского/локального сервера, маршрутизируйте зарубежный трафик в `Xray` через outbound **WARP** (`noKernelTun: true`, `keepAlive: 25`, см. `deploy/xray-config.example.json`) и обязательно **блокируйте `udp/443`** (QUIC-in-TCP-in-QUIC-in-DNS резко ухудшает стабильность и пропускную способность).

---

## Часть 2. Клиентская сторона: как встроить и разогнать свой клиент

### 1. Используйте `vitrum-slipstream` (C-FFI), а не голый одиночный `slipstream-client`

Для встраивания в мобильные и десктопные VPN-приложения (Swift/iOS, macOS, Kotlin/JNI/Android, C/C++/Go/Electron) используйте крейт **`crates/vitrum-slipstream`** ([`vitrum_slipstream.h`](../crates/vitrum-slipstream/include/vitrum_slipstream.h)).

Он автоматически делает за вас всю сложную сетевую оркестрацию за **~0.5–1.5 с на старте**:
1. Параллельно пробирует переданные системные DNS-резолверы (`9probe`, `9c64`, `9r8`, `9big3850`, `9tcp24000`) + 12-пакетный burst-тест на скрытый троттлинг QPS.
2. Если системный DNS быстрый и поддерживает Batch — работает напрямую через него в режиме `Turbo` (`cc_profile=0`).
3. Если системный DNS зажат по QPS, не поддерживает Batch-3850 или вообще не отвечает — автоматически поднимает **6-IP пул-агрегаторы** (приоритет: `TCP:1253` / `DoT:853` → `DoH:443` → `TCP:53` → `UDP:53/:1253`) с 2 слотами на каждый IP и фоновым `Pre-Warm` (ротация соединений за 0 мс до лимита резолвера).
4. Параллельно проверяет `secondaryDomain` (IPv6 Multi-NS) и при успехе делит Big-Batch сессии 50/50 между основным и вторым доменом.
5. Возвращает массив локальных TCP-портов `"ports": [p1, p2, ...]` на `127.0.0.1`.

### 2. Рекомендуемый JSON-конфиг для `vitrum_slipstream_start`

```json
{
  "domain": "t.example.com",
  "secondaryDomain": "t2.example.com",
  "resolvers": [
    { "address": "10.0.0.1:53", "authoritative": false, "priority": true },
    { "address": "10.0.0.2:53", "authoritative": false, "priority": true }
  ],
  "listenHost": "127.0.0.1",
  "listenPort": 0,
  "poolSize": 16,
  "congestionControl": "dcubic",
  "keepAliveMs": 400,
  "batterySaver": false,
  "standbyIdleSecs": 45
}
```

Ключевые моменты:
- **Всегда передавайте актуальные системные DNS** (на Apple/Linux их можно получить прямо через `vitrum_slipstream_system_dns()`, на Android — из `ConnectivityManager.getLinkProperties().dnsServers`) с флагом `"priority": true`.
- **Не пугайтесь, если при `"poolSize": 16` в ответе вернулось `ports: [p1, p2]` (2 порта):** в режиме Big-Batch over DoT/DoH/TCP 2 сессии (1× IPv4 NS + 1× IPv6 NS), распределённые по 6-IP пулу, дают **максимальную скорость** (47–67 Мбит/с) без лишних хендшейков и без попадания под rate-limit резолверов. В режиме быстрого системного DNS UDP клиент автоматически откроет до 4–16 сессий.
- **`"congestionControl": "dcubic"`** — рекомендуемое значение! В `vendor/picoquic/picoquic/cubic.c` реализованы специализированные профили `cc_profile 0..4` под каждый транспорт (Turbo UDP, Gentle UDP, DoH, DoT, TCP-Fast) + отключённый ложный HyStart на мобильном LTE-джиттере.

### 3. Обязательная балансировка по ВСЕМ портам (`ports`) в Xray / sing-box

> **Самая частая ошибка интеграторов:** брать только `response.port` (первый порт) и игнорировать массив `response.ports`!
> Если вы используете только 1 порт, то при включённом IPv6 Multi-NS или многосессионном UDP-пуле вторая половина сессий будет просто простаивать, и вы потеряете **50–75% скорости**.

Подключайте локальный `Xray` (или `sing-box`) ко **всем** портам из `ports` через `roundRobin` балансировщик, **без TLS** (`"security": "none"`, `"encryption": "none"`):

```json
{
  "outbounds": [
    {
      "tag": "slip-0",
      "protocol": "vless",
      "settings": {
        "vnext": [{
          "address": "127.0.0.1",
          "port": 54127,
          "users": [{ "id": "YOUR-VLESS-UUID", "encryption": "none" }]
        }]
      },
      "streamSettings": { "network": "tcp", "security": "none" }
    },
    {
      "tag": "slip-1",
      "protocol": "vless",
      "settings": {
        "vnext": [{
          "address": "127.0.0.1",
          "port": 54128,
          "users": [{ "id": "YOUR-VLESS-UUID", "encryption": "none" }]
        }]
      },
      "streamSettings": { "network": "tcp", "security": "none" }
    }
  ],
  "routing": {
    "balancers": [
      {
        "tag": "slip-pool",
        "selector": ["slip-"],
        "strategy": { "type": "roundRobin" }
      }
    ],
    "rules": [
      {
        "type": "field",
        "network": "tcp,udp",
        "balancerTag": "slip-pool"
      }
    ]
  }
}
```
*(Генерируйте по одному outbound `slip-0`, `slip-1`, ..., `slip-(N-1)` для каждого порта из `response.ports`.)*

### 4. Тюнинг TUN-слоя (`hev-socks5-tunnel` / `tun2socks`)

На iOS/Android/macOS **не используйте** Go gVisor TUN внутри Xray, если важны батарея, память и пиковая скорость — используйте нативный C-стек **`hev-socks5-tunnel`** (lwIP) перед локальным SOCKS5-инбаундом Xray.

Критичные параметры `hev-socks5-tunnel`:
```yaml
tunnel:
  mtu: 1500
socks5:
  port: <LOCAL_SOCKS_PORT>
  address: 127.0.0.1
  udp: 'udp'
  username: '<RANDOM_TOKEN>'
  password: '<RANDOM_TOKEN>'
misc:
  task-stack-size: 36864
  tcp-buffer-size: 16384
  max-session-count: 1200
  connect-timeout: 5000
  tcp-read-write-timeout: 300000
  udp-read-write-timeout: 60000
  log-level: error
```

Почему именно эти значения:
- **`tcp-buffer-size: 16384`** (16 КБ) — при дефолтных `4096` или `8192` на каналах `30–67 Мбит/с` с RTT `150–250 мс` окно lwIP начинает тормозить download! `16384` снимает это узкое место, оставаясь экономичным по памяти.
- **`task-stack-size: 36864`** (36 КБ) — безопасно для сотен параллельных соединений в iOS NetworkExtension.
- **`mtu: 1500`** — стандартный MTU без проблем фрагментации (не ставьте 9000 на мобильных сетях).

### 5. Выживание в жёстком лимите 50 МБ iOS NetworkExtension (Jetsam)

На iOS весь процесс `PacketTunnelProvider` (`hev-socks5-tunnel` + `libXray` + `libvitrum_slipstream`) при превышении **50 МБ RSS** мгновенно убивается системой (`Jetsam`).

1. **На стороне `libvitrum_slipstream` (уже встроено в `v17.4`):**
   - `#[cfg(target_os = "ios")]` автоматически выставляет компактные TCP-буферы (`96 КБ`) и UDP-буферы (`512/256 КБ`).
   - В `vendor/picoquic/picoquic/quicctx.c` под `#ifdef __APPLE__` работает **size-classed `mmap` slab allocator**, который мгновенно возвращает пустые 64 КБ слабы обратно iOS через `munmap()` (обходится проблема Apple Malloc Nano/Small retention, когда `free()` не уменьшает RSS!).
   - Дополнительные слоты DoT/DoH/TCP-мостов автоматически закрываются и освобождают TLS-буферы через **10 секунд простоя** (`IDLE_EXTRA_SLOT_EVICT_SECS`).
   - Итоговый пик `libvitrum_slipstream`: **`13–18 МБ`**.

2. **На стороне `libXray` (Go runtime на iOS):**
   Стандартный `libXray` часто ставит `GOGC=10` и вызывает `debug.FreeOSMemory()` каждую секунду — это сжигает CPU/батарею и создаёт микрофризы на спидтесте. Оптимальный профиль для iOS:
   ```go
   debug.SetGCPercent(60)
   debug.SetMemoryLimit(16 * 1024 * 1024) // 16 MiB soft cap для Xray
   // Раз в 5 секунд проверять retained heap и вызывать FreeOSMemory() только если > 14 MiB
   ```
   Суммарный RSS всего `PacketTunnelProvider` (Xray + Hev + Slipstream) держится в пределах **30–40 МБ** даже на пике 65+ Мбит/с!

### 6. Жизненный цикл и смена сети в клиентском приложении

- **Смена сети (Wi-Fi ↔ LTE / смена вышки):** при `NWPathMonitor` / `ConnectivityManager` смене интерфейса вызывайте `vitrum_slipstream_stop(handle)` и запускайте заново `vitrum_slipstream_start(...)` с **обновлённым списком системных DNS**. Старые TCP/DoT-сокеты и системные DNS предыдущего оператора на новой сети станут невалидными.
- **Память FFI:** всегда освобождайте строки, возвращаемые `vitrum_slipstream_start` и `vitrum_slipstream_system_dns`, вызовом `vitrum_slipstream_free(ptr)`.
- **Без утечек в логах:** не оставляйте `RUST_LOG=debug` в продакшене — на 50+ Мбит/с десятки тысяч строк логов в секунду съедают CPU и I/O. Используйте уровень `info` или `warn`.

---

## Чеклист быстрой диагностики низкой скорости

| Симптом | Вероятная причина | Как проверить и починить |
| :--- | :--- | :--- |
| Download застрял на `2–5 Мбит/с` на мобильном | Закрыт порт **TCP/53** на сервере (не работает Big-Batch) | В логе клиента `tcp_batch=no` → откройте `53/tcp` в фаерволе сервера (`ufw allow 53/tcp`). |
| Download `20–30 Мбит/с`, хочется `45–65 Мбит/с` | Работает только 1 IPv4 NS (нет IPv6 Multi-NS) или Xray ходит только в 1 порт | Настройте `t2.example.com` (AAAA-only NS), передайте `secondaryDomain` и включите `roundRobin` по всем `ports`. |
| Падение скорости после 5–10 секунд скачивания | Переполнен `nf_conntrack` на сервере или мал `rmem_max` | Проверьте `iptables -t raw -L -n -v` (должен быть `NOTRACK` на `udp dpt:53` и `spt:53`) и `sysctl net.core.rmem_max`. |
| На iOS туннель сам переподключается во время спидтеста | Jetsam (>50 МБ RSS) из-за Go GC в Xray или больших буферов `hev` | Ограничьте Xray `SetMemoryLimit(16 MiB)` и выставьте `hev` `tcp-buffer-size: 16384`, `task-stack-size: 36864`. |
| Upload ~`0.1–0.2 Мбит/с` при хорошем download | Старая версия сервера (< `v8.3`), ложный `TC=1` во время аплоада | Обновите сервер до **`v8.3`** (порог `UPLOAD_DETECT_MIN_BYTES = 1024 / 250ms` полностью убирает ложный `TC=1` на аплоаде). |
| Не подключается на сыром UDP (timeout `0xc`) | Параллельные форвардеры оператора дублируют UDP-запросы хендшейка | Обновите сервер до **`v8.2+`** (встроенный `DedupCache` 2s TTL решает проблему 0/8 → 8/8). |
