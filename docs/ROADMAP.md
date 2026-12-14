# `ubuntu-vpn` — Карта улучшений и Definition of Done (v2.1.4 → v3.0)

> **Назначение документа:** артефакт №2 для переноса разработки `ubuntu-vpn` в **Antigravity CLI** с чистого контекста. Содержит зафиксированный `Definition of Done (DoD)`, результаты архитектурного стресс-теста (`[ST]`), поэтапную карту улучшений (Волны 0 → 4), явный `Out of Scope` и «красные линии» (Anti-Regression Contract).

---

## 1. Базовая точка (Baseline v2.1.4)

На момент передачи в Antigravity CLI проект работает на Ubuntu / VM (включая VirtualBox NAT `10.0.2.1`) поверх pinned `sing-box 1.12.8` (`stack: "mixed"`, `dns-in` на `127.0.0.1:1053`, выделенные цепочки `DEVINFRA_*`) и уже поддерживает:
- одиночную подписку Happ/Remnawave (`XRAY_JSON` с `pinnedPeerCertSha256`, `x-hwid`, `happ://add/`) и базовые URI;
- полный каталог узлов (`nodes.catalog.json`) + single-node pinning (`VPN_SINGLE_NODE_MODE=1`, `VPN_AUTO_FAILOVER=0`);
- нативный `sing-box 1.12` URLTest (`/proxies/{alias}/delay` с ASCII-алиасами) + проверку IP-репутации (`ip-api.com/batch` + fallback `api.ipapi.is`);
- zero-downtime preflight перед `vpn-ctl select <num>` (`--preflight`).

**Ключевые технические долги, ограничивающие скорость и надёжность:**
- `lib/vpn-sub-updater.py` (**~5139 строк**) — единый монолит.
- `lib/vpn-ctl.sh` (**~1598 строк**) — содержит ~12 встроенных `python3 - <<'PYEOF'` блоков (множественные старты Python на одну команду).
- Поддерживается только **одна** подписка (`VPN_SUBSCRIPTION_URL`), без per-source профилей (`happ` vs `nekobox`) и без стабильного `node_id`.
- Нет межпроцессной блокировки (`flock`) между ручными командами и `devinfra-vpn-updater.timer`.
- `lib/vpn-diag.sh` (**340 строк**) работает только в `stdout`, не сохраняет redacted-бандл с логами всех 4 `systemd`-юнитов и тормозит на последовательных `5 × ping -c 4` (до 40+ с на ICMP-режущих туннелях).
- В CI нет прогона реального `sing-box check -c` по «золотому» набору фикстур от Happ и NekoBox.

---

## 2. Definition of Done (DoD) для `ubuntu-vpn` v3.0

Проект считается готовым к эксплуатации, когда **одновременно** выполнены разделы A–E.

### A. Поддержка подписок (Happ + NekoBox одновременно)
- **Мультиподписка из коробки:** одновременная работа с несколькими источниками (`/etc/devinfra-vpn/subscriptions.conf` и/или `VPN_SUBSCRIPTION_URLS`) при **100% обратной совместимости** со старым `VPN_SUBSCRIPTION_URL` (zero-config upgrade с v2.1.4).
- **Per-source профили:** каждый источник имеет независимые настройки `profile=auto|happ|nekobox|singbox|xray`, `hwid=on|off`, `pinned_tls_compat=on|off`, `allow_insecure=0|1`.
- **Строгая изоляция HWID:** заголовки `x-hwid` / `x-device-*` отправляются **только** источникам с `hwid=on` / `profile=happ` и никогда не утекают на не-Happ подписки (`nekobox` и произвольные домены в `auto`).
- **Детерминированная идентификация узлов:** у каждого узла есть стабильный `node_id` (короткий хэш от `(source, proto, server, port, credential, sni, path)`) и метка источника (`[happ]`, `[nekobox]`) — коллизии имён серверов между подписками не ломают пин (`selected_node`) и метрики.
- **Полная матрица форматов:**
  - *Happ / Remnawave:* `happ://add/...`, `XRAY_JSON` (объект/массив, `remarks`, `pinnedPeerCertSha256`, `verifyPeerCertByName`, `certificates`, `httpupgrade`, `grpc`, `ws`, `h2`), диагностика заглушек `0.0.0.0:1` и `x-hwid-max-devices-reached`.
  - *NekoBox / классические подписки:* `base64` / plain URI-списки, `sing-box JSON`, все ходовые схемы (`vless`, `hysteria2`/`hy2`, `trojan`, `ss`, `vmess`, `tuic`, `wireguard`).
- **Рабочий обратный экспорт:** `sudo vpn-ctl export-uris` стабильно выдаёт валидный список URI (с учётом параметров TLS), импортируемый в NekoBox без ручных правок.

### B. Измеримые SLO производительности
| Команда / сценарий | Целевой SLO | Примечание |
| :--- | :--- | :--- |
| `vpn-ctl status` (offline/кэш) | **< 0.3 с** | Строго локальные метаданные + кэш; никогда не блокируется на внешнем GeoIP |
| `vpn-ctl status --refresh` / `check-ip` | **≤ 4.0 с** | Живой параллельный запрос exit IP + репутация |
| `vpn-ctl list` / `vpn-ctl select` (список) | **< 0.3 с** | Чтение локального каталога и метрик |
| `vpn-ctl select <мёртвый узел>` | **≤ 3.5 с** | **0 мс** обрыва активного VPN; узел автоматически помечается `TIMEOUT` |
| `vpn-ctl select <рабочий узел>` | **≤ 3.0 с** | 1 вызов Python (`preflight + activate`) → 1 чистый рестарт → параллельный live-чек |
| `vpn-ctl update` (горячий, 2 подписки) | **≤ 5.0 с** | Активный узел уже закреплён; кэш UA/формата по домену |
| `vpn-ctl update` (холодный старт) | **≤ 15.0 с** | С L7-подбором первого живого узла |
| `vpn-ctl urltest` (100 узлов) | **≤ 15–20 с** | 2-фазный (TCP → L7), VM-safe concurrency `12–16`, кэш IP-репутации, живой прогресс |
| `vpn-ctl diag --fast` (по умолчанию) | **≤ 5.0 с** | Параллельные проверки + автосохранение redacted-отчёта на диск |

### C. Надёжность, конкурентность и безопасность
- **Zero-leak в `strict`:** 0 утечек IPv4, IPv6 и cleartext UDP:53 DNS при старте, рестарте, переключении узла, падении сервера, смене Wi-Fi/Ethernet и выходе из сна.
- **Zero silent switching:** выбранный вручную сервер никогда не переключается сам без явного `VPN_AUTO_FAILOVER=1`.
- **Межпроцессная защита (`flock`):** отсутствие гонок между `vpn-ctl` (`select`/`urltest`/`update`), `devinfra-vpn-updater.timer` и `90-devinfra-vpn`; пакетный или per-host `bootstrap-allow` исключает снос чужого правила `DEVINFRA_BS` при параллельном fetch.
- **Честная репутация IP:** в дисковом TTL-кэше (`ip_reputation_cache.json`) строго разделены `kind: "entry_ip"` (входной IP из DNS, TTL 24 ч) и `kind: "exit_ip"` (реальный выходной IP через туннель `*`, TTL 72 ч).
- **Безопасный upgrade-in-place:** все JSON state-файлы имеют `schema_version`; `install.sh` создаёт резервную копию кода и state-файлов и автоматически откатывает обновление при ошибке `sing-box check` или `vpn-ctl init`.

### D. Диагностика и Day-2 эксплуатация
- **`vpn-ctl diag` по умолчанию сохраняет единый прикрепляемый отчёт** в `/var/log/devinfra-vpn/diag/diag-YYYYMMDD-HHMMSS/diag-report.txt` (+ symlink `latest`, при запуске без `sudo` — в `~/.local/state/ubuntu-vpn/diag/`), включая 7-шаговый аудит, хвосты `journalctl` всех 4 сервисов и redacted-снимки конфигов/маршрутов/iptables.
- **Двухслойная редакция секретов:** структурная маскировка JSON/`vpn.env` + regex-санитайзер поверх всего текста (включая URL без `/sub/`, UUID, `pbk`/`sid`, `password`, `x-hwid`, `clash_secret`, `Bearer`), безопасная запись (`O_NOFOLLOW`, `0600`, безопасная передача прав `$SUDO_USER`), авторотация (хранить 10 последних).
- **Единая команда `vpn-ctl logs`** (`sing-box|updater|watchdog|status|all`, `-n N`, `-f`, `--save`) с тем же фильтром редакции.
- **Понятные ошибки:** любой сбой (лимит устройств HWID, таймаут подписки, отсев `xhttp`/`allowInsecure`, конфликт портов/Docker) печатает 1 точную причину и 1 команду для исправления.

### E. Двухуровневая матрица приёмки (`V2` + `V3`)
- **`V2` (автоматический CI gate на каждый PR/коммит):**
  - 100% зелёные `unittest`, `ruff check`, `shellcheck`, проверка LF и битов `+x`;
  - реальный `sing-box check -c` в GitHub Actions по всем конфигам, сгенерированным из золотых фикстур Happ и NekoBox;
  - канареечный redaction-тест для `vpn-ctl diag` (0 утечек секретов);
  - тест производительности: парсинг + фильтрация 1000 узлов из 2 подписок `< 250 мс`.
- **`V3` (живой чеклист приёмки на Ubuntu / VM):**
  1. `sudo ./install.sh` поверх живой v2.1.4 без `uninstall.sh` (старый `vpn.env` работает без правок).
  2. Подключение двух подписок (Happ + NekoBox) → `sudo vpn-ctl update` → узлы обоих источников видны в `vpn-ctl list`.
  3. `sudo vpn-ctl urltest --no-lte` → корректные задержки (без массовых ложных `TIMEOUT` в VM NAT) и флаги `CLEAN` / `VPN` / `VPN/HOSTING` без `UNCHECKED`.
  4. `sudo vpn-ctl select <мёртвый>` → отказ за `≤ 3.5 с`, активный VPN не рвётся, узел стал `TIMEOUT`.
  5. `sudo vpn-ctl select <рабочий>` → переключение за `≤ 3.0 с`, `curl https://ipinfo.io/json` показывает новый IP, IPv6 не течёт.
  6. `sudo vpn-ctl diag` → завершается за `≤ 5 с`, создаёт читаемый `$SUDO_USER` файл `diag-report.txt` без единого секрета.
  7. `sudo vpn-ctl export-uris` → валидный импорт в NekoBox.
  8. Перезагрузка / wake-from-sleep → выбранный узел и kill-switch восстанавливаются без ручного вмешательства.

---

## 3. Поэтапная карта улучшений (Волны 0 → 4)

> Порядок волн выстроен после `[ST]`: сначала страховочная сетка и диагностика (Волна 0), затем синхронизация и постепенный Strangler Fig рефакторинг (Волна 1), затем мультиподписка (Волна 2), оптимизация скорости (Волна 3) и полировка жизненного цикла (Волна 4).

---

### Волна 0 (P0) — Страховочная сетка, золотые фикстуры и новый `vpn-ctl diag`

*Цель:* создать надёжный CI-барьер и удобную файловую диагностику **до** любого рефакторинга монолита.

1. **Золотой набор анонимизированных фикстур (`tests/fixtures/`):**
   - `happ_xray_pinned.json` — `XRAY_JSON` с `pinnedPeerCertSha256`, `verifyPeerCertByName`, decoy SNI, `httpupgrade`, кириллицей и `/` в `remarks`.
   - `happ_hwid_notice.txt` — заглушка `0.0.0.0:1` и заголовки `x-hwid-max-devices-reached`.
   - `nekobox_base64.txt` и `nekobox_plain.txt` — VLESS Reality, Hysteria2, Trojan, SS, VMess, TUIC, WireGuard.
   - `singbox_sub.json` — нативный `sing-box 1.12` JSON.
   - `adversarial_payloads.txt` — SSRF (`127.0.0.1`, `169.254.169.254`, private LAN), unpinned `allowInsecure: true`, битый UTF-8, embedded `https://` URL.
2. **Реальный `sing-box check` и линтеры в GitHub Actions (`.github/workflows/ci.yml`):**
   - Скачивание pinned `sing-box 1.12.8` (с проверкой SHA256) и прогон `sing-box check -c` на сгенерированных конфигах для каждой фикстуры.
   - Добавление `ruff check`, `shellcheck`, проверки LF и `+x` битов.
3. **Переработка `lib/vpn-diag.sh` (автосохранение + скорость + безопасность):**
   - Автосохранение в `/var/log/devinfra-vpn/diag/diag-YYYYMMDD-HHMMSS/diag-report.txt` + symlink `latest` (без `sudo` — `~/.local/state/ubuntu-vpn/diag/`).
   - Содержимое `diag-report.txt`: 7-шаговый отчёт + хвосты `journalctl` (80–150 строк) для `devinfra-sing-box`, `devinfra-vpn-updater`, `devinfra-vpn-watchdog`, `devinfra-vpn-status` + redacted-снимки `vpn.env`, `config.active.json`, `active_node.json`, `ip route`, `ip rule`, `iptables -S DEVINFRA_*`.
   - **Двухслойная редакция:** структурная очистка секретных ключей JSON/`vpn.env` + regex-фильтр поверх всего отчёта + канареечный unit-тест (0 утечек токенов/URL/UUID/HWID/ключей).
   - **Безопасные права:** создание в root-owned каталоге с `O_NOFOLLOW`, `0600`, безопасная выдача чтения `$SUDO_USER`, ротация последних 10 бандлов.
   - **Режимы скорости:** `--fast` по умолчанию (параллельные HTTPS/DNS-пробы, без 40-секундных ICMP `ping -c 4` → `≤ 5 с`), `--full` (параллельный `ping -c 4`), `--no-save`, `--out <path>`.
4. **Новая команда `vpn-ctl logs`:**
   - `sudo vpn-ctl logs [sing-box|updater|watchdog|status|all] [-n 100] [-f] [--save]` через единый фильтр редакции.

---

### Волна 1 (P0) — Межпроцессная синхронизация (`flock`) и Strangler Fig рефакторинг

*Цель:* устранить гонки и разбить монолиты без поломки `systemd`, `install.sh` и существующих тестов.

1. **Межпроцессная синхронизация и безопасный `bootstrap-allow`:**
   - Ввести `lib/ubuntu_vpn/locking.py` (`fcntl.flock`):
     - `/run/devinfra-vpn/ctl.lock` — эксклюзивный lock для мутирующих операций (`update`, `select`, `init`, `strict`/`direct`/`fallback`/`proxy`).
     - `/run/devinfra-vpn/metrics.lock` — короткий lock для read-modify-write `nodes.metrics.json` и `ip_reputation_cache.json`.
   - Исправить `bootstrap-allow` / `DEVINFRA_BS`: принимать пакетный список хостов (`bootstrap-allow host1 host2 ...`) до запуска пула загрузки и делать единый `bootstrap-revoke` в `finally` после `join()` всех потоков (либо управлять per-host правилами без глобального `iptables -F` из воркера).
2. **Пошаговая декомпозиция `lib/vpn-sub-updater.py` → пакет `lib/ubuntu_vpn/` (только stdlib Python 3.10+):**
   - `config.py` — загрузка `vpn.env`, пути, `schema_version`, права `0600`/`0644`.
   - `redaction.py` — единый структурный + regex санитайзер (используется и в `diag`, и в `logs`, и в `:9099`, и в `updater`).
   - `fetcher.py` — HTTP/HTTPS fetch с `SO_MARK 0xff`, SSRF-фильтром, HWID, UA-матрицей, retry.
   - `parsers/` — `uris.py`, `xray_json.py`, `singbox_json.py`, нормализация uTLS и тегов.
   - `builder.py` — генерация конфига `sing-box 1.12`, `sing-box check`, атомарная запись, auto-heal.
   - `prober.py` — TCP-пробник, ephemeral no-TUN `sing-box` L7 URLTest, preflight.
   - `reputation.py` — `ip-api.com/batch` + `api.ipapi.is` + `ipinfo.io` + дисковый TTL-кэш.
   - `catalog.py` — хранение каталога, `node_id`, метрики, фильтрация, сортировка, табличный вывод.
   - `cli.py` — единый CLI-диспетчер для всех Python-операций.
   - **Shim-совместимость:** оставить `lib/vpn-sub-updater.py` тонким реэкспорт-фасадом, чтобы `devinfra-sing-box.service`, `devinfra-vpn-updater.service` и старые тесты работали непрерывно на каждом коммите.
3. **Облегчение `lib/vpn-ctl.sh`:**
   - Вынести встроенные `python3 - <<'PYEOF'` блоки в `ubuntu_vpn.cli` (`select`, `list`, `status`, `check-ip`, `sync-config`).
   - В Bash оставить только тонкий системный слой (`root`-check, `flock`-обёртка, `iptables`, `ip`, `systemctl`, `resolvectl`).
4. **Обновление `install.sh` и `uninstall.sh`:**
   - Установка пакета `lib/ubuntu_vpn/` целиком (с очисткой устаревших `.py`/`__pycache__` при апгрейде) и чистое удаление в `uninstall.sh`.

---

### Волна 2 (P0) — Первоклассная мультиподписка (Happ + NekoBox одновременно)

*Цель:* обе подписки работают одновременно, быстро и без конфликтов политик безопасности и имён.

1. **Реестр источников (Sources Registry):**
   - Поддержать `/etc/devinfra-vpn/subscriptions.conf` (`0600`, формат `name|url|profile|options`, например `happ|https://...|happ|hwid=on,pinned_tls_compat=on` и `neko|https://...|nekobox|hwid=off`) и/или `VPN_SUBSCRIPTION_URLS`.
   - Сохранить 100% обратную совместимость с одиночным `VPN_SUBSCRIPTION_URL` в `/etc/devinfra-vpn/vpn.env` (zero-config upgrade).
2. **Отказоустойчивая параллельная загрузка:**
   - Параллельный fetch всех источников (`ThreadPoolExecutor`) внутри единого пакетного `bootstrap-allow` окна.
   - Если один источник временно недоступен (таймаут / 5xx), остальные обновляются нормально, а узлы упавшего берутся из его последнего валидного кэша с явным предупреждением.
   - Кэширование удачного `(User-Agent, format)` по домену в `sources.state.json`, чтобы повторные `vpn-ctl update` не тратили секунды на перебор UA.
3. **Строгие per-source политики и модель данных каталога:**
   - `x-hwid` / `x-device-*` отправляются **только** при `hwid=on` / `profile=happ`. В `nekobox` — строго выключены; в `auto` — первая попытка без `x-hwid`, подключение HWID только при явном сигнале Happ-панели.
   - Стабильный `node_id` на каждый узел + атрибут `source` (`[happ]`, `[nekobox]`); при коллизии имён тег автоматически дисэмбигуируется префиксом источника.
   - Фильтр `--source <name>` в `vpn-ctl list`, `urltest`, `select`.
   - Детальная сводка причин отсева (`skipped_xhttp`, `skipped_insecure`, `skipped_ssrf`, `skipped_invalid`, `skipped_unsupported`) вместо обезличенной цифры.

---

### Волна 3 (P0) — Оптимизация скорости `urltest`, `select`, `status`, `watchdog`

*Цель:* выполнить все целевые SLO из раздела 2B без регрессий в VM NAT.

1. **Быстрый и VM-безопасный `vpn-ctl urltest`:**
   - **Двухфазный конвейер:** параллельный TCP+DNS фильтр (`1.2 с`, 32 потока) отсекает 100% мёртвые узлы до запуска `sing-box` → в ephemeral `sing-box` идут только TCP-живые серверы.
   - **Один ephemeral `sing-box` (или адаптивные батчи до 40 живых узлов) с VM-safe concurrency `12–16`** (настраивается через `VPN_URLTEST_CONCURRENCY`, с автоматическим снижением при серии таймаутов, чтобы не переполнять NAT VirtualBox).
   - **Дисковый TTL-кэш IP-репутации (`/var/lib/devinfra-vpn/ip_reputation_cache.json`, `schema_version: 1`):**
     - ключ по IPv4 + раздельные поля `entry_ip` (TTL 24 ч) и `exit_ip` (TTL 72 ч, честная метка `*`);
     - повторные прогоны `urltest` проверяют только новые/просроченные IP, убирая HTTP 429 и экономя 5–15 с.
   - **Живой прогресс-бар в `stderr`** + перехват `SIGINT` (`Ctrl+C`) с сохранением уже собранных метрик.
2. **Ускорение `vpn-ctl select` и умный подбор:**
   - Объединить `--preflight` + `--activate` в один вызов `ubuntu_vpn.cli` (убрать повторный старт Python и повторное чтение `nodes.catalog.json`).
   - Явный архитектурный выбор: **без hot-swap** (несовместим с 1-node pinning без усложнения `sing-box` state) — максимально быстрый честный цикл `preflight -> atomic write -> 1 рестарт -> параллельный live-чек`.
   - Добавить `sudo vpn-ctl select --best [--no-lte] [--clean] [--source <name>]` — автоматический выбор лучшего живого сервера по каталогу с preflight-проверкой.
3. **Ускорение `vpn-ctl status`, `vpn-watchdog.sh` и дашборда `:9099`:**
   - `vpn-ctl status` строго offline (`< 0.3 с`, читает локальные файлы + кэш); живой запрос — по `vpn-ctl status --refresh` или `vpn-ctl check-ip`.
   - `vpn-watchdog.sh`: параллельный L7-чек (`--connect-timeout 2 --max-time 4`) + экспоненциальный backoff при затяжном падении.
   - `vpn-status-server.py` (`:9099`): отображение источника подписки (`[happ]`/`[nekobox]`) и статуса последнего `urltest` из `nodes.metrics.json` без лишних сетевых вызовов.

---

### Волна 4 (P1–P2) — Жизненный цикл обновлений, краевые сети и benchmark-гейты

*Цель:* беспроблемная эксплуатация на длинной дистанции (Day-2 Ops).

1. **Безопасный `install.sh` (upgrade-in-place с откатом):**
   - Повторное использование уже установленного `sing-box` при совпадении версии и SHA256 (повторный `install.sh` за ~2 с, без скачивания с GitHub).
   - Перед апгрейдом — резервная копия `/usr/local/lib/devinfra-vpn` и state-файлов (`/var/lib/devinfra-vpn/{config.active.json,nodes.catalog.json,nodes.metrics.json,selected_node}`).
   - Если после установки `sing-box check` или `vpn-ctl init` завершились ошибкой — автоматический откат и кода, и state-файлов.
2. **Краевые сетевые сценарии:**
   - Чистое восстановление `fwmark 0xff`, `DEVINFRA_*` и DNS после wake-from-sleep и переключения Wi-Fi/Ethernet (`hooks/devinfra-vpn-sleep`, `hooks/90-devinfra-vpn`).
   - Контроль `rp_filter=2` при появлении новых Docker/Podman мостов и авторотация кэшей (`cache.db`, `diag/`).
3. **Финальные тесты производительности и регрессии:**
   - Benchmark-тест в CI: парсинг + дедупликация + фильтрация 1000 узлов из 2 подписок `< 250 мс`.
   - Прогон полного `V3`-чеклиста (раздел 2E) на Ubuntu VM перед тегом `v3.0.0`.

---

## 4. Явный `Out of Scope` (post-v3.0)

Чтобы не раздувать сложность и не ломать инвариант «0 внешних зависимостей», в v3.0 **не входят**:
- парсер Clash / Mihomo YAML (требует `PyYAML` или хрупкий самописный YAML-парсер; не нужен ни для Happ, ни для NekoBox);
- десктопное GUI-приложение (достаточно CLI `vpn-ctl` + read-only дашборда `:9099`);
- внешние `pip`-зависимости / `venv`;
- многоузловая оркестрация и управление удалёнными серверами.

---

## 5. «Красные линии» (Anti-Regression Contract для Antigravity CLI)

При любой доработке **запрещено нарушать**:
1. **Zero silent auto-failover:** `VPN_AUTO_FAILOVER=0` и `VPN_SINGLE_NODE_MODE=1` по умолчанию.
2. **Никакого `direct` внутри `proxy-select`:** выход в direct ISP только явной командой `sudo vpn-ctl direct`.
3. **Host-safe firewall:** работа строго в выделенных цепочках `DEVINFRA_*` (никогда не вызывать `iptables -F OUTPUT`).
4. **Строгий TLS по умолчанию:** отказ от unpinned `allowInsecure: true` при `VPN_ALLOW_INSECURE=0` (исключение только для явного Xray cert pinning при `pinned_tls_compat=on`).
5. **Изоляция HWID:** `x-hwid` никогда не отправляется на NekoBox и сторонние подписки с `hwid=off`.
6. **Zero external Python dependencies:** строго стандартная библиотека Python 3.10+.
7. **Zero-config upgrade & права:** старый `/etc/devinfra-vpn/vpn.env` работает после `sudo ./install.sh` без ручных правок; секреты/каталог/HWID строго `0600`, несекретные метрики `0644`, все скрипты LF-only и `+x`.
