# Итоговый релизный отчёт `ubuntu-vpn` v3.0.0 (`V2_COMPLETE`)

## 1. Резюме релиза

Автономный цикл разработки `ubuntu-vpn` (**v2.1.4 → v3.0.0**) завершён по всем волнам (**Wave 0 → Wave 4 → Final**, 19 атомарных шагов без единого срабатывания Circuit Breaker). Все изменения выполнены строго в рамках `docs/ROADMAP.md` и контракта «Красных линий» (`AGENTS.md`), без внешних Python-зависимостей (только стандартная библиотека Python 3.10+) и с проверкой реальным бинарником `sing-box 1.12.8` (`SHA256: 89126dde6342a6847254ae6062d3fcc5f509f89c10d35ab08da3c9a2a4c89dc8`).

---

## 2. Выполненные волны (`Wave 0` → `Wave 4`)

### Wave 0 — Страховочная сетка, золотые фикстуры и диагностика (`W0.1`–`W0.4`)
- **Золотые фикстуры и расширенные протоколы (`W0.1`):** создан анонимизированный набор `tests/fixtures/` (`happ_xray_pinned.json`, `happ_hwid_notice.txt`, `nekobox_base64.txt`, `nekobox_plain.txt`, `singbox_sub.json`, `adversarial_payloads.txt`); добавлена поддержка `tuic://`, `wireguard://` (схема `endpoints` для `sing-box 1.12`) и явный учёт `skipped_xhttp`.
- **Реальный `sing-box check -c` и CI (`W0.2`):** добавлен `scripts/ensure-singbox.sh` с проверкой SHA256, прогон реального `sing-box check -c` на 30+ сгенерированных конфигах из всех фикстур и строгий пайплайн `.github/workflows/ci.yml` (`ruff`, `shellcheck`, `--strict-lint`, `REQUIRE_SINGBOX_CHECK=1`).
- **Автосохраняемый redacted `vpn-ctl diag` (`W0.3`):** по умолчанию работает в режиме `--fast` (`≤ 5 с`, параллельные HTTPS/DNS-пробы без 40-секундных последовательных `ping -c 4`; `--full` включает параллельный ICMP `ping`), автосохраняет единый отчёт в `/var/log/devinfra-vpn/diag/diag-YYYYMMDD-HHMMSS/diag-report.txt` (+ symlink `latest`, без `sudo` — в `~/.local/state/ubuntu-vpn/diag/`), ротирует последние 10 бандлов, пишет с `O_NOFOLLOW` и `0600` (с безопасной выдачей прав чтения `$SUDO_USER`) и очищает данные двухслойным редактором (структурная маскировка JSON/`vpn.env` + regex-санитайзер), подтверждённым канареечным unit-тестом (0 утечек секретов).
- **Единый просмотр логов `vpn-ctl logs` (`W0.4`):** команда `vpn-ctl logs [sing-box|updater|watchdog|status|all] [-n N] [-f] [--save] [--out <path>]` пропускает вывод `journalctl` всех 4 сервисов через тот же двухслойный фильтр редакции.

### Wave 1 — Синхронизация `flock` и Strangler Fig модульность (`W1.1`–`W1.4`)
- **Межпроцессные блокировки и пакетный `bootstrap-allow` (`W1.1`):** модуль `lib/ubuntu_vpn/locking.py` (`fcntl.flock` на `/run/devinfra-vpn/ctl.lock` и `/run/devinfra-vpn/metrics.lock` с безопасной реентерабельностью для дочерних процессов) и пакетный `bootstrap-allow host1 host2 ...` с единым `bootstrap-revoke` в `finally`.
- **Декомпозиция монолита в пакет `lib/ubuntu_vpn/` (`W1.2`):** `lib/vpn-sub-updater.py` (~5139 строк) разбит на модульный stdlib-пакет `lib/ubuntu_vpn/` (`config.py`, `redaction.py`, `locking.py`, `sources.py`, `fetcher.py`, `parsers/`, `builder.py`, `prober.py`, `reputation.py`, `catalog.py`, `ctl.py`, `cli.py`), а `lib/vpn-sub-updater.py` сохранён как компактный совместимый shim-фасад.
- **Тонкий `lib/vpn-ctl.sh` (`W1.3`):** все 12 встроенных `python3 - <<'PYEOF'` блоков вынесены в `lib/ubuntu_vpn/ctl.py` (запуск по абсолютному пути с `python3 -E -s`), секрет Clash API убран из `argv` процесса `curl`.
- **Обновлённые `install.sh` и `uninstall.sh` (`W1.4`):** атомарная установка всего пакета `lib/ubuntu_vpn/` с очисткой устаревших `.py`/`__pycache__` и полным staging/dry-run покрытием.

### Wave 2 — Первоклассная мультиподписка Happ + NekoBox (`W2.1`–`W2.4`)
- **Реестр источников (`W2.1`):** поддержка `/etc/devinfra-vpn/subscriptions.conf` (`0600`) и `VPN_SUBSCRIPTION_URLS` при 100% zero-config обратной совместимости с одиночным `VPN_SUBSCRIPTION_URL` в `/etc/devinfra-vpn/vpn.env`; во все JSON state-файлы добавлен `schema_version: 1`.
- **Per-source профили и строгая изоляция `x-hwid` (`W2.2`):** профили `auto|happ|nekobox|singbox|xray`, опции `hwid=on|off`, `pinned_tls_compat=on|off`, `allow_insecure=0|1`; заголовки `x-hwid` / `x-device-*` никогда не отправляются на `nekobox`, на произвольные `auto`-домены при первом контакте и при кросс-доменных HTTP 302 редиректах.
- **Отказоустойчивый параллельный fetch (`W2.3`):** параллельная загрузка всех подписок в едином окне `bootstrap-allow`, кэширование рабочего `(User-Agent, format)` по домену (`sources.state.json`) и автоматический fallback на последний валидный кэш узлов упавшего источника (`sources.cache.json`).
- **Модель каталога и обратный экспорт (`W2.4`):** стабильный 12-символьный `node_id`, метки `[happ]`/`[nekobox]`, автоматическая дисэмбигуация коллизий имён, фильтр `--source <name>` в `list`/`urltest`/`select`/`export-uris`, детальная сводка причин отсева и синтез валидных URI для импорта в NekoBox (`export-uris`).

### Wave 3 — Производительность `urltest`, `select`, `status`, `watchdog` (`W3.1`–`W3.4`)
- **2-фазный VM-безопасный `vpn-ctl urltest` (`W3.1`):** Фаза 1 (`1.2 с` параллельный TCP+DNS фильтр с пропуском UDP/QUIC протоколов) → Фаза 2 (ephemeral no-TUN `sing-box` с безопасным для VirtualBox NAT параллелизмом `14` и адаптивным снижением `14 -> 8 -> 4` при серии таймаутов), прогресс-бар в `stderr` и сохранение частичных метрик по `SIGINT` (`Ctrl+C`, код `130`).
- **Дисковый TTL-кэш IP-репутации (`W3.2`):** `/var/lib/devinfra-vpn/ip_reputation_cache.json` (`0644`, `schema_version: 1`) с жёстким разделением `entry_ip` (TTL 24 ч) и реально проверенного через туннель `exit_ip` (TTL 72 ч, честная метка `*`).
- **Быстрый однопроцессный `select` и `select --best` (`W3.3`):** объединение `--preflight` и `--activate` в один вызов Python (честный цикл без hot-swap: `preflight -> atomic write -> 1 рестарт -> параллельный live-чек`) и автоподбор лучшего живого узла `sudo vpn-ctl select --best [--no-lte] [--clean] [--source <name>]`.
- **Мгновенный offline `status`, параллельный `watchdog` и `:9099` (`W3.4`):** `vpn-ctl status` строго локальный (`< 0.3 с`, без ожидания внешних GeoIP), живой запрос вынесен в `vpn-ctl status --refresh`; `vpn-watchdog.sh` использует параллельный L7-чек (`--connect-timeout 2 --max-time 4`) с экспоненциальным backoff (`15 -> 30 -> 60 -> 120 с`); дашборд `:9099` отображает `[source]` и кэш-метрики `urltest`.

### Wave 4 — Жизненный цикл, краевые сети и benchmark-гейты (`W4.1`–`W4.3`)
- **Безопасный upgrade-in-place с откатом (`W4.1`):** `install.sh` переиспользует установленный `sing-box 1.12.8` после проверки SHA256, создаёт резервную копию `lib/` и state-файлов перед обновлением и автоматически откатывает код и state при сбое `sing-box check` или `vpn-ctl init`.
- **Усиленные хуки сна/роуминга и авторотация (`W4.2`):** `hooks/devinfra-vpn-sleep` и `hooks/90-devinfra-vpn` защищены `ctl.lock`, сохраняют `selected_node` и `state=UP`, выставляют `rp_filter=2` на новых Docker/Podman мостах; добавлена авторотация `cache.db` (лимит `16 MiB`) и `diag/` (10 последних бандлов).
- **Производительность парсера и финальный гейт (`W4.3`):** benchmark парсинга + дедупликации + фильтрации + генерации `node_id` для **1000 узлов из 2 подписок** выполняется за **~49–83 мс** (при целевом SLO `< 250 мс`); `scripts/verify-all.sh` проверяет все инварианты Anti-Regression Contract.

---

## 3. Результаты автоматической верификации (`V2`)

Финальный прогон `REQUIRE_SINGBOX_CHECK=1 ./scripts/verify-all.sh`:

| Проверка `scripts/verify-all.sh` | Статус | Фактический результат в текущей сессии |
| :--- | :--- | :--- |
| `[1/6]` LF-only окончания строк | **PASS** | 0 файлов с CRLF во всём репозитории |
| `[2/6]` Исполняемые права (`+x`) | **PASS** | Все скрипты `install.sh`, `uninstall.sh`, `scripts/*`, `lib/*`, `hooks/*` имеют `+x` |
| `[3/6]` Синтаксис Bash (`bash -n`) | **PASS** | 11 shell-скриптов без ошибок |
| `[4/6]` Python `py_compile` + AST аудит stdlib-only | **PASS** | 28 Python-файлов скомпилированы, 0 сторонних импортов |
| `[5/6]` Anti-Regression Contract (Красные линии) | **PASS** | `VPN_AUTO_FAILOVER=0`, `VPN_SINGLE_NODE_MODE=1`, `VPN_ALLOW_INSECURE=0`, нет `direct` в `proxy-select`, нет `iptables -F OUTPUT`, изоляция `x-hwid`, shim `vpn-sub-updater.py` |
| `[6/6]` Полный набор тестов (`unittest`) | **PASS** | **78 тестов — OK** (включая золотые фикстуры, канареечный тест редакции, реальный `sing-box check -c` на 30+ конфигах и benchmark 1000 узлов `< 250 мс`) |
| `[bonus]` `sing-box check -c config/config.json.example` | **PASS** | Реальный `sing-box 1.12.8` подтвердил валидность конфигурации |
| **Итог гейта** | **EXIT 0** | **`GATE SUMMARY: PASS=7 | WARN=0 | FAIL=0`** |

### Достигнутые показатели ключевых SLO (подтверждено тестами `V2`)
- `vpn-ctl status` (offline): **`< 0.30 с`** (проверено `test_w34_vpn_ctl_status_strictly_offline_under_300ms_and_refresh_flag`).
- `vpn-ctl diag --fast` (с автосохранением и двухслойной редакцией): **`< 5.0 с`** (проверено `test_two_layer_redaction_strips_all_canary_secrets`).
- Парсинг + дедупликация + фильтрация + `node_id` для 1000 узлов из 2 подписок: **`~52–83 мс`** (цель `< 250 мс`, запас 3–5×).
- Утечки секретов в `diag` и `logs` (URL подписок, токены без `/sub/`, UUID, `pbk`/`sid`, пароли, `x-hwid`, `clash_secret`, `Bearer`): **`0`** утечек на канареечном наборе.

---

## 4. Честная граница `V2` vs `V3` и примечания

1. **Что проверено автоматически (`V2`):** весь код модулей `lib/ubuntu_vpn/`, bash-обвязка `lib/vpn-*.sh`, `install.sh`/`uninstall.sh` в изолированных staging-окружениях (`--dry-run` / временные rootfs), межпроцессные `flock`-гонки, изоляция `x-hwid`, генерация и проверка JSON-конфигов реальным бинарником `sing-box 1.12.8 check -c`, двухслойная редакция секретов и все скоростные микробенчмарки. Живой системный `iptables`, TUN-интерфейс и `systemd` хоста во время разработки **не затрагивались**.
2. **Что требует живой `V3`-приёмки пользователем на Ubuntu VM:** реальная установка `sudo ./install.sh` с правами `root`, поднятие системного `sing-tun` и правил `DEVINFRA_*` в ядре, загрузка реальных подписок Happ и NekoBox по сети, живой L7 `urltest`/`select --best` через NAT гипервизора и проверка внешнего выходного IP (`ipinfo.io/json`). Готовый чеклист из 5 команд приведён в `V3_ACCEPTANCE.md`.

---

## 5. Харденинг и кросс-дистро изоляция `v3.1` (Stages 1–5 на ветке `feat/hardening-v3`)

> **Примечание о совместимости отчёта (`D7`):** разделы 1–4 выше сохранены без изменений как исторический отчёт релиза `v3.0.0` (со старыми именами `devinfra`). Актуальный релиз **`v3.1`** работает в изолированном пространстве имён **`host-vpn`** и поддерживает автоматическую zero-config миграцию с legacy `devinfra-vpn`.

| Этап | Коммит | Ключевой результат |
| :--- | :--- | :--- |
| **Stage 1** | `1635fea` (база `v3.0.2`) | Delta-аудит модульной базы: верифицировано **97 актуальных находок** (`73 STILL_OPEN` + `24 NEW_IN_V3`). |
| **Stage 2** | `937efb8` | Закрытие P0/P1 уязвимостей приватности, файрвола, TLS, `vpnstatus` и `diag`. |
| **Stage 3** | `4627ef1` | `locale_sync.py`, DNS/bootstrap-инварианты, `captive-portal`, нативный движок `nftables` и non-`systemd` шаблоны. |
| **Stage 4A** | `f8f8e18` | `scripts/check-browser-consistency.sh` (`vpn-ctl consistency`) и слой Browser Consistency. |
| **Stage 4B** | `c09b9bf` | Атомарная изоляция пространства имён `devinfra` → `host-vpn` с двухфазной zero-config миграцией. |
| **Stage 5** | ветка `feat/hardening-v3` | Паритет `nftables` в `hooks/host-vpn-sleep`, усиленный CI/V2-гейт (`157+` тестов) и 4-сценарный `V3_ACCEPTANCE.md`. |

### Stage 1 — Delta-аудит модульной базы `v3.0.2` (`1635fea`)
- Проведён полный факт-базированный delta-аудит модульного пакета `lib/ubuntu_vpn/`, bash-обвязки `lib/vpn-*.sh`, `install.sh`, `uninstall.sh`, `systemd/*` и `hooks/*` относительно требований `docs/vpn-architect-prompt.md`.
- Верифицированы **97 актуальных находок**: **`73 STILL_OPEN`** и **`24 NEW_IN_V3`**, которые были систематизированы и закрыты в Stages 2–5.

### Stage 2 — Закрытие P0/P1 уязвимостей (`937efb8`)
- **`D1` (`VPN_PROBE_NODES=0` по умолчанию):** отключён прямой `SO_MARK=255` пре-пробинг серверов подписки до запуска `sing-box`, чтобы не раскрывать список узлов ISP/DPI.
- **`D2` (`VPN_IPV6_MODE=block` по умолчанию):** `dns.strategy = "ipv4_only"`, правило `{"ip_version": 6, "action": "reject"}` в `route.rules` и ядерная блокировка IPv6 для исключения утечек.
- **`D4` (полная изоляция `vpnstatus`):** непривилегированный пользователь `vpnstatus` исключён из группы `systemd-journal` (включая активное удаление при апгрейде), не имеет вызовов `journalctl` и не читает `clash_secret`; дашборд `:9099` читает `0640 root:vpnstatus` `/run/host-vpn/status-snapshot.json` и `/var/log/host-vpn/sing-box.log`, а также `0644` `/run/host-vpn/status.env` (под `ProtectSystem=strict`, `InaccessiblePaths=-/etc/host-vpn -/var/lib/host-vpn`; основной `0644` `/var/lib/host-vpn/nodes.metrics.json` закрыт `InaccessiblePaths`, из `/run/host-vpn/` опционально читаются только синхронизированные несекретные кэши `nodes.metrics.json` / `ip_reputation_cache.json`).
- **`D6` (жёсткая блокировка 6 cloud/host metadata CIDRs):** адреса `169.254.169.254/32`, `169.254.170.2/32`, `169.254.169.250/32`, `169.254.169.253/32`, `fd00:ec2::254/128` и `100.100.100.200/32` отклоняются строго **выше** `fwmark 0xff`, `bootstrap`, `captive-portal`, LAN и Tailscale (с вычитанием из `route_exclude_address`, включая `100.100.100.200/32` из `100.64.0.0/10`).
- **Атомарный `iptables-restore` / `ip6tables-restore`:** переключение правил переведено на атомарную загрузку выделенных цепочек без окон утечки.
- **2-шаговый `VPN_SUB_SEND_HWID=auto` с защитой `nekobox`:** для обычных `https://` URL шаг 1 выполняется без `x-hwid`, шаг 2 с `Happ/...` + `x-hwid` запускается только по сигналу панели/UA/0 валидных узлов; `happ://...` стартуют с шага 2; профиль `nekobox` никогда не получает `x-hwid` даже при `hwid=on`.
- **Строгий TLS без pinless Xray-флагов:** флаги `disableSystemRoot` и `allowInsecureIfPinnedPeerCertificate` без реального непустого пина сертификата отклоняются при `VPN_ALLOW_INSECURE=0`.
- **Fail-closed `OnFailure` без `ExecStop=teardown`:** `host-vpn-killswitch.service` и `host-vpn-sing-box.service` используют `OnFailure=host-vpn-killswitch-failclosed.service` (lockdown только в выделенных цепочках/таблице, без `ExecStop=teardown` и без flush `OUTPUT`).
- **Защита `diag --out` от `/tmp` `chown`:** при записи отчёта по явному пути `--out <path>` fallback-смена владельца (при отсутствии `setfacl`) выполняется строго на самом файле (`0600`), никогда не затрагивая родительские директории вроде `/tmp`.

### Stage 3 — `locale_sync`, DNS/bootstrap-инварианты, `captive-portal`, нативный `nftables` и non-`systemd` шаблоны (`4627ef1`)
- **`lib/ubuntu_vpn/locale_sync.py`:** fail-soft синхронизация системной таймзоны (`VPN_SYNC_TIMEZONE=1`) и опциональной локали (`VPN_SYNC_LOCALE=0`) строго через `curl -4 --proxy socks5h://127.0.0.1:${VPN_MIXED_PORT}` (HTTPS-only, SSRF-guard, отказ в `direct`/`STOPPED`), однократный `0600` `O_NOFOLLOW` бэкап `locale_sync.orig.json`, сериализация `flock`, поддержка `systemd` (`timedatectl`/`localectl`) и fallback (`/etc/localtime` + `/run/host-vpn/locale.env`), автооткат при `stop`/`direct`/`teardown`/`uninstall`.
- **`route.default_domain_resolver: "dns-remote"` и инвариант bootstrap без петель:** весь трафик DNS перехватывается `hijack-dns` и уходит через `dns-remote`; прокси/detour/upstream outbound с **доменным именем** получает `"domain_resolver": "dns-direct"`, а с **литеральным IP** — строго без `domain_resolver`.
- **`VPN_TUN_AUTO_REDIRECT=0`:** `tun-in.auto_redirect` выключен по умолчанию для предсказуемой совместимости с `UFW`, `firewalld`, Docker и кастомными ядрами VM.
- **`vpn-ctl captive-portal`:** временное окно авторизации на публичном Wi-Fi (дефолт `180s`, жёсткий предел `600s`) с автоматическим закрытием `vpn-watchdog.sh` по истечении TTL / скачку часов / битому или осиротевшему lock-файлу; все 6 metadata CIDRs остаются жёстко заблокированы выше `captive-portal`.
- **Полный нативный движок `nftables`:** выделенная таблица `table inet host_vpn` (`priority filter - 10`, цепочки `output`, `forward`, `bootstrap`, `captive_portal`, `dns_nat`, `postrouting`, `mss_clamp`) без зависимости от `iptables`-обёрток.
- **Кросс-дистро шаблоны и `elogind`:** поставляются `init/openrc/*`, `init/runit/*` (включая early-boot `host-vpn-killswitch.sh`), `init/supervisor/host-vpn.conf` и установка sleep-хука в `elogind` (`system-sleep`). *(Примечание: `lib/ubuntu_vpn/redaction.py` продолжает обновлять convenience-симлинк `diag/latest`; в документации рекомендовано опираться на явный timestamped путь `diag-YYYYMMDD-HHMMSS/diag-report.txt` или `--out <path>`.)*

### Stage 4A (`f8f8e18`) & Stage 4B (`c09b9bf`) — Browser Consistency и изоляция `host-vpn`
- **Stage 4A (`f8f8e18`):** добавлен `scripts/check-browser-consistency.sh` (`vpn-ctl consistency [--json|--dry-run]`), выполняющий read-only проверку совпадения выходного GeoIP (строго через `socks5h`) с системными `timezone`, `locale`, DNS-настройками и `VPN_IPV6_MODE` (`MATCH` / `WARN` / `MISMATCH`); в `README.md` зафиксирована граница между сетевым/системным слоями и браузерным профилем (предпочтительны CDP/настройки профиля над хрупким JS-спуфингом, а также предупреждение про GNOME Automatic Time Zone / `geoclue`).
- **Stage 4B (`c09b9bf`):** выполнена атомарная изоляция пространства имён **`devinfra` → `host-vpn`**:
  - пути: `/etc/host-vpn`, `/var/lib/host-vpn`, `/run/host-vpn`, `/var/log/host-vpn`, `/usr/local/lib/host-vpn`;
  - файрвол: цепочки `HOSTVPN_*` и таблица `table inet host_vpn`;
  - сервисы, хуки и Polkit: `host-vpn-*`, `90-host-vpn`, `host-vpn-sleep`, `io.hostvpn.vpn.policy`;
  - безопасная двухфазная zero-config миграция в `install.sh`: `Step 3a` (копирование конфигов `0600` и state-файлов с отказом от симлинков и переписыванием путей `cache.db`) и `Step 10b` (остановка/удаление старых `devinfra-*`, хуков, Polkit и правил `DEVINFRA_*` / `table inet devinfra_vpn` **строго после** успешного прохождения `sync-config`, `sing-box check -c` и `vpn-ctl init`).

### Stage 5 — Финальная полировка, паритет `nftables` в sleep-хуке, CI/V2-гейт и плейбук `V3`
- **Паритет `nftables` в `hooks/host-vpn-sleep`:** проверка `verify_live_killswitch` перед `systemd-timesyncd try-restart` при выходе из сна распространена на нативный бэкенд `table inet host_vpn` наравне с `HOSTVPN_OUT` / `HOSTVPN_OUT6` (исключение NTP-утечки на `nftables`-хостах).
- **Усиленный CI/V2-гейт (`scripts/verify-all.sh`):** расширенный набор **`157+` автотестов** (`0 skipped`), проверка LF-only, `+x`, `bash -n`/`shellcheck`, `py_compile`/stdlib-only/`ruff`, инварианты Anti-Regression Contract, benchmark 1000 узлов из 2 подписок **`< 100 мс`** (SLO `< 250 мс`) и валидация конфигов реальным бинарником **`sing-box 1.12.8 check -c`**.
- **Обновлённый `V3_ACCEPTANCE.md`:** полностью переписан под `host-vpn` (`v3.1`) и структурирован по **4 целевым сценариям** (реальный Ubuntu-хост и zero-config миграция с `devinfra-vpn`, Ubuntu VM + SSH/LAN + Docker, публичный Wi-Fi с `captive-portal`, `locale_sync` + `consistency` + чистый профиль браузера).

### Актуальная граница `V2` vs `V3` (релиз `v3.1`)
1. **Подтверждено автоматически (`V2`):** модульный пакет `lib/ubuntu_vpn/`, bash-контроллер и хуки (включая паритет `nftables`), шаблоны `systemd`/`openrc`/`runit`/`supervisor`, двухфазная миграция `devinfra` → `host-vpn` в изолированных staging-rootfs, изоляция `vpnstatus`/`x-hwid`, `locale_sync`, `consistency`, `captive-portal`, канареечная редакция секретов, **`157+` автотестов (`0 skipped`)**, `< 100 мс` benchmark 1000 узлов и реальный `sing-box 1.12.8 check -c`. Живые `iptables`/`nftables`, TUN-интерфейс и `systemd` рабочего хоста в ходе разработки не затрагивались.
2. **Требует живой приёмки пользователем (`V3`) перед слиянием Draft PR в `main`:** прогон 4 сценариев из обновлённого [`V3_ACCEPTANCE.md`](V3_ACCEPTANCE.md) на реальной Ubuntu-машине/VM (включая апгрейд поверх `devinfra-vpn`, реальные подписки Happ/NekoBox, Docker/SSH/LAN, публичный Wi-Fi `captive-portal`, проверку `ipinfo.io`/`ipleak.net`/`dnsleaktest.com`/`whoerip.com` и откат таймзоны при `direct`/`stop`).
