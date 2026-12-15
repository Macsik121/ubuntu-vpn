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
