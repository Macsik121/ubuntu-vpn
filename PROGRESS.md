# `ubuntu-vpn` v3.0 — Autonomous Execution Tracker

STATUS: V2_COMPLETE
CURRENT_WAVE: Complete
BASELINE: v2.1.4

> **Правило для агента:** обновляй этот файл после каждого завершённого шага (`[ ]` → `[~]` → `[x]` или `[BLOCKED]`) перед `git commit`. Не переходи к следующей волне, пока все обязательные пункты текущей не отмечены `[x]` и `./scripts/verify-all.sh` не зелёный.

---

## Wave 0 (P0) — Страховочная сетка, золотые фикстуры и новый `vpn-ctl diag`
- [x] **W0.1** Создать золотой набор анонимизированных фикстур в `tests/fixtures/` (`happ_xray_pinned.json`, `happ_hwid_notice.txt`, `nekobox_base64.txt`, `nekobox_plain.txt`, `singbox_sub.json`, `adversarial_payloads.txt`) и покрыть их unit-тестами.
- [x] **W0.2** Добавить реальную валидацию `sing-box check -c` в `tests/` и `.github/workflows/ci.yml` (pinned `sing-box 1.12.8` с SHA256; локально кэшировать в `.tools/sing-box` если доступен интернет) + `ruff`/`shellcheck` в CI.
- [x] **W0.3** Переработать `lib/vpn-diag.sh`: автосохранение в `/var/log/devinfra-vpn/diag/diag-YYYYMMDD-HHMMSS/diag-report.txt` (+ symlink `latest`, без `sudo` — `~/.local/state/ubuntu-vpn/diag/`), ротация последних 10, `O_NOFOLLOW` + `0600` + безопасная выдача чтения `$SUDO_USER`, сбор 7 шагов + `journalctl` 4 юнитов + redacted `vpn.env`/`config.active.json`/`ip route`/`iptables -S DEVINFRA_*`, двухслойная редакция + канареечный unit-тест, флаги `--fast` (по умолчанию, ≤ 5 с), `--full` (параллельный `ping`), `--no-save`, `--out`.
- [x] **W0.4** Добавить команду `vpn-ctl logs [sing-box|updater|watchdog|status|all] [-n N] [-f] [--save]` через единый фильтр редакции + тесты.

## Wave 1 (P0) — Межпроцессная синхронизация (`flock`) и Strangler Fig рефакторинг
- [x] **W1.1** Ввести `lib/ubuntu_vpn/locking.py` (`fcntl.flock`: `/run/devinfra-vpn/ctl.lock` и `/run/devinfra-vpn/metrics.lock`) и перевести `bootstrap-allow` / `DEVINFRA_BS` на пакетный список хостов (единый revoke в `finally`) + тесты на отсутствие гонки.
- [x] **W1.2** Выделить модули `lib/ubuntu_vpn/` (`config.py`, `redaction.py`, `fetcher.py`, `parsers/`, `builder.py`, `prober.py`, `reputation.py`, `catalog.py`, `cli.py`) по Strangler Fig с сохранением `lib/vpn-sub-updater.py` как совместимого shim-фасада (все старые тесты и `systemd`-юниты зелёные).
- [x] **W1.3** Облегчить `lib/vpn-ctl.sh`: вынести встроенные `python3 - <<'PYEOF'` блоки в `ubuntu_vpn.cli`, оставив в Bash тонкий системный слой (`root`, `flock`, `iptables`, `ip`, `systemctl`, `resolvectl`).
- [x] **W1.4** Обновить `install.sh` и `uninstall.sh` для установки/удаления пакета `lib/ubuntu_vpn/` целиком (с очисткой устаревших файлов) + тесты на dry-run / staging install.

## Wave 2 (P0) — Первоклассная мультиподписка (Happ + NekoBox одновременно)
- [x] **W2.1** Реализовать Sources Registry (`/etc/devinfra-vpn/subscriptions.conf` и/или `VPN_SUBSCRIPTION_URLS`) с 100% обратной совместимостью со старым `VPN_SUBSCRIPTION_URL` (zero-config upgrade) и `schema_version` во всех JSON state-файлах.
- [x] **W2.2** Реализовать per-source профили (`auto|happ|nekobox|singbox|xray`, `hwid=on|off`, `pinned_tls_compat=on|off`, `allow_insecure=0|1`) со строгой изоляцией `x-hwid` (никогда не слать на `nekobox`/чужие домены) + unit-тесты на утечку заголовков.
- [x] **W2.3** Реализовать отказоустойчивый параллельный fetch всех источников в едином пакетном `bootstrap-allow` окне + кэш успешного `(UA, format)` по домену (`sources.state.json`) + fallback на последний валидный кэш упавшего источника.
- [x] **W2.4** Ввести стабильный `node_id`, метку источника (`[happ]`/`[nekobox]`), дисэмбигуацию коллизий тегов, фильтр `--source <name>` в `list`/`urltest`/`select`, детальную сводку причин отсева (`skipped_xhttp`, `skipped_insecure`, ...) и проверку `export-uris` для NekoBox.

## Wave 3 (P0) — Производительность `urltest`, `select`, `status`, `watchdog`
- [x] **W3.1** Оптимизировать `vpn-ctl urltest`: 2-фазный конвейер (быстрый TCP+DNS фильтр → ephemeral `sing-box` с VM-safe concurrency `12–16` и адаптивным снижением при серии таймаутов), живой прогресс-бар в `stderr`, корректный `SIGINT` с сохранением частичных метрик.
- [x] **W3.2** Реализовать дисковый TTL-кэш IP-репутации (`ip_reputation_cache.json`, `schema_version: 1`) с жёстким разделением `kind: "entry_ip"` (TTL 24 ч) и `kind: "exit_ip"` (TTL 72 ч, честная метка `*`) + unit-тесты.
- [x] **W3.3** Оптимизировать `vpn-ctl select`: объединить `preflight + activate` в один вызов `ubuntu_vpn.cli` (честный цикл `preflight -> atomic write -> 1 быстрый рестарт -> параллельный live-чек`, без hot-swap) + добавить `sudo vpn-ctl select --best [--no-lte] [--clean] [--source <name>]`.
- [x] **W3.4** Сделать `vpn-ctl status` строго offline (`< 0.3 с`) + добавить `vpn-ctl status --refresh`; перевести `vpn-watchdog.sh` на параллельный probe (`--connect-timeout 2 --max-time 4`) + экспоненциальный backoff; обновить `vpn-status-server.py` (`:9099`) для отображения источника и кэш-метрик.

## Wave 4 (P1–P2) — Жизненный цикл, надёжность и финальные гейты
- [x] **W4.1** Усилить `install.sh`: повторное использование установленного `sing-box` с проверкой SHA256, бэкап `lib/` и state-файлов перед апгрейдом, автоматический откат при ошибке `sing-box check` или `vpn-ctl init`.
- [x] **W4.2** Проверить и усилить `hooks/devinfra-vpn-sleep`, `hooks/90-devinfra-vpn`, `rp_filter=2` и авторотацию кэшей (`cache.db`, `diag/`).
- [x] **W4.3** Добавить benchmark-тест (парсинг + дедупликация + фильтрация 1000 узлов из 2 подписок `< 250 мс`) и проверить, что `./scripts/verify-all.sh` включает все новые гейты.

## Final — Документация, релизный отчёт и закрытие
- [x] **F1** Обновить `CHANGELOG.md` (запись `[3.0.0]`) и `README.md` (мультиподписка, `vpn-ctl diag`, `vpn-ctl logs`, `select --best`, `status --refresh`).
- [x] **F2** Создать `FINAL_REPORT.md` (итоги по всем волнам + результаты `./scripts/verify-all.sh`) и `V3_ACCEPTANCE.md` (5-командный smoke-чеклист для живой проверки на Ubuntu VM).
- [x] **F3** Прогнать финальный `./scripts/verify-all.sh`, сменить заголовок выше на `STATUS: V2_COMPLETE` и сделать финальный коммит.

---

## Gate History
| Дата (UTC) | Шаг | Результат `./scripts/verify-all.sh` | Коммит |
| :--- | :--- | :--- | :--- |
| baseline | v2.1.4 | PASS (initial baseline) | baseline |
| 2026-12-14 | W0.1 | PASS (PASS=7, WARN=0, FAIL=0; 39 tests) | wave0(w0.1) |
| 2026-12-14 | W0.2 | PASS (PASS=7, WARN=0, FAIL=0; 41 tests, live sing-box check) | wave0(w0.2) |
| 2026-12-14 | W0.3 | PASS (PASS=7, WARN=0, FAIL=0; 43 tests, canary redaction + O_NOFOLLOW) | wave0(w0.3) |
| 2026-12-14 | W0.4 | PASS (PASS=7, WARN=0, FAIL=0; 44 tests, redacted vpn-ctl logs) | wave0(w0.4) |
| 2026-12-14 | W1.1 | PASS (PASS=7, WARN=0, FAIL=0; 47 tests, flock + batch bootstrap-allow) | wave1(w1.1) |
| 2026-12-14 | W1.2 | PASS (PASS=7, WARN=0, FAIL=0; 50 tests, 13-module package + 105-line shim) | wave1(w1.2) |
| 2026-12-14 | W1.3 | PASS (PASS=7, WARN=0, FAIL=0; 55 tests, 0 heredocs in vpn-ctl.sh) | wave1(w1.3) |
| 2026-12-14 | W1.4 | PASS (PASS=7, WARN=0, FAIL=0; 57 tests, staging install/uninstall) | wave1(w1.4) |
| 2026-12-14 | W2.1 | PASS (PASS=7, WARN=0, FAIL=0; 59 tests, Sources Registry + schema_version) | wave2(w2.1) |
| 2026-12-14 | W2.2 | PASS (PASS=7, WARN=0, FAIL=0; 61 tests, per-source profiles + x-hwid isolation) | wave2(w2.2) |
| 2026-12-15 | W2.3 | PASS (PASS=7, WARN=0, FAIL=0; 62 tests, parallel multi-sub fetch + UA/fallback caches) | wave2(w2.3) |
| 2026-12-15 | W2.4 | PASS (PASS=7, WARN=0, FAIL=0; 64 tests, node_id + --source filter + NekoBox URI export) | wave2(w2.4) |
| 2026-12-15 | W3.1 | PASS (PASS=7, WARN=0, FAIL=0; 66 tests, 2-phase urltest + adaptive VM NAT concurrency + SIGINT) | wave3(w3.1) |
| 2026-12-15 | W3.2 | PASS (PASS=7, WARN=0, FAIL=0; 67 tests, disk TTL ip_reputation_cache.json entry_ip/exit_ip) | wave3(w3.2) |
| 2026-12-15 | W3.3 | PASS (PASS=7, WARN=0, FAIL=0; 69 tests, single-process preflight+activate + select --best) | wave3(w3.3) |
| 2026-12-15 | W3.4 | PASS (PASS=7, WARN=0, FAIL=0; 72 tests, <0.3s offline status + parallel watchdog backoff + :9099 cache) | wave3(w3.4) |
| 2026-12-15 | W4.1 | PASS (PASS=7, WARN=0, FAIL=0; 74 tests, SHA256 sing-box reuse + pre-upgrade backup & rollback) | wave4(w4.1) |
| 2026-12-15 | W4.2 | PASS (PASS=7, WARN=0, FAIL=0; 76 tests, hardened sleep/NM hooks + bridge rp_filter=2 + cache rotation) | wave4(w4.2) |
| 2026-12-15 | W4.3 | PASS (PASS=7, WARN=0, FAIL=0; 78 tests, 1000-node 2-sub benchmark ~52ms < 250ms SLO) | wave4(w4.3) |
| 2026-12-15 | F1 | PASS (PASS=7, WARN=0, FAIL=0; 78 tests, CHANGELOG.md & README.md updated for v3.0.0) | docs(v3.0.0) |
| 2026-12-15 | F2 | PASS (PASS=7, WARN=0, FAIL=0; 78 tests, FINAL_REPORT.md & V3_ACCEPTANCE.md added) | docs(v3.0.0) |
| 2026-12-15 | F3 | PASS (PASS=7, WARN=0, FAIL=0; 78 tests, real sing-box 1.12.8 check, STATUS: V2_COMPLETE) | release(v3.0.0) |
| 2026-12-16 | CI | PASS (PASS=7, WARN=0, FAIL=0; 79 tests, ruff.toml + Ruff E4/E7/E9/F AST audit + load-safe SLO gates) | ci(v3.0.0) |

## Blockers
*(Пока нет. Заполняется только при срабатывании Circuit Breaker после 3 попыток.)*
