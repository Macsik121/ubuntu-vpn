# Единый промпт передачи контекста (`ubuntu-vpn` — продолжение с `v3.0.1`, коммит `b8ac7f0`)

> **Как использовать:** скопируй содержимое этого файла (или передай сам файл) первым сообщением в новое контекстное окно Antigravity вместе с кодовой базой `ubuntu-vpn`. Вся необходимая история, точные пути, коммиты, результаты живых прогонов и следующий шаг зафиксированы ниже без потери деталей.

---

## 1. Твоя задача и порядок старта

Ты продолжаешь инженерную работу над проектом **`ubuntu-vpn`** ровно с той точки, на которой остановилась предыдущая сессия (после релиза `v3.0.0`, обновления кросс-платформенной архитектуры и серии исправлений надёжности серверов `v3.0.1`).

**Стартовая последовательность в новом окне:**
1. Прочитай `AGENTS.md`, `docs/ROADMAP.md` и `PROGRESS.md` (обязательно по `AGENTS.md` §1).
2. Проверь текущее состояние обоих локальных каталогов (`git status -s`, `git log --oneline -5`).
3. **Не выдумывай догадки о живой подписке вслепую:** переходи сразу к **Шагу 1 из раздела 6** (запроси у пользователя вывод уже подготовленного безопасного диагностического скрипта `~/ubuntu-vpn/diagnostics/sub_structure_diag.py` и, при желании, тест `--force` на одном `TCP-OK?` узле), а затем реализуй точные исправления по фактам вывода через TDD + обязательный гейт `REQUIRE_SINGBOX_CHECK=1 ./scripts/verify-all.sh --strict-lint`.

---

## 2. Точная карта окружения, репозиториев и Git-состояния

### Локальные рабочие директории на этой Ubuntu VirtualBox VM (`osboxes`)
1. **`/home/osboxes/Downloads/ubuntu-vpn`** — основная рабочая директория разработки и коммитов (`CWD`).
   - Текущая ветка и коммит: **`main` @ `b8ac7f0`**.
   - Remote: `origin = https://github.com/Macsik121/ubuntu-vpn`.
   - **НЕ трогать и НЕ коммитить** неотслеживаемые личные/локальные файлы:
     - `work-for-14-12-2026.txt`
     - `HANDOFF_PROMPT.md`
2. **`/home/osboxes/ubuntu-vpn`** — рабочая директория деплоя, из которой пользователь запускает `sudo ./install.sh`.
   - Синхронизирована fast-forward из `Downloads/ubuntu-vpn`: **`main` @ `b8ac7f0`** (полностью идентична по отслеживаемым файлам).
   - **После каждого коммита** в `/home/osboxes/Downloads/ubuntu-vpn` обязательно синхронизировать:
     ```bash
     git -C /home/osboxes/ubuntu-vpn pull --ff-only /home/osboxes/Downloads/ubuntu-vpn main
     ```
   - **НЕ трогать и НЕ коммитить** неотслеживаемые файлы:
     - `work-for-15-12-2026.txt`
     - `HANDOFF_PROMPT.md`
     - `diagnostics/sub_structure_diag.py` (`diagnostics/` уже в `.gitignore`)
3. **Статус `origin/main` (GitHub):**
   - Коммиты `79c64d5`, `46a5cb2`, `b8ac7f0` (и ветка в `Downloads`) **локальные и НЕ запушены на GitHub** (`origin/main` в `~/ubuntu-vpn` на `dd511ec`). Пушить в `origin` **только по явной просьбе пользователя**.

### Установленные системные пути на хосте
- Библиотеки и ядро: `/usr/local/lib/devinfra-vpn/` (`sing-box 1.12.8`, `ubuntu_vpn/`, `vpn-ctl.sh`, `adapters.sh`, `vpn-watchdog.sh`, `vpn-diag.sh`, `vpn-sub-updater.py`, `vpn-status-server.py`).
- Конфиг подписки: `/etc/devinfra-vpn/vpn.env` (доступен только `root`, содержит секретную ссылку подписки — **никогда не печатать и не логировать**).
- Состояние: `/var/lib/devinfra-vpn/` (`nodes.catalog.json`, `nodes.metrics.json`, `selected_node`, `sources.state.json`, `sources.cache.json`, `ip_reputation_cache.json`; права `0600`, метрики `0644`).
- Рантайм: `/run/devinfra-vpn/` (`state`, `mode`, `selected_node`, `clash_secret`, `ctl.lock`, `metrics.lock`, `active_node.json`).
- **Важно:** последний `sudo ./install.sh` пользователь запускал на коммите **`46a5cb2`**. Последний коммит **`b8ac7f0`** уже в `~/ubuntu-vpn`, но **ещё не переустановлен** в `/usr/local/lib/devinfra-vpn/`.

### Технические особенности песочницы и тестового гейта
- Внутри Standard Sandbox Mode (`BypassSandbox: false`) каталог `.git` доступен только на чтение — операции `git add` / `git commit` / `git pull` нужно запускать отдельно с `BypassSandbox: true`, а все тесты, Python/Bash проверки и `./scripts/verify-all.sh` — строго в песочнице (`BypassSandbox: false`).
- **Обязательный автоматический гейт (V2):**
  ```bash
  REQUIRE_SINGBOX_CHECK=1 ./scripts/verify-all.sh --strict-lint
  ```
  - Последний подтверждённый прогон на `b8ac7f0`: **`exit 0`**, **`GATE SUMMARY: PASS=7 | WARN=0 | FAIL=0`**, **86 тестов OK** (LF-only, `+x`, `bash -n`, `shellcheck -S error`, `py_compile` + stdlib-only, `ruff check --config ruff.toml`, Anti-Regression Contract, `unittest`, реальный `.tools/sing-box` `1.12.8 check -c`).
- **Известная особенность под высокой нагрузкой VM:** тест `test_vpn_diag_autosave_bundle_canary_rotation_and_fast_slo` (`tests/test_wave0_diag_and_logs.py`) проверяет `cpu_elapsed < 5.0s`. При пиковой нагрузке на VM (`load average` 7–23) он иногда даёт 5.4–9.2 s CPU и падает как flake, а при нормальной нагрузке проходит стабильно.

---

## 3. Непреложные правила (`AGENTS.md` — 8 Красных линий)

Ни при каких обстоятельствах нельзя нарушать ни одну из 8 Красных линий:
1. **Zero silent failover:** `VPN_AUTO_FAILOVER=0` и `VPN_SINGLE_NODE_MODE=1` по умолчанию.
2. **No `direct` in `proxy-select`:** прямой выход через ISP допустим ТОЛЬКО через явный `sudo vpn-ctl direct` (даже `sudo vpn-ctl select direct --force` обязан падать с ошибкой).
3. **Host-safe firewall:** работать строго внутри цепочек `DEVINFRA_*`; НИКОГДА не вызывать `iptables -F OUTPUT` или `ip6tables -F OUTPUT`.
4. **Strict TLS default:** отвергать неподписанный `allowInsecure: true` при `VPN_ALLOW_INSECURE=0` (исключение ТОЛЬКО для явного Xray-пиннинга сертификата при `pinned_tls_compat=on`).
5. **HWID isolation:** отправлять `x-hwid` / `x-device-*` ТОЛЬКО источникам с `hwid=on` или `profile=happ`; НИКОГДА не слать HWID на `nekobox` и произвольные домены.
6. **Zero external Python dependencies:** строго Python 3.10+ stdlib (никакого `pip` и `venv`).
7. **Zero-config upgrade & permissions:** существующий `/etc/devinfra-vpn/vpn.env` продолжает работать после `sudo ./install.sh` без ручных правок; права `0600` на секреты/каталог/HWID, `0644` на метрики, LF-only, `+x` (`0755`) на все исполняемые скрипты.
8. **Strangler Fig compatibility:** сохранять `lib/vpn-sub-updater.py` рабочим shim-фасадом, сохранять совместимость `systemd/*.service`, `install.sh`, `uninstall.sh` и всех тестов на каждом коммите.

**Out of Scope (строго не добавлять):** Clash/Mihomo YAML, GUI-приложения, сторонние `pip`-пакеты.
**Язык и честность:** код, комментарии, CLI-сообщения, тесты, git-коммиты — на **английском**; ответы пользователю и заметки — на **русском**. Всегда чётко разделять `V2` (проверено автоматически) и `V3` (живая Ubuntu VM с TUN/iptables/подпиской). Не заявлять прохождение проверки без реального вывода команды в текущей сессии.

---

## 4. Полный итог выполненной работы (история коммитов на `main`)

| Коммит | Версия / Область | Что сделано и проверено |
|---|---|---|
| `0f056ae` | `v3.0.0` (Waves 0→4) | Завершены все волны `docs/ROADMAP.md` (`PROGRESS.md` → `STATUS: V2_COMPLETE`): золотые фикстуры, `vpn-ctl diag` + `logs` с 2-слойной редакцией, `fcntl.flock` (`ctl.lock`/`metrics.lock`), пакет `lib/ubuntu_vpn/` (Strangler Fig), мультиподписки с изоляцией `x-hwid`, 2-фазный `urltest`, TTL-кэш IP-репутации, `select --best`, offline `status`, автооткат `install.sh`, бенчмарк 1000 узлов `< 250 ms`, `FINAL_REPORT.md`, `V3_ACCEPTANCE.md`. |
| `b755612` | CI / Lint | Добавлен `ruff.toml`, очищены неиспользуемые импорты, усилены тайминговые тесты для CI. |
| `dd511ec` | Cross-Linux & Android | Полностью обновлены [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) и [`docs/ARCHITECTURE.ru.md`](docs/ARCHITECTURE.ru.md) под `v3.0`: гексагональная архитектура + 6 портов ОС (покрытие 95–99% Linux-дистрибутивов: Ubuntu/Debian, ALT Linux, RHEL/Fedora/SELinux, Arch/Gentoo, Immutable/Silverblue/SteamOS/NixOS, Alpine/Void/Devuan без systemd, OpenWrt/Entware, WSL2, Android Non-Root `VpnService` / Root Magisk/KernelSU / Termux). |
| `79c64d5` | `v3.0.1` — Надёжность Happ/Xray | Реализован согласованный план улучшения выбора серверов (`tests/test_server_reliability.py`, +6 тестов):<br>• `parsers/xray_json.py`, `parsers/__init__.py`, `catalog.py`, `builder.py`: трансляция внутридокументных Xray `streamSettings.sockopt.dialerProxy` цепочек в `sing-box 1.12.8` `detour` (`materialize_node_with_detours`, служебные `__detour_*` вне `proxy-select`/`auto-proxy`; ссылки на `freedom` сейчас пропускаются); полный wire-level `_node_connection_signature` и `compute_node_id` (`pbk`, `sid`, `flow`, `transport.type`, `Host`, `max_early_data`, `tls.insecure`, `utls.fingerprint`, `detour_chain`, инвариантность к переименованию `tag`).<br>• `parsers/uris.py`, `parsers/xray_json.py`, `redaction.py`: запрет записи голого IPv4/IPv6 в `tls.server_name` (RFC 6066); поддержка Xray v26 `pcs`/`vcn` при `allow_pinned_tls_compat=True` (плюс редакция `pcs`); `flow` при `type=raw` (`xtls-rprx-vision-udp443` → `xtls-rprx-vision`); нормализация `fp=` во всех URI; конвертация WebSocket `/path?ed=2048` в `max_early_data` + `Sec-WebSocket-Protocol`.<br>• `prober.py`, `reputation.py`: 2-попыточный TCP pre-probe входного хопа (`_get_entry_hop_node`, 2.2–2.5 с), быстрый маркированный UDP DNS (`1.1.1.1`/`8.8.8.8`) в ephemeral `sing-box`, авто-фоллбэк L7 (`gstatic.com/generate_204` → `cp.cloudflare.com/generate_204`), классификатор `stderr` `sing-box` (`_classify_singbox_stderr_error`), бейдж `TCP-OK?` для `probe_stage == "tcp_only"`.<br>• `ctl.py`, `cli.py`, `vpn-ctl.sh`, `vpn-watchdog.sh`: 2-волновой 3-endpoint `cmd_probe_egress`, ручной режим `sudo vpn-ctl select <num|tag> --force` (`--no-preflight`) + `VPN_SELECT_SOFT_PREFLIGHT=0|1`, безусловный сброс `state=UP` после успешного `select`, неблокирующая проверка `ctl.lock` в `vpn-watchdog.sh`, анти-флаппинг `DEGRADED_NO_EGRESS` только при `FAIL_STREAK >= 2` (`sb=1 && tun=1`), popup `"Connection Restored"` только после реального алерта (`OUTAGE_ALERT_SENT=1` при `FAIL_STREAK >= 4`). |
| `46a5cb2` | `v3.0.1` — Фикс VM NAT step-down | Исправлен баг, выявленный первым живым `urltest`: при срабатывании VM NAT saturation guard (`14 -> 8 -> 4`) таймауты из перегруженной волны больше не записываются слепо как `TIMEOUT`/`TCP-OK?`, а перепроверяются один раз на сниженной параллельности; шаг снижения сохраняется между 40-узловыми батчами (`concurrency_state`), а прогресс-бар показывает фактическое `c=`. Добавлен 7-й тест в `tests/test_server_reliability.py` (всего **86 тестов**). |
| `b8ac7f0` | `v3.0.1` — Диагностика `last_error` в `urltest` | В `_classify_singbox_stderr_error` добавлен параметр `require_scope` (в многоузловых батчах ошибка приписывается только узлу, чей `[alias]` упомянут в строке `stderr`, чтобы не загрязнять чужие узлы), а `urltest_catalog_nodes` теперь передаёт `errors_out=l7_errors` и сохраняет `last_error` в `nodes.metrics.json` для `tcp_only` узлов. Прошёл полный гейт (`PASS=7 | WARN=0 | FAIL=0`, 86 тестов). **Ещё не установлен через `sudo ./install.sh`.** |

> **Важно про статические инварианты тестов:** `tests/test_host_vpn.py::test_v214_zero_downtime_preflight_and_fast_select` проверяет, что в `lib/vpn-ctl.sh` строка `--preflight` встречается раньше `--activate`, а в связке `vpn-ctl.sh + ctl.py` присутствуют оба вызова `ThreadPoolExecutor(max_workers=2)` и `ThreadPoolExecutor(max_workers=3)`. Не ломать эти инварианты при правках!

---

## 5. Точка остановки: результаты живых прогонов (V3) и нерешённые загадки

### Актуальная подписка пользователя
- Источник: **Happ-only** подписка `https://allvsub.cc/<redacted>`, формат **`xray-json`** (НЕ старая декабрьская подписка на 626 серверов!).
- До `v3.0.1`: `total=182`, `catalog=81`, `skipped_dup=101`, `pinned_tls_compat=107`.
- После `v3.0.1` (`79c64d5`):
  ```text
  Parsed subscription (xray-json): total=182 catalog=91 (lte=0) active_outbounds=1 default=Авто Gemini-3 pin_mode=MANUAL pinned_tls_compat=107 skipped_insecure=0 skipped_ssrf=0 skipped_invalid=0 skipped_unsupported=0 skipped_filtered=0 skipped_dup=91
  ```
  (+10 серверов восстановлено в каталог; `skipped_dup=91` — **ровно половина** от `total=182`!)

### Живой прогон `sudo vpn-ctl urltest` на коммите `46a5cb2`
```text
[urltest] Phase 1/2 TCP+DNS pre-filter: 91/91 (79 alive, 12 filtered)
[urltest] Phase 2/2 L7 sing-box (c=14): 2/79 (2 reachable)
[urltest] VM NAT saturation guard: stepping down concurrency 14 -> 8 (re-testing 12 servers from the saturated wave)
[urltest] Phase 2/2 L7 sing-box (c=8): 50/79 (28 reachable)
[urltest] VM NAT saturation guard: stepping down concurrency 8 -> 4 (re-testing 6 servers from the saturated wave)
[urltest] Phase 2/2 L7 sing-box (c=4): 79/79 (39 reachable)
[vpn-ctl] Done (l7-urltest): 39/91 reachable | IP checked: 91/91 | 7 CLEAN (non-VPN/non-hosting)
```
- **Что улучшилось:** задержка на живых узлах стала ровной и реалистичной (`160–715 ms` вместо прежних `380–2400 ms` при перегрузке NAT). Все 7 `CLEAN*` узлов (`#12 Авто Gemini-3 160ms`, `#5 Авто-3 187ms`, `#22 Дарвин ВПН Турбо-3 205ms`, `#20 Дарвин ВПН Турбо 210ms`, `#25 Soda VPN Авто 213ms`, `#35 BlancVPN Австрия 321ms`, `#41 Bebra VPN США 490ms`) и 32 `VPN/HOSTING` / `VPN/PROXY` / `PROXY/VPN*` стабильно работают.
- **Главная нерешённая проблема:** **40 из 79 TCP-живых серверов (`79 - 39 = 40`) стабильно остаются в статусе `TCP-OK?`** даже после снижения параллельности до `c=4` и повторной проверки перегруженных волн!
  - Это **НЕ** случайные сетевые просадки и **НЕ** перегрузка VM NAT — отказы строго сгруппированы по конкретным провайдерам/странам:
    - `#1, #2` (`YouTube без рекламы Авто / -2`)
    - `#4, #6, #7, #8 (CLEAN), #9` (`Авто-2/4/5/6/7`)
    - `#10, #11, #13` (`Авто Gemini / -2 / -4`) — ранее в `journalctl` на `#13 Авто Gemini-4` было **296 ошибок `x509: certificate signed by unknown authority`**!
    - `#14, #16 (CLEAN* ранее!), #18, #19` (`Дарвин ВПН Авто / -3 / -5 / -6`)
    - `#23, #24, #27, #29 (CLEAN)` (`Дарвин ВПН Турбо-4/5`, `Soda VPN Авто-3`, `ALL VPN Turbo Авто-2`)
    - **Все 4 Швейцарии** (`#49–52`), **Нидерланды** (`#53`), **вся живая Индия** (`#56, #58, #60`), **Япония** (`#57, #61`), **почти вся Германия** (`#55, #64, #68, #71, #73, #77, #79, #81, #83, #85`), `#78 VPNUS UK`, `#90 Soda Швеция`.

### Главные гипотезы, которые нужно проверить фактами в первую очередь
1. **Гипотеза A (приоритет №1) — Xray `freedom` TLS-фрагментация / noises (`sockopt.dialerProxy -> freedom[fragment]`):**
   - В Happ-конфигах (`xray-json`) часто используется `dialerProxy` на вспомогательный `freedom`-outbound с `settings.fragment` (`packets`, `length`, `interval`) и/или `noises` для обхода DPI.
   - Сейчас `lib/ubuntu_vpn/parsers/__init__.py` пропускает `freedom` (`_XRAY_SKIP_PROTOS = {"freedom", "blackhole", "dns", "loopback", ""}`) и игнорирует такой `dialerProxy`, из-за чего `sing-box` подключается без фрагментации, и DPI сбрасывает/вешает TLS handshake (`TCP-OK?` при живом TCP).
   - **Уже подтверждено на бинарнике `.tools/sing-box` (1.12.8):** `sing-box 1.12.8` нативно поддерживает поля `tls.fragment: true`, `tls.fragment_fallback_delay: "500ms"`, `tls.record_fragment: true` (`sing-box check -c` вернул `FRAG_OK`).
2. **Гипотеза B — Почему `skipped_dup=91` (ровно 50% от `total=182`):**
   - Либо каждый из 91 сервера реально продублирован в подписке в двух группах (например, «Авто» + конкретная страна/провайдер) — тогда отсев корректен;
   - Либо два документа на один `(host, port)` различаются параметром Xray, который пока не парсится и не входит в `_node_connection_signature` (например, `freedom[fragment]`, `mux`, `sockopt`, `vless encryption != none`, `routing.balancers`, `observatory`, `xhttp`).
3. **Гипотеза C — TLS/x509/Reality/VLESS-encryption/ALPN/xhttp расхождения на 40 `TCP-OK?` узлах:**
   - Могут встречаться специфические ключи в `tlsSettings` / `realitySettings`, нестандартный `VLESS encryption` (Xray v25/v26), `mux`, `alpn`, `spiderX` или самоподписанные сертификаты без совпавшего ключа пиннинга (как было с `#13 Авто Gemini-4`).
4. **Гипотеза D — Блокировка синтетического `generate_204` при живом туннеле:**
   - Проверяется ручным переключением `sudo vpn-ctl select <N> --force` на одном из `TCP-OK?` узлов (например, `#16` или `#55`) и проверкой реального HTTPS-трафика.
5. **Попутный мелкий UX-баг (зафиксирован в выводе пользователя):**
   - Вызов `vpn-ctl list` без `sudo` после `uninstall.sh && install.sh` выдал `[vpn-ctl] ERROR: Clash API secret not readable (/run/devinfra-vpn/clash_secret). Try: sudo vpn-ctl list`. Стоит проверить, нужен ли `clash_secret` для оффлайн-вывода каталога в `vpn-ctl list`, или как сделать поведение чище.

---

## 6. Точный план действий в новом контекстном окне

### Шаг 1 — Получить структуру живой подписки и реальные ошибки `sing-box` для `TCP-OK?` узлов
Безопасный read-only скрипт **уже написан, синтаксически проверен (`SYNTAX_OK`) и сохранён по короткому пути** (не переносится в терминале, gitignored):
- Путь: `/home/osboxes/ubuntu-vpn/diagnostics/sub_structure_diag.py`
- Что делает:
  - читает `/etc/devinfra-vpn/vpn.env`, забирает подписку через `ubuntu_vpn.sources`,
  - выводит **только структуру** каждого Xray-документа (`protocol/network/security`, `tlsSettings`/`realitySettings` доп. ключи, `freedom[fragment/noises]`, `mux`, `dialerProxy->target`, `sockopt`, `balancers`, `observatory`, `xhttp`, non-`none` `encryption`, 6-символьный хэш `(address, port)` — **ни одного хоста, IP, UUID, ключа, `sid` или URL**),
  - считает `endpoint_hashes_total`, `repeated_endpoint_hashes`, `unique_signatures`,
  - берёт до 10 распределённых по каталогу `TCP-OK?` узлов, печатает их сконвертированную форму `sing-box` и прогоняет одиночный `preflight_catalog_node(..., timeout_ms=6000)` с реальным `sing-box`, печатая точную строку `err`.

**Попроси пользователя выполнить на Ubuntu VM:**
```bash
cd ~/ubuntu-vpn && sudo ./install.sh
sudo python3 ~/ubuntu-vpn/diagnostics/sub_structure_diag.py
```
*(Опционально для проверки Гипотезы D: `sudo vpn-ctl select 16 --force && curl -4 -sS --max-time 6 https://ifconfig.me`.)*

### Шаг 2 — Точечная реализация по результатам диагностики (TDD + Red Lines)
В зависимости от того, что покажет вывод `sub_structure_diag.py`:
- **Если подтвердится `dialerProxy -> freedom[fragment]`:**
  1. В `lib/ubuntu_vpn/parsers/__init__.py` и `lib/ubuntu_vpn/parsers/xray_json.py` извлекать параметры `freedom.settings.fragment` (и при наличии `dialerProxy` на `freedom[fragment]`) транслировать их в `node["tls"]["fragment"] = True`, `node["tls"]["fragment_fallback_delay"]` / `record_fragment` (проверить схему `sing-box 1.12.8` через `.tools/sing-box check -c` на VLESS+TLS и VLESS+Reality!).
  2. Включить `tls.fragment` / `tls.record_fragment` в `_node_connection_signature` и `compute_node_id` (чтобы варианты с фрагментацией и без не склеивались как ложные дубликаты).
  3. Добавить unit + real `sing-box check -c` тесты в `tests/test_server_reliability.py`.
- **Если выявятся `x509` / новые ключи пиннинга / `alpn` / `utls` / `reality` / `xhttp` / `mux` / `vless encryption`:**
  - Реализовать точечную поддержку (строго соблюдая Красную линию №4 по TLS и все остальные Red Lines), либо — если протокол/фича объективно не поддерживается `sing-box 1.12.8` (например, Xray `xhttp` или постквантовый VLESS encryption) — явно классифицировать причину (`skipped_xhttp` / понятный `last_error` в `vpn-ctl list` / `preflight`), чтобы пользователь точно знал, почему узел не работает.
- **Если подтвердится баг с `vpn-ctl list` без `sudo`:** поправить и покрыть тестом.

### Шаг 3 — Обязательная верификация, коммит, синхронизация и V3-приёмка
1. Прогнать полный V2-гейт в `/home/osboxes/Downloads/ubuntu-vpn`:
   ```bash
   REQUIRE_SINGBOX_CHECK=1 ./scripts/verify-all.sh --strict-lint
   ```
   Убедиться в `exit 0` и `GATE SUMMARY: PASS=7 | WARN=0 | FAIL=0`.
2. Сделать Mini-`[ST]` самопроверку `git diff` (отсутствие утечек секретов, соблюдение 8 Red Lines, LF-only, `+x`, `flock`).
3. Обновить `CHANGELOG.md` (раздел `[3.0.1]` или `[3.0.2]`) и `README.md` (если добавились новые опции/флаги).
4. Сделать атомарный `git commit` в `/home/osboxes/Downloads/ubuntu-vpn` (добавляя файлы **поимённо**, никогда `git add -A`, чтобы не зацепить `work-for-14-12-2026.txt` и `HANDOFF_PROMPT.md`).
5. Синхронизировать второй каталог:
   ```bash
   git -C /home/osboxes/ubuntu-vpn pull --ff-only /home/osboxes/Downloads/ubuntu-vpn main
   ```
6. Дать пользователю короткие V3-команды проверки на живой Ubuntu VM (`cd ~/ubuntu-vpn && sudo ./install.sh && sudo vpn-ctl update && sudo vpn-ctl urltest`) и при запросе пользователя — запушить ветку `main` в `origin`.
