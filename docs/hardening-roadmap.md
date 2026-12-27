# Дорожная карта разработки `ubuntu-vpn` (Neon Orchestrator + Helium XHigh Swarm)

Документ задаёт операционную модель и пофазный план доработки кросс-дистрибутивного Linux VPN-клиента (Ubuntu — основная референсная ОС разработки и тестирования) в соответствии с целями, сценариями и Definition of Done из [vpn-architect-prompt.md](./vpn-architect-prompt.md) (v1.3).

---

## 1. Операционная модель роя

```mermaid
flowchart TD
    U["Пользователь (Gatekeeper между фазами)"] --> C["Orchestrator: Gemini Neon (High)"]
    C -->|"Брифы + жесткое владение файлами"| A1["Авторы: Helium xHigh (workspace: share)"]
    C -->|"Read-only ревью и стресс-тест"| V["Верификаторы: Helium xHigh (workspace: inherit)"]
    A1 -->|"Дифф + тесты (peer-to-peer)"| V
    V -->|"FAIL: файл:строка + причина"| A1
    V -->|"PASS + сводка контрактов"| C
    C -->|"Слияние веток + Фазовый отчет"| U
```

### Правила оркестрации на всех фазах
- **Orchestrator (Gemini Neon High):** не пишет продакшн-код и не уходит в длинные ручные задачи — отвечает за декомпозицию, непересекающееся владение файлами, реестр фактов и решений (`F#` / `D#` / `ASM-#` / `OOS-#`), арбитраж споров, слияние веток и фазовые отчёты.
- **Исполнители (`gemini-helium-xhigh`):** выполняют глубокий аудит, проектирование деталей, реализацию, тесты и независимую верификацию.
- **Изоляция рабочих копий:**
  - Read-only аудит (Фаза 0) и все верификаторы: `workspace: "inherit"`.
  - Авторы в фазах реализации (Фазы 1–4): **`workspace: "share"`** — два агента никогда не правят один файл одновременно; каждый автор коммитит изменения в своей копии, а слияние в основную рабочую копию выполняется координатором только после `PASS` верификатора.
- **Состязательная верификация:** 1 верификатор на 2–3 автора. Верификатор не редактирует код авторов — проверяет диффы, прогоняет статические/unit-тесты, выполняет `[EX]` / `[ST]` прогон и возвращает дефекты напрямую автору с точными ссылками `файл:строки`.
- **Служебный `monitor`:** отслеживает зависания роя и будит координатора при простое.
- **Безопасность живого хоста:** рой **никогда** не меняет живые правила `nft`/`iptables`, `systemd`, `NetworkManager`, `systemd-resolved` и не выполняет внешние сетевые запросы без явного согласования. Живые проверки оформляются в виде воспроизводимого runbook для Фазы 5.
- **Gatekeeper между фазами:** переход к следующей фазе — только после фазового отчёта и явного подтверждения пользователя.

### Формат отчёта после каждой фазы
1. **Что сделано** (кратко, с привязкой к Objectives / `D#`).
2. **Какие файлы изменены** (или проверены — для Фазы 0).
3. **Результаты проверок** (статических / unit / динамических — что прошло, что нет).
4. **Открытые риски, `ASM-#` и план на следующую фазу.**

---

## 2. Пофазный план работ (Фаза 0 → Фаза 5)

### Фаза 0. Полный состязательный аудит `As-Is` *(read-only)*
**Цель:** получить доказательную карту реального состояния кодовой базы против всех 5 Objectives из [vpn-architect-prompt.md](./vpn-architect-prompt.md) без недоказанных допущений («утечек нет»). Папка `Downloads/` и локальные отладочные `.txt` в корне игнорируются; кросс-дистро адаптеры оцениваются по паритету безопасности, а не списываются в мусор.

**Состав роя (9 × `gemini-helium-xhigh`, `workspace: "inherit"` + `monitor`):**
- **`sub-parser`** (`lib/vpn-sub-updater.py` — подписки, пробинг, сетевой клиент, runtime): парсинг VLESS/Reality/Hysteria2, SSRF/metadata/TLS-даунгрейд, массовый прямой пробинг узлов с реального IP, ручной DoH/SOCKS5/HTTP клиент, `flock`/атомарность/Last-Known-Good, инъекции через теги узлов.
- **`singbox-arch`** (`lib/vpn-sub-updater.py` — генерация конфига + `config/config.json.example`, `config/vpn.env.example`): `sing-box 1.12` схема и маршрутизация, `route.final`, DNS/IP mismatch и `bootstrap`-петли, IPv6 «полу-состояние», UDP/QUIC/WebRTC/MTU, `route_exclude_address` (LAN/VM/Docker/Tailscale/metadata), SFA-экспорт.
- **`ctl-audit`** (`lib/vpn-ctl.sh`): машина состояний CLI, переключения режимов (`strict`/`fallback`/`direct`/`proxy`), `bootstrap-allow`/`revoke`, `select` и сброс `conntrack`/сессий, баги квотирования и command injection в Bash.
- **`adapter-audit`** (`lib/adapters.sh`): кросс-дистро паритет (`nftables` ↔ `iptables` ↔ `UFW` ↔ `firewalld`; `systemd` ↔ `openrc`/`runit`/`supervisor`; DNS-адаптеры), fail-closed `FORWARD` (VM/Docker), rule clobbering, L2/L3-тишина (`mDNS`/`LLMNR`/IPv6).
- **`ops-sec`** (`systemd/*`, `hooks/*`, `install.sh`, `uninstall.sh`, `lib/vpn-watchdog.sh`, `lib/vpn-emergency-bypass.sh`, `polkit/*`): `[EX]`-прогон boot/sleep/roaming, реальность «0ms boot leak», LPE/Polkit/`PATH`/`/tmp`/`TOCTOU`/`flock`, pinned SHA256.
- **`obs-hygiene`** (`lib/vpn-status-server.py`, `lib/vpn-diag.sh`, `README.md`): DNS rebinding/CSRF/XSS на локальном API, риски `systemd-journal` и утечки секретов, честность диагностики (ложные PASS), неиспользуемый/мёртвый код внутри проекта.
- **`red-team`** (сквозной аудит по всей кодовой базе): цепочки атак и утечек (`[EX]`/`[ST]`) — вредоносная подписка → Remote-to-Root/SSRF, cold boot + публичный Wi-Fi + sleep/resume, Ubuntu VM + SSH/LAN + Docker `FORWARD` bypass, браузер → `127.0.0.1` API/дашборд, `SIGKILL` прокси → kill-switch.
- **`verifier-net` и `verifier-ops`:** состязательная перепроверка каждого замечания (`CONFIRMED` / `REFINED` / `REJECTED`), проверка «Забором Честертона», матрица сквозных контрактов между файлами (`verifier-net`: `#1–#4`, `verifier-ops`: `#5–#7`), приоритизация **P0 / P1 / P2**.

**Gate 0:** верифицированный реестр фактов `F#` с P0/P1/P2 + согласованный список решений `D1–D7` (в частности, по `D3` нативный `nftables`-бэкенд и шаблоны non-`systemd` init-систем `openrc`/`runit`/`supervisor` вынесены в отдельный шаг Фазы 2; остальные решения `D1–D2`, `D4–D7` зафиксированы на Gate 0 перед стартом Фазы 0.5 и Фазы 1).

---

### Фаза 0.5. Изоляция пространства имён (`devinfra` → `host-vpn` / `HOSTVPN_*`) *(механический рефакторинг)*
**Цель:** отвязать проект от старого пространства имён `devinfra` / `developer-infra` и зафиксировать чистый baseline в git без каких-либо функциональных изменений или изменений логики безопасности (все фиксы логики идут в Фазе 1).

**Работы:**
- Добавить `.gitignore` (`Downloads/`, `check-logs.txt`, `scp-problem-from-host-to-VM-again.txt`, `__pycache__/`, `*.pyc`, `*.pyo`, `.pytest_cache/`), удалить `lib/__pycache__/` и сделать baseline-коммит.
- Переименовать файлы: `systemd/devinfra-*` → `systemd/host-vpn*`, `hooks/90-devinfra-vpn` → `hooks/90-host-vpn`, `hooks/devinfra-vpn-sleep` → `hooks/host-vpn-sleep`, `polkit/io.devinfra.vpn.policy` → `polkit/io.hostvpn.vpn.policy`.
- Выполнить замену 1-в-1 во всех рабочих файлах (`install.sh`, `uninstall.sh`, `README.md`, `config/*`, `lib/*`, `systemd/*`, `hooks/*`, `polkit/*`): пути `/etc/host-vpn`, `/var/lib/host-vpn`, `/run/host-vpn`, `/var/log/host-vpn`, `/usr/local/lib/host-vpn`; юниты/хуки/Polkit action ID (`io.hostvpn.vpn.emergency-bypass`); цепочки `HOSTVPN_*` и `_has_hostvpn_chain`; убрать упоминания `developer-infra` из `README.md` и `polkit/io.hostvpn.vpn.policy`.
- Проверить отсутствие остатков `devinfra`/`developer-infra` вне `docs/`, синтаксис shell/Python/JSON и `systemd-analyze verify`.

**Gate 0.5:** чистый коммит механической изоляции, 0 остатков `devinfra`/`developer-infra`, все статические проверки зелёные.

---

### Фаза 1. Закрытие P0/P1 дыр безопасности и базовых утечек *(Hardening First)*
**Цель:** устранить все подтверждённые P0/P1 уязвимости и окна утечек **до** добавления новых фич, чтобы строить дальнейшие улучшения на герметичном фундаменте.

**Направления работ (финализируются на Gate 0):**
- Защита root-скриптов от command injection / Remote-to-Root: строгое квотирование, санитизация тегов подписок, URL, имён интерфейсов, безопасный разбор `.env`, безопасный `PATH`, минимизация прав `Polkit`/`pkexec`.
- Целостность состояния и конкурентность: единая блокировка `flock`, атомарная запись конфигов/состояния, устранение предсказуемых путей в `/tmp` (`TOCTOU`/symlink).
- Локальный контур: защита локальных API/дашборда от DNS rebinding и CSRF, строгие права `0600`, redaction секретов и минимизация доступа к системному журналу.
- Kill-switch и Netfilter: сброс `conntrack` при смене режима/узла, fail-closed `FORWARD`, защита от rule clobbering (`UFW`/`firewalld`/`Docker`/`NetworkManager`), закрытие окон утечки при boot/sleep/roaming/`bootstrap`, выравнивание кросс-дистро паритета (`nftables` ↔ `iptables`, non-systemd).
- Гигиена клиента: устранение массового прямого пробинга всех узлов подписки с реального IP и прямых healthcheck-запросов мимо туннеля.

**Состав роя (4 × `gemini-helium-xhigh` + `monitor`):**
- **`fix-proxy`** (`workspace: "share"`): Python-логика подписок, пробинга и валидации.
- **`fix-net`** (`workspace: "share"`): `lib/vpn-ctl.sh` + `lib/adapters.sh`.
- **`fix-ops`** (`workspace: "share"`): `systemd/*`, `hooks/*`, `install.sh`, `uninstall.sh`, `lib/vpn-watchdog.sh`, `polkit/*`, `lib/vpn-status-server.py`.
- **`sec-verifier`** (`workspace: "inherit"`): проверка диффов, `[ST]`-проверка обходов и кросс-дистро паритета.

**Gate 1:** 0 открытых P0; все P1 закрыты или переведены в осознанные `ASM-#`; синтаксис (`bash -n`, `py_compile`) и базовые проверки зелёные.

---

### Фаза 2. Эталонный Full-Tunnel, DNS/IP-синхронизация и чистота ядра
**Цель:** довести сетевую архитектуру до эталона `Clean-Device Equivalence` (Objectives 1–3) и при решении на Gate 0 декомпозировать перегруженное ядро.

**Ключевые работы:**
- **DNS/IP sync:** 100% DNS-запросов приложений через `remote-dns` внутри туннеля (`detour → proxy`), активный `hijack-dns`, `default_domain_resolver` без direct-обходов, параметризуемый резолвер (без хардкода), строгий `bootstrap` только для доменных proxy-адресов (и ноль `bootstrap` для литеральных IP).
- **Бескомпромиссный Full-Tunnel & IPv6:** `route.final = proxy`, осознанное решение по `auto_redirect` после `[IMPACT]`-проверки совместимости с kill-switch/UFW/Docker/VM, жёсткий выбор IPv6 без «полу-состояния» (либо полноценно в туннель, либо fail-closed block), корректная работа UDP/QUIC/WebRTC и MTU/MSS clamping.
- **Сценарии VM / LAN-SSH / Публичный Wi-Fi:** L2/L3-тишина (`mDNS`/`LLMNR`/`SSDP`/IPv6 ND), узкие явные CIDR-исключения для LAN/SSH/хост↔VM (без исключения metadata IP), безопасный управляемый сценарий captive portal, Last-Known-Good и обратная совместимость конфигов.
- **Модульность ядра (по решению Gate 0):** разделение монолитного модуля на чистые тестируемые компоненты (парсер подписок / сетевой транспорт / генератор конфига / runtime-утилиты) без лишних зависимостей.
- **Кросс-дистро бэкенды (отдельный шаг Фазы 2 по `D3`):** реализация нативного `nftables`-бэкенда с полным паритетом IPv4/IPv6/DNS/`FORWARD` и шаблонов для non-`systemd` init-систем (`openrc`/`runit`/`supervisor`).

**Состав роя (3 × `gemini-helium-xhigh` + `monitor`):**
- **`routing-dev`** (`workspace: "share"`): генератор конфига, DNS/`bootstrap`, IPv6, Last-Known-Good, конфиг-шаблоны.
- **`net-policy-dev`** (`workspace: "share"`): правила файрвола, L2/L3-тишина, узкие LAN/SSH/VM исключения, captive-portal сценарий, кросс-дистро адаптеры.
- **`arch-verifier`** (`workspace: "inherit"`): статическая проверка всех режимов конфига + `[EX]`-прогон 4 целевых сценариев.

**Gate 2:** все статические инварианты Full-Tunnel + DNS/IP sync подтверждены; нет конфликтов с kill-switch/Docker/VM/LAN; обратная совместимость конфигов сохранена.

---

### Фаза 3. Система `locale_sync` (кросс-дистро синхронизация Timezone / Locale)
**Цель:** синхронизировать системные сигналы ОС (часовой пояс и опционально локаль) с выходным IP на всём жизненном цикле VPN без риска утечки и без поломки подключения.

**Ключевые работы:**
- Выделенный модуль `locale_sync` + кросс-дистро адаптер (`timedatectl`/`localectl` для `systemd` + fallback `/etc/localtime` и профиль окружения для non-systemd).
- Конфигурируемые параметры через env без хардкода: `VPN_SYNC_TIMEZONE` (по умолчанию `1`), `VPN_SYNC_LOCALE` (по умолчанию `0`), `GEOIP_API_URL`.
- **Обязательные инварианты:**
  - geo-IP запрос идёт **строго через туннель** (никогда напрямую);
  - **`fail-soft`** при недоступности geo-IP API (предупреждение в лог, VPN продолжает работать);
  - **персистентное сохранение исходных значений на диске** для гарантированного отката при остановке/teardown и после краша/перезагрузки.
- **Полное покрытие жизненного цикла:** `apply()` при `start`, переключении узла (`vpn-ctl select`) и авто-failover (`watchdog`); `revert()` при `stop`/`teardown` под общей блокировкой `flock`.

**Состав роя (3 × `gemini-helium-xhigh` + `monitor`):**
- **`locale-dev`** (`workspace: "share"`): модуль `locale_sync`, кросс-дистро адаптер, персистентный state/откат.
- **`lifecycle-dev`** (`workspace: "share"`): интеграция в `vpn-ctl`, `watchdog`, init-хуки и `config/vpn.env.example`.
- **`sync-verifier`** (`workspace: "inherit"`): проверка отсутствия direct geo-IP вызовов, unit-тесты `apply`/`select`/`revert`/crash-recovery/`fail-soft`, кросс-дистро проверка.

**Gate 3:** все сценарии `locale_sync` (включая отказ geo-IP API, смену узла на лету и краш-откат) покрыты тестами и подтверждены верификатором.

---

### Фаза 4. Двухуровневая верификация, Consistency Check и Документация
**Цель:** закрыть Objective 5 (`Proof-Driven Verification`) — обеспечить воспроизводимые статические тесты, честную живую диагностику и исчерпывающую документацию.

**Ключевые работы:**
- **Статический тестовый сьют (без root и без доступа в сеть):**
  - Валидатор генерируемого конфига (DNS detour, `default_domain_resolver`, `hijack-dns`, `route.final`, IPv6-режим, только разрешённые LAN-исключения, запрет `allowInsecure`/SSRF).
  - Unit-тесты парсера подписок (VLESS/Reality/Hysteria2 + вредоносные payload/инъекции), генератора конфига, `locale_sync` и кросс-дистро адаптеров.
  - Проверка синтаксиса всех скриптов, unit-файлов и контрактов env-переменных.
- **Динамическая диагностика и `check-consistency`:**
  - Доработка `vpn-diag` (честные проверки утечек IPv4/IPv6/DNS, тест kill-switch при остановленном прокси, устранение ложных PASS).
  - Скрипт `check-consistency`: запрашивает exit IP/страну/зону через туннель, сравнивает с системными timezone/locale (и страной DNS), выводит отчёт «совпадает / не совпадает».
- **Документация (`README.md` + эксплуатационные гайды):**
  - Полный справочник env-переменных и значений по умолчанию, заметка о `bootstrap`-петле, конфликт с GNOME *Automatic Time Zone*.
  - Раздел **Browser Consistency** (чёткая граница ответственности: VPN = сеть + ОС, браузерные API = профиль/движок браузера; список сверяемых сигналов).
  - Гайды для Ubuntu VM + SSH/LAN и публичного Wi-Fi (captive portal).

**Состав роя (4 × `gemini-helium-xhigh` + `monitor`):**
- **`test-dev`** (`workspace: "share"`): статический валидатор и unit-тесты.
- **`diag-dev`** (`workspace: "share"`): `vpn-diag` + `check-consistency`.
- **`docs-dev`** (`workspace: "share"`): `README.md` и руководства.
- **`qa-verifier`** (`workspace: "inherit"`): прогон сьюта и негативные тесты (проверка, что валидатор и диагностика реально падают на сломанных конфигах/утечках).

**Gate 4:** 100% статических и unit-тестов зелёные; готов пошаговый runbook для живой приёмки.

---

### Фаза 5. Живая приёмка по 4 целевым сценариям *(Ubuntu Host + VM + Wi-Fi + SSH/LAN)*
**Цель:** подтвердить работу всей системы в реальной среде (выполняется пользователем или по явному согласованию на тестовой машине/VM).

**Контрольный чек-лист приёмки (Dynamic DoD):**
1. **Ubuntu Host:** холодный старт без утечки; `vpn-ctl select` (сброс старых соединений + обновление timezone/locale); suspend/resume; `SIGKILL` прокси-процесса (kill-switch держит трафик на уровне ядра); `vpn-ctl stop` (откат timezone/locale).
2. **Ubuntu VM + SSH/LAN:** стабильный SSH/SCP между хостом и VM при активном `strict`; внешний трафик VM идёт строго через VPN; `FORWARD` не течёт.
3. **Публичный Wi-Fi / Роуминг:** переключение сети/DHCP без утечки IP/DNS; L2/L3-тишина; безопасное прохождение captive portal и возврат в `strict`.
4. **Согласованность (Consistency Check & чистый профиль браузера):** выходной IP, страна DNS, системная таймзона и локаль согласованы; при имитации недоступности geo-IP API VPN поднимается и работает без сбоев.
