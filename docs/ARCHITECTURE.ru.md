# Архитектура кросс-платформенного системного Linux VPN-демона

> English version: [`ARCHITECTURE.md`](ARCHITECTURE.md)

Документ фиксирует переносимый архитектурный чертёж системного VPN-демона `ubuntu-vpn` (проверенного на Ubuntu `v2.0.0`), спроектированный так, чтобы одно и то же ядро можно было чисто адаптировать под десктопные, серверные, immutable, минималистичные, роутерные, контейнерные и мобильные Linux-based ОС.

## 1. Принцип проектирования: неизменное ядро + 6 портов адаптации

Попытка написать один монолитный скрипт «на все дистрибутивы сразу» быстро превращается в неподдерживаемый набор веток `if/else`. Вместо этого система разделяется на **ОС-независимое ядро** (логика data plane, машина состояний, компилятор подписок, верификация) и **6 тонких платформенных адаптеров (Hexagonal / Ports & Adapters)**.

```mermaid
flowchart TB
    subgraph CORE["ОС-независимое ядро (единая логика для всех Linux-based ОС)"]
        direction TB
        CAT["Catalog & State Store<br/>- Персистентный каталог 500+ узлов (атомарный JSON)<br/>- Переживающий ребут pinned node<br/>- Откат к last-good и flock-блокировка"]
        CFG["Config Compiler<br/>- Валидация SSRF и TLS<br/>- Односерверный пиннинг / opt-in пул<br/>- Правила исключения LTE и мостов"]
        ENG["Proxy Engine (sing-box / libbox)<br/>- TUN / TPROXY / Mixed inbound<br/>- Outbound: VLESS / Hysteria2 и др.<br/>- Внутренний DoH DNS hijack"]
        CTL["Control Plane & Watchdog<br/>- Режимы: STRICT / FALLBACK / PROXY / DIRECT<br/>- L7 HTTPS-проба (generate_204)<br/>- Проверка репутации IP и TimeZone"]
        CAT --> CFG --> ENG
        CTL <--> ENG
        CTL <--> CAT
    end

    subgraph PORTS["6 портов адаптации (платформенные адаптеры)"]
        direction LR
        P1["1. Lifecycle<br/>systemd / OpenRC /<br/>runit / procd /<br/>Android Service"]
        P2["2. Firewall & Kill-Switch<br/>nftables / iptables /<br/>VpnService / TPROXY"]
        P3["3. DNS Adapter<br/>resolved / resolvconf /<br/>dnsmasq / NAT:53 /<br/>VpnService DNS"]
        P4["4. Privilege & MAC<br/>Capabilities / SELinux /<br/>AppArmor / Polkit /<br/>VpnService"]
        P5["5. Storage & Binary<br/>FHS / Immutable /<br/>tmpfs / Nix /<br/>glibc vs musl / JNI"]
        P6["6. Events & UX<br/>CLI / Loopback UI /<br/>NM / sleep /<br/>D-Bus / Mobile UI"]
    end

    CORE <==> PORTS
```

### Неизменные архитектурные инварианты ядра

1. **Защита от петли маршрутизации (Anti-Loop):** исходящие пакеты самого прокси-движка обязаны обходить виртуальный туннель и уходить напрямую в физический интерфейс.
   - Классический Linux: `SO_MARK` (`fwmark 0xff`) + Policy Routing (`ip rule fwmark 0xff lookup main`).
   - Non-root Android: `VpnService.protect(socketFd)` (IPC в `netd`).
2. **Безопасный для хоста Fail-Closed Kill-Switch:** никогда не сбрасывать глобальные цепочки/таблицы ОС (`iptables -F OUTPUT`, `nft flush ruleset`). Работать строго в выделенных цепочках или отдельной таблице с приоритетом выше правил хоста, явно разрешая loopback, продление DHCP и (опционально) RFC1918 LAN/SSH и локальные мосты контейнеров.
3. **Защита от DNS-утечек через перехват:** любой открытый DNS (`:53` UDP/TCP), DoT (`:853`) и IPv6 DNS либо прозрачно перенаправляется в локальный `dns-in` прокси-движка (резолвинг через шифрованный DoH внутри туннеля), либо жёстко блокируется в режиме `strict`.
4. **Детерминированное состояние и отказ от скрытого автопереключения:**
   - Полный каталог подписки (`500+` серверов) отделён от активного конфига рантайма (по умолчанию в движке запущен строго `1` выбранный узел).
   - Демон никогда не переключает закреплённый пользователем сервер без его явной команды при кратковременных лагах сети (если `auto-failover` не включён осознанно).
   - Любое изменение конфига применяется атомарно: валидация -> атомарная подмена -> сброс активных соединений, `cache.db` и системного DNS-кэша -> L7 HTTPS-проба -> фиксация `last-good` либо автоматический откат.
5. **Чистая смена сессии и наблюдаемость репутации IP:** чёткое разделение между *утечкой туннеля/DNS* (дефект маршрутизации) и *репутацией выходного IP* (флаги хостингового/VPN ASN и расхождение часового пояса хоста и IP, видимые на сервисах вроде `whoerip.com`).

---

## 2. Единый жизненный цикл пакета на ядре Linux (Data Plane)

На стандартных ядрах Linux системное прозрачное проксирование опирается на четыре примитива ядра: `TUN` (или `TPROXY`), Policy Routing (`ip rule`), `Netfilter` (`nftables`/`iptables`) и локальный перехват DNS.

```mermaid
sequenceDiagram
    autonumber
    participant App as Приложение / Контейнер
    participant Net as Linux Kernel (Routing + Netfilter)
    participant DNS as Local DNS Intercept (:53 -> :1053)
    participant Eng as Proxy Engine (sing-box / TUN)
    participant NIC as Физический NIC (eth0 / wlan0)

    App->>Net: DNS-запрос (:53 UDP/TCP)
    Net->>DNS: NAT REDIRECT / TUN hijack-dns
    DNS->>Eng: Запрос через dns-remote (DoH)
    Eng->>NIC: Шифрованный DoH внутри туннеля (SO_MARK=0xff -> main)

    App->>Net: Обычный TCP / UDP / QUIC трафик
    Net->>Eng: Default route -> TUN (кроме LAN / Docker / fwmark 0xff)
    Note over Net: Kill-switch блокирует любой выход<br/>в NIC без fwmark=0xff (IPv4 + IPv6)
    Eng->>NIC: Инкапсулированный VLESS / Hysteria2 поток (SO_MARK=0xff)
```

---

## 3. Контракты 6 портов адаптации

Для переноса демона на новую ОС реализуются только эти шесть интерфейсов без изменения логики ядра:

| Порт | Зона ответственности | Минимальный контракт интерфейса |
|---|---|---|
| **1. LifecycleAdapter** | Старт до поднятия сети (окно утечки 0 мс), рестарты, периодическое обновление каталога | `start()`, `stop()`, `restart()`, `is_running()`, `enable_pre_network_boot()` |
| **2. FirewallAdapter** | Изолированный IPv4+IPv6 kill-switch, DNS NAT-редирект, форвардинг Docker/LAN | `arm_strict()`, `clear()`, `allow_bootstrap(ip)`, `revoke_bootstrap()`, `allow_forward(bridges)` |
| **3. DnsAdapter** | Привязка системного резолвинга к DNS туннеля и очистка кэша при смене узла | `activate_tun_dns()`, `revert_dns()`, `flush_cache()` |
| **4. PrivilegeAdapter** | Минимальные capabilities, метки/профили MAC, защищённый паролем emergency bypass | `drop_caps()`, `apply_mac_policy()`, `authorize_bypass()` |
| **5. StorageAdapter** | Раскладка конфигов и секретов (`0600`), постоянное состояние vs `tmpfs`, атомарная запись | `etc_dir()`, `state_dir()`, `run_dir()`, `atomic_write()` |
| **6. EventAndUxAdapter** | Реакция на смену Wi-Fi/DHCP, выход из сна, уведомления, локальный UI | `on_network_up()`, `on_resume()`, `notify(level, msg)`, `status_ui()` |

---

## 4. Матрица адаптации по платформам и уникальные особенности ОС

### A. Классические десктопные и серверные дистрибутивы

| Семейство ОС | Init / Firewall / DNS | Уникальные особенности и обязательные адаптации |
|---|---|---|
| **Ubuntu / Debian / Mint / Pop!_OS** *(эталон V3)* | `systemd` / `iptables-nft` (+ UFW) / `systemd-resolved` | - **AppArmor (Ubuntu 24.04+):** при пакетной поставке может потребоваться AppArmor-профиль; бинарники в `/usr/local/lib` обычно работают в `unconfined`.<br>- **`127.0.0.53` stub vs `nss-resolve`:** glibc-приложения общаются с `systemd-resolved` через Unix-сокет (требуется `resolvectl dns <tun>`), тогда как статические Go-бинарники и `dig` шлют UDP/TCP `:53` на `127.0.0.53` (перехватывается прозрачным NAT-редиректом на `:1053`).<br>- **UFW:** работает поверх `iptables-nft`; использовать строго выделенные цепочки (`DEVINFRA_*`) без сброса `OUTPUT`/`FORWARD`. |
| **Fedora / RHEL / Rocky / Alma / CentOS Stream** | `systemd` / `firewalld` (`nftables`) / `systemd-resolved` | - **SELinux Enforcing:** `systemd` заблокирует запуск бинарников из `/usr/local/lib` или запись в `/var/lib` без корректных контекстов (`semanage fcontext` + `restorecon -Rv` либо отдельный `.te`-модуль).<br>- **Перезагрузка `firewalld`:** использовать отдельную нативную таблицу `nftables` (`table inet devinfra_vpn` с `priority -10`), чтобы `firewall-cmd --reload` не сносил правила kill-switch.<br>- В свежих релизах Fedora обёртка `iptables` может отсутствовать — предпочтителен нативный `nftables`. |
| **Arch Linux / Manjaro / EndeavourOS / CachyOS** | `systemd` / нативный `nftables` (или UFW) / произвольный DNS | - **Нет единого сетевого стека:** встречаются комбинации `NetworkManager`, `systemd-networkd`, `iwd`, `systemd-resolved`, `openresolv` и прямого `/etc/resolv.conf`. Обязателен автодетект адаптеров в рантайме.<br>- **Rolling-обновления ядра:** после `pacman -Syu` до перезагрузки загрузка модулей `tun`/`nf_tables` может временно не работать из-за смены версии ядра на диске — нужна pre-flight проверка. |
| **openSUSE (Tumbleweed / Leap)** | `systemd` / `firewalld` (`nftables`) / `netconfig` + `wicked` или NM | - **`netconfig` управляет `/etc/resolv.conf`:** ручные правки будут перезаписаны; требуется интеграция через `netconfig` либо прозрачный `nftables` NAT `:53 -> :1053`.<br>- **`btrfs` + `snapper`:** `/var/lib` обычно вынесен за пределы корневых снапшотов, а `/etc` откатывается вместе с системой — хранение изменяемого состояния в `/var/lib` естественно сочетается со снапшотами. |

### B. Immutable (неизменяемые) и декларативные дистрибутивы

| ОС | Ключевое ограничение | Архитектурная адаптация |
|---|---|---|
| **Fedora Silverblue / Kinoite / Bazzite / SteamOS** | **`/usr` смонтирован Read-Only** (на SteamOS `/usr` полностью перетирается при OTA-обновлениях ОС). | - Перенести бинарники из `/usr/local/lib` в `/opt/` или `/var/lib/devinfra-vpn/bin/` (`/etc` и `/var` переживают обновления SteamOS).<br>- Ставить systemd-юниты строго в `/etc/systemd/system/`.<br>- На SteamOS учитывать песочницы Flatpak и сессию GameScope/Wayland. |
| **NixOS** | Нет классического FHS (отсутствуют `/usr/local/bin` и `/bin/bash`; `/etc` генерируется декларативно). | - Императивный `install.sh` несовместим.<br>- Поставлять **Nix Flake / NixOS Module** (`services.devinfra-vpn.enable = true`), декларативно описывающий `systemd.services`, `networking.nftables.tables`, пакет `sing-box` и путь к секретам через `agenix` или `sops-nix`. |

### C. Минималистичные и Non-systemd дистрибутивы

| ОС | Init / Libc / Firewall | Особенности и адаптация |
|---|---|---|
| **Alpine Linux** | `OpenRC` / **`musl libc`** / `nftables` / `BusyBox` | - **Бинарники под `glibc` не запустятся:** нужны статические сборки (`CGO_ENABLED=0`).<br>- **BusyBox:** флаги `ip`, `awk`, `stat`, `ps`, `grep`, `readlink` отличаются от GNU coreutils, а `bash` отсутствует по умолчанию. Управляющий слой на Bash+Python плохо переносим на Alpine.<br>- **OpenRC:** нет `RuntimeDirectory` и `CapabilityBoundingSet` как в systemd — использовать `supervise-daemon` с явными capabilities в `/etc/init.d/`. |
| **Void Linux / Devuan / Artix / Chimera** | `runit` / `s6` / `dinit` / `sysvinit` | - `runit` и `s6` поднимают сервисы параллельно без `Before=network-pre.target`; скрипт `run` самого VPN должен явно дождаться kill-switch (`sv check`) и запускать движок через `exec` на переднем плане. |

### D. Встраиваемые системы и роутеры

| ОС | Ограничения среды | Архитектурная адаптация |
|---|---|---|
| **OpenWrt** | `procd` / **`fw4` (`nftables`)** / **`dnsmasq`** / `musl` / MIPS, ARMv7, ARM64 | - **Износ Flash (NOR/NAND):** не писать `cache.db`, `nodes.catalog.json` и логи во флеш — держать временные данные в `/tmp` (`tmpfs`), а в `/etc` хранить только компактный UCI-конфиг.<br>- **Мало RAM (64-256 МБ):** задавать `GOMEMLIMIT=40MiB` и сохранять односерверный режим (`VPN_SINGLE_NODE_MODE=1`) для защиты от OOM.<br>- **Транзитный трафик (`FORWARD`, а не `OUTPUT`):** клиенты локальной сети идут через `br-lan`. Нужны include-правила `fw4` в `/etc/nftables.d/`, **TCP MSS clamping** (защита от зависаний по MTU), интеграция с `dnsmasq` и предпочтение **`TPROXY`** вместо `TUN` на слабых CPU. |

### E. Мобильные Linux-платформы (Android и чистый Mobile Linux)

| Платформа | Принципиальное отличие | Архитектурная адаптация |
|---|---|---|
| **Android (Non-Root)** | Ядро Linux при жёсткой изоляции userspace: нет `root`, `iptables`/`nft`, `ip rule`, `systemd`; Bionic libc, строгий SELinux, агрессивный **Doze Mode**. | - Автономный root CLI-демон невозможен. Ядро `sing-box` собирается в **`libbox.aar` (`gomobile`)** внутри Android-приложения (Kotlin/Java).<br>- **TUN + Anti-Loop:** `tunFd` создаётся через `android.net.VpnService.Builder.establish()`, защита от петли — через `VpnService.protect(socketFd)`.<br>- **Kill-Switch:** делегируется ОС (**Always-on VPN** + **Block connections without VPN** + `allowBypass = false`).<br>- **DNS:** передаётся в `VpnService.Builder.addDnsServer()` с учётом системного **Private DNS (DoT)**.<br>- **Батарея и переключения сетей:** работа как **Foreground Service**, обработка `ConnectivityManager.NetworkCallback` (Wi-Fi <-> 5G) и **Per-App Split Tunneling** (`addDisallowedApplication`).<br>- *Мост из `ubuntu-vpn`:* команда `vpn-ctl export-sfa` очищает Linux-специфичные поля (`fwmark`/`dns-in`/`clash_api`) и выдаёт готовый конфиг для `sing-box for Android (SFA)`. |
| **Android (Rooted — Magisk / KernelSU)** | Есть `root`, но сетью управляет **`netd`** с per-network и per-UID приоритетами `ip rule` (`10000-32000`). | - Поставка в виде Magisk/KernelSU-модуля (`service.sh` + отслеживание смены сети).<br>- **Конфликт с `netd`:** наивный `auto_route` ломает раздачу Wi-Fi (hotspot) и VoLTE/IMS.<br>- Предпочтителен **`TPROXY` (маркировка в `mangle` + исключение системных UID вроде `radio`/IMS)** либо точное согласование приоритетов `ip rule` с `netd`. |
| **Pure Mobile Linux (postmarketOS, Mobian, Ubuntu Touch, Sailfish OS)** | Классический Linux (Alpine/Debian), но телефон уходит в **Suspend-to-RAM** каждые 30-60 с и переключает сотовый модем (`ModemManager`). | - Отказ от частого polling-watchdog каждые 15 с (сажает батарею) в пользу **event-driven модели**: подписка на D-Bus `PrepareForSleep(false)` и события `ModemManager`/`NetworkManager` для мгновенного сброса подвисших сокетов и переподключения. |

### F. Виртуализация, контейнеры и гибридные среды

| Среда | Ловушки | Архитектурная адаптация |
|---|---|---|
| **WSL2** | Кастомное ядро Microsoft (часто без модулей `nft`/`xt_mark`), нет `NetworkManager`, Windows перезаписывает `/etc/resolv.conf`. | - Использовать режим `VPN_FAIL_MODE=proxy` (`mixed-in :2080`) при отсутствии модулей ядра либо собирать кастомное ядро WSL2.<br>- Отключить автогенерацию DNS через `/etc/wsl.conf` (`[network] generateResolvConf = false`). |
| **LXC / Proxmox / Docker** | В непривилегированных контейнерах отсутствуют `/dev/net/tun` и `CAP_NET_ADMIN`; в Docker обычно нет `systemd`. | - **LXC:** пробросить `c 10:200 rwm` и `/dev/net/tun` в конфиге контейнера.<br>- **Docker:** запуск с `--cap-add=NET_ADMIN --device=/dev/net/tun` под `s6-overlay`/`supervisord` либо в режиме sidecar (`network_mode: service:vpn`). |

---

## 5. Стратегический путь эволюции после `v2.0.0`

Текущий стек `v2.0.0` (Bash + Python + `iptables-nft` + `systemd`) оптимален для Ubuntu/Debian: он не требует компиляции и легко аудируется. При развитии проекта в универсальный кросс-Linux демон наибольший эффект дают четыре архитектурных шага:

1. **Нативный `nftables` как основной `FirewallAdapter`:** одна таблица `table inet devinfra_vpn`, загружаемая атомарно (`nft -f`), закрывает сразу IPv4 и IPv6, не конфликтует с `firewalld`/UFW/Docker и покрывает Ubuntu 24+, Debian 12+, Fedora, Arch, Alpine и OpenWrt (`fw4`). `iptables` остаётся только как legacy-адаптер.
2. **Единый статический бинарник Control Plane (Go или Rust, `CGO_ENABLED=0`):** убирает зависимости от `bash`, `python3`, `curl`, `awk`, `stat` и `ps` — сразу открывая Alpine (`musl`), OpenWrt, Immutable ОС, Void и минимальные контейнеры, с прямой работой с маршрутами и `nftables` через netlink.
3. **Компилятор профилей под целевую платформу:** единый парсер каталога/фильтров/репутации IP генерирует конфиг нужного профиля:
   - `linux-tun` (Ubuntu, Debian, Fedora, Arch, NixOS)
   - `router-tproxy` (OpenWrt)
   - `android-sfa` (Non-root Android `VpnService`)
   - `proxy-only` (WSL2 и ограниченные контейнеры)
4. **Event-driven восстановление вместо фиксированного polling:** замена 15-секундного L7-опроса на подписку `netlink` (смена линка/IP) и D-Bus (выход из сна) на ноутбуках, смартфонах и роутерах.
