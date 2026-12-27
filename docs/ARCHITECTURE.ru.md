# Универсальная архитектура системного VPN-демона (`v3.1`) и руководство по адаптации под Linux-based ОС и Android

> English version: [`ARCHITECTURE.md`](ARCHITECTURE.md)

Этот документ фиксирует актуальную архитектуру **`ubuntu-vpn` v3.1 (Stage 2–4A)** (эталонно верифицированную на Ubuntu Linux + `sing-box 1.12.8`) и служит **единым инженерным чертежом для переноса и адаптации демона на 95–99% существующих Linux-based операционных систем** — включая классические десктопы и серверы, **ALT Linux (Альт Линукс)** и отечественные корпоративные дистрибутивы, RHEL/Fedora с SELinux, Arch/Gentoo, неизменяемые (Immutable) и декларативные ОС (SteamOS, Silverblue, NixOS), легковесные системы без `systemd` (Alpine, Void, Devuan), роутеры (OpenWrt, Entware), контейнеры/WSL2 и **экосистему Android** (Non-Root `VpnService`, Root Magisk/KernelSU и Termux).

---

## 1. Архитектурный фундамент `v3.1`: неизменное ядро + 6 портов ОС

Главный урок кросс-дистрибутивной разработки в Linux: попытка размазать проверки дистрибутивов (`if ubuntu / elif fedora / elif alt / elif alpine`) по бизнес-логике парсера и маршрутизатора делает проект хрупким и неподдерживаемым.

В `v3.1` система строго разделена по принципу **Hexagonal Architecture (Ports & Adapters)** на три слоя:
1. **ОС-независимое управляющее ядро (`lib/ubuntu_vpn/`, Python 3.10+ stdlib-only, 0 внешних пакетов)** — мультиподписки, 2-шаговая изоляция `x-hwid` (`auto`), парсеры 7+ протоколов и JSON-схем, каталог с детерминированным `node_id`, 2-фазный `urltest`, TTL-кэш репутации IP, компилятор full-tunnel конфигов без bootstrap-петель, туннельный `locale_sync.py`, `fcntl.flock`-синхронизация и двухслойная редакция секретов.
2. **Высокопроизводительный Data Plane (`sing-box 1.12.8` / `libbox`)** — один статический бинарник (`CGO_ENABLED=0`), выполняющий шифрование, мультиплексирование, TUN/Mixed-проксирование (`stack: "mixed"`) и локальный DoH DNS-резолвинг (`dns-in` на `127.0.0.1:1053`, `default_domain_resolver: "dns-remote"`).
3. **6 тонких платформенных портов адаптации (`lib/adapters.sh`, `lib/vpn-ctl.sh`, `init/*`, `systemd/*`, `hooks/*`, `scripts/check-browser-consistency.sh`)** — единственный слой, который знает про конкретный init-менеджер, файрвол, системный DNS, мандатный контроль доступа (SELinux/AppArmor/Parsec) и раскладку ФС.

```mermaid
flowchart TB
    subgraph CORE["1. ОС-независимое управляющее ядро — lib/ubuntu_vpn/ (Python 3.10+ stdlib-only)"]
        direction TB
        SRC["sources.py + fetcher.py<br/>- Мультиподписка (subscriptions.conf / env)<br/>- Профили auto|happ|nekobox|singbox|xray<br/>- 2-шаговый hwid=auto и очистка заголовков на редиректах<br/>- Параллельный fetch + fallback-кэш"]
        PRS["parsers/ (uris, xray_json, singbox_json)<br/>- VLESS / Hysteria2 / Trojan / SS / VMess / TUIC / WG<br/>- XRAY_JSON pinnedPeerCertSha256 и dialerProxy<br/>- SSRF-фильтр + экспорт URI и Android SFA"]
        CAT["catalog.py + reputation.py + locking.py<br/>- Каталог 500+ узлов (schema_version: 1, node_id)<br/>- TTL-кэш репутации: entry_ip (24ч) vs exit_ip* (72ч)<br/>- Межпроцессный fcntl.flock (ctl.lock / metrics.lock)"]
        PRB["prober.py + builder.py + ctl.py<br/>- 2-фазный URLTest (TCP 1.2с -> VM-safe sing-box L7)<br/>- route.final=proxy-select, default_domain_resolver=dns-remote<br/>- VPN_IPV6_MODE=block и 6 IMDS CIDR под reject<br/>- Bootstrap dns-direct только для доменных outbound"]
        LOC["locale_sync.py + redaction.py<br/>- Туннельный socks5h GeoIP TZ/locale sync (fail-soft)<br/>- Одноразовый 0600 бэкап и auto-revert при stop/direct<br/>- 2-слойная редакция секретов (O_NOFOLLOW, 0600 diag)"]
        SRC --> PRS --> CAT --> PRB
        LOC --- CAT
        LOC --- PRB
    end

    subgraph DPLANE["2. Data Plane — Pinned sing-box 1.12.8 / libbox (CGO_ENABLED=0)"]
        ENG["TUN (sing-tun, stack=mixed, auto_redirect=0) / Mixed (:2080)<br/>dns-in (:1053 -> dns-remote DoH) | Clash API (127.0.0.1:9090)<br/>Status UI (127.0.0.1:9099, D4 status-snapshot.json изоляция)"]
    end

    subgraph PORTS["3. Шесть платформенных портов адаптации (поставляются в дереве)"]
        direction LR
        P1["P1. Init / Lifecycle<br/>systemd + failclosed /<br/>OpenRC / runit /<br/>supervisor (в дереве)"]
        P2["P2. Firewall & Routing<br/>atomic iptables-restore /<br/>native nftables<br/>(table inet devinfra_vpn)<br/>+ captive-portal TTL"]
        P3["P3. System DNS<br/>systemd-resolved /<br/>openresolv / netconfig /<br/>dnsmasq / NAT :53"]
        P4["P4. Privilege & MAC<br/>Polkit EUID==0 / D4<br/>изоляция vpnstatus /<br/>AppArmor / SELinux"]
        P5["P5. Storage & Packaging<br/>FHS / Immutable /opt /<br/>tmpfs / Nix store /<br/>deb / rpm / apk / aar"]
        P6["P6. Events & UX<br/>NetworkManager /<br/>systemd-sleep / elogind /<br/>consistency check / :9099"]
    end

    CORE <==> DPLANE
    CORE <==> PORTS
    DPLANE <==> PORTS
```

---

## 2. Неизменные архитектурные инварианты («Красные линии» для любой ОС)

При переносе на **любой** дистрибутив Linux или мобильную платформу следующие 8 инвариантов остаются обязательными:

1. **Защита от петли маршрутизации (Anti-Loop Bypass):**
   - Классический Linux (root / `CAP_NET_ADMIN`): исходящие сокеты `sing-box` и bootstrap-загрузчика помечаются `SO_MARK = 0xff` (`routing_mark: 255`), а Policy Routing правило `ip rule add fwmark 0xff lookup main priority 100` отправляет их напрямую в физический шлюз в обход `sing-tun`. Bootstrap DNS-резолвер (`ctl.py resolve-marked`) также отправляет UDP-запросы с `SO_MARK = 255`, чтобы не попасть в собственный NAT-перехват `:53`.
   - Android (Non-Root): вызов `VpnService.protect(socketFd)` регистрирует сокет в системном демоне `netd` в обход виртуального `tunFd`.
2. **Host-Safe Fail-Closed Kill-Switch и 6 заблокированных metadata CIDR:**
   - Категорически запрещено вызывать `iptables -F OUTPUT`, `ip6tables -F OUTPUT` или `nft flush ruleset` — это разрушает правила UFW, `firewalld`, Docker, Podman, Libvirt, Fail2ban и Tailscale.
   - Работа ведётся **строго** в изолированных цепочках (`DEVINFRA_OUT`, `DEVINFRA_OUT6`, `DEVINFRA_BS`, `DEVINFRA_CP`, `DEVINFRA_FWD`, `DEVINFRA_DNS_NAT`, `DEVINFRA_MASQ`) через атомарный `iptables-restore`/`ip6tables-restore` либо в нативной таблице `table inet devinfra_vpn` (`priority filter - 10`).
   - Все 6 cloud/host metadata CIDR (`169.254.169.254/32`, `169.254.170.2/32`, `169.254.169.250/32`, `169.254.169.253/32`, `fd00:ec2::254/128`, `100.100.100.200/32`) жёстко блокируются **строго выше** `fwmark 0xff`, `bootstrap`, `captive-portal`, LAN и Tailscale, вычитаются из `route_exclude_address` и отклоняются в `sing-box` `route.rules`.
   - По умолчанию `VPN_IPV6_MODE=block` задаёт `ipv4_only` + `ip_version: 6 -> reject` + ядерный IPv6 REJECT; `OnFailure=devinfra-vpn-killswitch-failclosed.service` удерживает блокировку при сбое (`ExecStop=teardown` отсутствует).
   - Временный вход в Wi-Fi (`vpn-ctl captive-portal`) ограничен `<= 600s` (по умолчанию `180s`) и автоматически очищается `vpn-watchdog.sh`.
3. **Full-Tunnel DNS/IP-синхронизация и инвариант отсутствия bootstrap-петли:**
   - Системный DNS привязывается к туннелю (`resolvectl` / `resolvconf`), прямые обращения `:53` UDP/TCP перехватываются NAT-правилом (`DEVINFRA_DNS_NAT` / `table inet devinfra_vpn` -> `127.0.0.1:1053`), а в конфиге задаются `route.final = "proxy-select"`, `dns.final = "dns-remote"`, `route.default_domain_resolver = "dns-remote"` и `hijack-dns`.
   - Поле `domain_resolver: "dns-direct"` выставляется строго у **доменных** proxy/detour/upstream outbound-ов (чтобы подключение к самому VPN не зацикливалось на `dns-remote`); **литеральные IP** не получают `domain_resolver`, исключая прямые DNS-запросы.
   - `VPN_TUN_AUTO_REDIRECT=0` по умолчанию (opt-in после проверки поддержки ядра); `VPN_PROBE_NODES=0` по умолчанию (без прямого `SO_MARK=255` пробинга).
4. **Односерверный пиннинг и запрет тихого автопереключения (`Zero Silent Failover`):**
   - Полный каталог из всех подписок (`500–2000+` узлов в `nodes.catalog.json`) отделён от активного конфига `config.active.json`.
   - По умолчанию (`VPN_SINGLE_NODE_MODE=1`, `VPN_AUTO_FAILOVER=0`) в `sing-box` загружен **строго 1 выбранный пользователем узел**, а выход `direct` никогда не включается внутрь селектора `proxy-select` (прямой выход возможен только явной командой `vpn-ctl direct` или через Polkit emergency bypass).
5. **Строгая 2-шаговая изоляция HWID (`hwid=auto`) и TLS-политик:**
   - Для обычных `https://` URL шаг 1 идёт **без** `x-hwid`; шаг 2 (`Happ/...` + `x-hwid` + `Linux-Desktop`) включается автоматически только при Happ-challenge, отказе по UA или `0` валидных узлов. Заголовки сбрасываются при кросс-доменном редиректе и **никогда** не отправляются в `nekobox`.
   - Узлы с `allowInsecure: true` без криптографического пиннинга отвергаются при `VPN_ALLOW_INSECURE=0` (мост `pinned_tls_compat=on` разрешён только при наличии реального непустого пина в Xray-конфиге).
6. **Межпроцессная атомарность (`flock` + пакетный `bootstrap-allow` + rollback):**
   - Все мутирующие операции (`init`, `update`, `select`, смена режима, хуки сети и сна) сериализуются через `/run/devinfra-vpn/ctl.lock`, а обновления метрик и кэша репутации — через `metrics.lock`.
   - Окно `DEVINFRA_BS` открывается пакетно для всех доменов подписок (строго для `UID 0`) до старта параллельного пула загрузки и гарантированно закрывается в `finally`.
   - При обновлении (`install.sh`) создаётся снапшот кода и state-файлов с автоматическим откатом при ошибке `sing-box check` или `vpn-ctl init`.
7. **Честное разделение репутации `entry_ip` / `exit_ip*` и туннельный `locale_sync`:**
   - Входной IP прокси-сервера из DNS (`kind: "entry_ip"`, TTL 24 ч) и реальный выходной IP в интернет через туннель (`kind: "exit_ip"`, TTL 72 ч, метка `*`) никогда не смешиваются в `ip_reputation_cache.json`.
   - `locale_sync.py` и `scripts/check-browser-consistency.sh` опрашивают GeoIP строго через `socks5h://127.0.0.1:${VPN_MIXED_PORT}` (отказ в режиме `direct`, SSRF-фильтр, fail-soft, одноразовый `0600` бэкап `locale_sync.orig.json` с авто-откатом).
8. **Строгая изоляция `vpnstatus` (`D4`), двухслойная защита секретов и `O_NOFOLLOW` `0600`:**
   - Пользователь `vpnstatus` никогда не входит в `systemd-journal`, не читает `clash_secret`, ограничен `InaccessiblePaths=-/etc/devinfra-vpn -/var/lib/devinfra-vpn` и читает только `0640 root:vpnstatus` `/run/devinfra-vpn/status-snapshot.json`, `0644` `status.env`/`nodes.metrics.json` и `0640 root:vpnstatus` `/var/log/devinfra-vpn/sing-box.log`.
   - Любой диагностический отчёт (`vpn-ctl diag`, путь с таймштампом `diag-YYYYMMDD-HHMMSS/diag-report.txt`, `0600`, `O_NOFOLLOW`; в `4627ef1` также обновляется симлинк `diag/latest`) или поток логов (`vpn-ctl logs`, дашборд `:9099`) проходит структурную маскировку ключей и полнотекстовый regex-фильтр.

---

## 3. Жизненный цикл трафика и конфигурации

### 3.1. Data Plane пакета в ядре Linux

```mermaid
sequenceDiagram
    autonumber
    participant App as Приложение / Контейнер
    participant Kernel as Ядро Linux (Netfilter + Policy Routing)
    participant DnsIn as sing-box dns-in (127.0.0.1:1053)
    participant Tun as sing-box TUN (sing-tun, stack=mixed)
    participant NIC as Физический интерфейс (eth0 / wlan0)

    App->>Kernel: DNS-запрос (:53 UDP/TCP на 127.0.0.53 или 8.8.8.8)
    Kernel->>DnsIn: DEVINFRA_DNS_NAT REDIRECT -> 127.0.0.1:1053 (кроме fwmark 0xff)
    DnsIn->>Tun: DoH-запрос через активный прокси-outbound
    Tun->>NIC: Шифрованный пакет (SO_MARK=0xff -> ip rule lookup main)

    App->>Kernel: TCP / UDP / QUIC трафик в интернет
    Kernel->>Tun: Маршрут по умолчанию -> sing-tun (исключая LAN / мосты Docker)
    Note over Kernel: DEVINFRA_OUT / DEVINFRA_OUT6 блокируют<br/>любой прямой пакет в NIC без fwmark=0xff и DoT :853
    Tun->>NIC: Инкапсулированный поток VLESS / Hysteria2 / WG / TUIC (SO_MARK=0xff)
```

### 3.2. Контракты 6 платформенных адаптеров (и текущая привязка в коде `v3.0`)

Все пути и бэкенды уже параметризованы в [`lib/adapters.sh`](../lib/adapters.sh) и [`lib/ubuntu_vpn/config.py`](../lib/ubuntu_vpn/config.py), поэтому ядро `lib/ubuntu_vpn/` **не требует правок** при переносе на другой дистрибутив:

| Порт адаптации | Переменные управления в `v3.1` | Уже реализовано и поставляется в дереве | Что добавляется для новых ОС |
| :--- | :--- | :--- | :--- |
| **P1. InitAdapter** | `VPN_INIT_BACKEND` (`auto\|systemd\|openrc\|runit\|supervisor\|none`) | `systemd` (+ `killswitch-failclosed`), `openrc` (`init/openrc/*`), `runit` (`init/runit/*`), `supervisor` (`init/supervisor/devinfra-vpn.conf`) | `sysvinit` (`/etc/init.d`), `dinit`, `s6`, `procd` (OpenWrt), Android `VpnService` |
| **P2. FirewallAdapter** | `VPN_FW_BACKEND` (`auto\|iptables-nft\|iptables-legacy\|iptables\|nftables`) | Атомарные `iptables-nft` / `iptables-legacy` / `iptables` (`DEVINFRA_*`) **и** нативная атомарная `nftables` (`table inet devinfra_vpn`), 6 IMDS CIDR, `captive-portal` TTL | OpenWrt `fw4`, TPROXY `mangle`, Android `netd` |
| **P3. DnsAdapter** | `VPN_DNS_BACKEND` (`auto\|systemd-resolved\|resolvconf\|nat-redirect\|direct-file`) | Все 4 режима (с защитой симлинка `systemd-resolved` и автофолбэком в `nat-redirect`) | `netconfig` (openSUSE), `dnsmasq` UCI (OpenWrt), `VpnService.Builder.addDnsServer` |
| **P4. PrivilegeAdapter** | `Polkit` (`io.devinfra.vpn.policy`), `systemd` `CapabilityBoundingSet`, user `vpnstatus` | `pkexec` bypass (`EUID == 0`), `D4`-изоляция `vpnstatus` (`status-snapshot.json`, без `systemd-journal`/`clash_secret`), `0600` + `O_NOFOLLOW` + аудит `vpn.env` | SELinux `.te`/контексты, AppArmor профиль, ALT `control`, Astra Parsec МКЦ |
| **P5. StorageAdapter** | `HOST_VPN_{LIB,ETC,STATE,RUN,LOG}_DIR`, `SING_BOX_BIN` | FHS (`/usr/local/lib`, `/etc`, `/var/lib`, `/run`, `/var/log` + non-root XDG fallback) | `/opt` или `/var/lib/.../opt` (Immutable ОС), `/tmp` `tmpfs` (OpenWrt), Nix Store |
| **P6. EventAndUxAdapter** | `VPN_NOTIFY_BACKEND` (`auto\|dbus-notify\|none`), `hooks/*`, `scripts/*` | `NetworkManager` dispatcher, `systemd-sleep`, `elogind` sleep hook, `locale_sync.py`, `scripts/check-browser-consistency.sh` (`vpn-ctl consistency`), Wayland/X11 `notify-send`, `:9099` UI | `etcnet` хуки (ALT Linux), `netlink`/D-Bus монитор (Mobile Linux), `NetworkCallback` (Android) |

---

## 4. Полная матрица адаптации (покрытие 95–99% Linux-based ОС и Android)

### A. Семейство Debian / Ubuntu (~45–50% рынка Linux на десктопах и серверах)

*Дистрибутивы:* **Ubuntu (20.04 / 22.04 / 24.04+ LTS), Debian (11 / 12 / 13), Linux Mint, Pop!_OS, Kali Linux, Zorin OS, Elementary OS, MX Linux, Raspberry Pi OS (arm64/armv7).**

- **Статус готовности `v3.0`:** работает «из коробки» (`V3` на Ubuntu; `V2`-совместимо на остальных).
- **Ключевые нюансы эксплуатации и пакетирования:**
  1. **Двойной путь DNS в Ubuntu/Debian (`127.0.0.53` vs `nss-resolve`):** glibc-программы ходят в `systemd-resolved` по локальному сокету (обслуживается `resolvectl dns sing-tun 1.1.1.1` + `domain ~.`), тогда как статические Go/Rust-бинарники, Node.js и `dig` шлют UDP `:53` напрямую — их прозрачно перехватывает `DEVINFRA_DNS_NAT -> 127.0.0.1:1053`. Оба механизма должны работать одновременно.
  2. **Ubuntu 24.04+ AppArmor:** при установке в `/usr/local/lib/devinfra-vpn/` бинарник работает в `unconfined`. При сборке официального `.deb`-пакета с путём `/usr/lib/devinfra-vpn/sing-box` добавляется профиль `/etc/apparmor.d/usr.lib.devinfra-vpn.sing-box` с разрешениями `capability net_admin`, `capability net_bind_service`, `capability net_raw`, `/dev/net/tun rw`.
  3. **Debian 12/13 без `systemd-resolved` и без `iptables` по умолчанию:** на минимальном netinst Debian часто нет `systemd-resolved` (стоит простой `/etc/resolv.conf`) и установлен только `nftables`. До перехода на нативный `nft`-бэкенд пакету/инсталлятору достаточно зависимости `Depends: python3 (>= 3.10), iptables, iproute2, curl`. `DnsAdapter` автоматически выберет `nat-redirect`, не ломая `/etc/resolv.conf`.
  4. **MX Linux (особенность двойного Init!):** по умолчанию MX Linux грузится с **`SysVinit`**, хотя бинарник `systemd` присутствует на диске! Проверка в `detect_init_backend()` (`[[ -d /run/systemd/system ]]`) уже написана правильно — она проверяет именно *запущенный* `systemd`, а не просто наличие `systemctl`. Для SysVinit-режима MX Linux добавляется init-скрипт `/etc/init.d/devinfra-vpn` (`LSB header` с `X-Start-Before: networking`).
  5. **Raspberry Pi OS / ARM SBC:** `install.sh` уже определяет `aarch64` → `linux-arm64`; для 32-битных `armv7l` добавляется SHA256-хэш архива `sing-box-1.12.8-linux-armv7.tar.gz`.

---

### B. ALT Linux (Альт Линукс) и российские корпоративные дистрибутивы

#### 1. ALT Linux (Альт Рабочая станция, Альт Сервер, Simply Linux — ветки `p10`, `p11`, `Sisyphus`)

ALT Linux — независимая ветка Linux со собственной инфраструктурой (`apt-rpm`, `etcnet`, `control`, `alterator`), поэтому при адаптации под ALT учитываются **5 специфичных отличий от Ubuntu/Fedora**:

| Подсистема ALT Linux | Отличие от Ubuntu | Точный рецепт адаптации для `ubuntu-vpn` v3.0 |
| :--- | :--- | :--- |
| **Сетевой стек: `etcnet` vs `NetworkManager`** | На Альт Рабочей станции обычно активен `NetworkManager`, но на **Альт Сервере** (и части рабочих станций) сетью управляет **`etcnet`** (`/etc/net/ifaces/*`), поэтому хук `/etc/NetworkManager/dispatcher.d/90-devinfra-vpn` там не вызовется. | Сохранить NM-хук и добавить поддержку `etcnet`: скрипт `/etc/net/scripts/ifup-post-local` (или `/etc/net/ifaces/default/fw/custom`), вызывающий `vpn-ctl init` под `ctl.lock` при поднятии физического аплинка (`$1 != "lo" && $1 != "sing-tun"`). |
| **DNS-резолвинг (`openresolv` / `/etc/resolv.conf`)** | В `p10`/`p11` по умолчанию чаще используется `openresolv` (`resolvconf`) или прямая запись NM/etcnet в `/etc/resolv.conf`, а не `systemd-resolved`. | `DnsAdapter` в `lib/adapters.sh` уже автоматически обнаруживает `resolvconf`, а при его отсутствии переключается на `nat-redirect` (`DEVINFRA_DNS_NAT :53 -> 127.0.0.1:1053`), что гарантирует отсутствие DNS-утечек и в NM, и в `etcnet`. |
| **Механизм `control` и `su -` вместо `sudo`** | В свежеустановленном ALT Linux `sudo` по умолчанию может быть ограничен политикой `/usr/sbin/control sudo` (администраторы часто работают через `su -`, где переменная `$SUDO_USER` пуста!). | 1. Проверка прав в `vpn-ctl` уже опирается на `id -u == 0`, поэтому команды работают и через `sudo`, и через `su -`.<br>2. В `vpn-diag.sh` при пустом `$SUDO_USER` отчёт безопасно остаётся `0600 root:root` (либо копируется через `--out`).<br>3. В документации для ALT указать настройку `control sudo wheelonly` при желании работать через `sudo`. |
| **Пакетная база `apt-rpm` и пути `systemd`** | Используется `apt-get` поверх `.rpm` пакетов; системные юниты пакетов лежат в `/lib/systemd/system`, локальные — в `/etc/systemd/system`, системный шелл `/bin/sh` — `bash`/`ash`, Python 3.10+ (в `p10`) / Python 3.12 (в `p11`). | `install.sh` ставит юниты в `/etc/systemd/system` и пакет `lib/ubuntu_vpn/` в `/usr/local/lib/devinfra-vpn` — это на 100% совместимо с `p10`/`p11`. Для RPM-сборки под ALT spec-файл ставит файлы в `%_libexecdir/devinfra-vpn` и `%_unitdir`, передавая `HOST_VPN_LIB_DIR=%_libexecdir/devinfra-vpn`. |
| **Файрвол (`iptables` / `nftables` / `alterator-net-iptables` / `efw`)** | На `p10` преобладает `iptables` (legacy/nft), на `p11` — `iptables-nft` и `nftables`; возможен модуль `efw` в Alterator. | Выделенные jump-цепочки `DEVINFRA_*` (`-I OUTPUT 1 -j DEVINFRA_OUT`) корректно уживаются с `efw`; перезапуск `efw` перехватывается вызовом `vpn-ctl init`. |

#### 2. Astra Linux (Special Edition 1.7 / 1.8 «Смоленск» / «Воронеж» / «Орёл»)
- **Мандатный контроль целостности (МКЦ) и доступа (МРД) Parsec:**
  - Демон `devinfra-sing-box.service` и управляющие скрипты должны устанавливаться от `root` на высоком уровне целостности (`pdp-id` / `astra-mic-control`).
  - Если включён режим блокировки интерпретаторов (**`astra-interpreters-lock`**) и ЗПС (замкнутая программная среда, `digsig`), неподписанные `.py`/`.sh` из `/usr/local/lib` будут отклонены ядром: для ЗПС код упаковывается в подписанный `.deb`-пакет в `/usr/lib/devinfra-vpn` с ГОСТ-подписью ELF-бинарника `sing-box` (`bsign` / `astra-digsig`), либо управляющий слой компилируется в единый подписанный ELF.

#### 3. РЕД ОС (RED OS 7.3 / 8) и РОСА (ROSA Fresh / Chrome / Cobalt)
- Базируются на RPM + `dnf` + `systemd` + `NetworkManager` + `firewalld`.
- В **РЕД ОС** по умолчанию активен **SELinux в режиме `Enforcing`** — применяются те же контексты `bin_t` / `var_lib_t`, что и для RHEL/Fedora (см. раздел 4C ниже).

---

### C. Семейство Fedora / RHEL / Enterprise RPM

*Дистрибутивы:* **Fedora (40 / 41+), RHEL (8 / 9 / 10), Rocky Linux, AlmaLinux, CentOS Stream, Oracle Linux, Amazon Linux 2023.**

1. **SELinux (`Enforcing` по умолчанию):**
   - `systemd` запретит запуск `/usr/local/lib/devinfra-vpn/sing-box`, если файл скопирован из домашнего каталога с меткой `user_home_t`.
   - В `install.sh` / RPM `%post` обязательно выполнять:
     ```bash
     restorecon -Rv /usr/local/lib/devinfra-vpn /etc/devinfra-vpn /var/lib/devinfra-vpn /var/log/devinfra-vpn
     ```
     (при нестандартном пути `/opt/devinfra-vpn` — `semanage fcontext -a -t bin_t '/opt/devinfra-vpn/sing-box'` и `bin_t` для `.sh`/`.py`).
2. **Сосуществование с `firewalld` и отсутствие `iptables` в новых Fedora:**
   - В Fedora 41+ пакет `iptables-nft` может не стоять по умолчанию (есть только `nft`), а команда `firewall-cmd --reload` пересобирает собственные таблицы `firewalld`.
   - **Решение:** поставляемый в дереве нативный бэкенд `VPN_FW_BACKEND=nftables` (автовыбор `nftables-only` при отсутствии `iptables`) загружает независимую таблицу `table inet devinfra_vpn` (`priority filter - 10`, `priority dstnat - 10`), которая работает без пакета `iptables` и не затрагивается `firewalld` при `--reload`.

---

### D. Arch, openSUSE, Gentoo и независимые rolling/source-дистрибутивы

| Семейство ОС | Специфика системы | Адаптация `ubuntu-vpn` v3.0 |
| :--- | :--- | :--- |
| **Arch Linux / Manjaro / EndeavourOS / CachyOS / Garuda** | - Конструктор сетевых стеков (`NetworkManager`, `systemd-networkd` + `iwd`, `systemd-resolved`, `openresolv`).<br>- **Обновление ядра `pacman -Syu`:** старые модули `/usr/lib/modules/$(uname -r)` удаляются до перезагрузки, из-за чего `modprobe tun` падает с ошибкой. | - Автодетект `adapters.sh` покрывает все комбинации DNS.<br>- Для `systemd-networkd` (без NM) добавить лёгкий `networkd-dispatcher` хук (`/etc/networkd-dispatcher/routable.d/90-devinfra-vpn`).<br>- В `preflight` проверять `[[ -c /dev/net/tun ]]` или наличие `/lib/modules/$(uname -r)` и выдавать понятную подсказку: *«Ядро обновлено, перезагрузите систему перед стартом TUN»*. |
| **openSUSE (Tumbleweed / Leap) и SLES** | - Утилита `netconfig` затирает прямые правки `/etc/resolv.conf`; на серверах используется `wicked` вместо NM.<br>- ФС **`btrfs` + `snapper`**: корень и `/etc` откатываются снапшотами, а `/var/lib` вынесен в отдельный subvolume. | - Использовать `VPN_DNS_BACKEND=nat-redirect` (или `systemd-resolved` на новых Tumbleweed) — `/etc/resolv.conf` не модифицируется.<br>- Текущая архитектура `v3.0` (секреты источников в `/etc/devinfra-vpn`, а мутабельный каталог, метрики и `selected_node` в `/var/lib/devinfra-vpn`) идеально совместима со `snapper rollback`. |
| **Gentoo / Calculate Linux / Slackware** | - Выбор между `OpenRC` и `systemd` (Gentoo/Calculate) либо BSD-style `rc.d` (Slackware).<br>- Кастомные ядра без части модулей Netfilter. | - `OpenRC` уже поддержан в `InitAdapter` (`rc-service`).<br>- Проверить опции ядра по чеклисту из раздела 6 (`CONFIG_TUN`, `CONFIG_IP_MULTIPLE_TABLES`, `CONFIG_NETFILTER_XT_MATCH_OWNER` / `CONFIG_NFT_SOCKET`). |

---

### E. Неизменяемые (Immutable / Atomic) и декларативные Linux-ОС

*Дистрибутивы:* **SteamOS 3 (Steam Deck), Fedora Silverblue / Kinoite / Bazzite / Bluefin, openSUSE MicroOS / Aeon, NixOS, Guix System, Flatcar / Fedora CoreOS.**

1. **Immutable-десктопы и игровые ОС (`SteamOS`, `Bazzite`, `Silverblue`, `MicroOS`):**
   - **Ограничение:** каталог `/usr` (включая `/usr/local` на SteamOS!) смонтирован в **Read-Only** или полностью перезаписывается при A/B OTA-обновлении образа ОС, тогда как `/etc` и `/var` сохраняются между обновлениями.
   - **Готовая адаптация через переменные `v3.0` (0 изменений в Python-ядре):**
     - Устанавливать код и `sing-box` в `/var/lib/devinfra-vpn/app` (или `/opt/devinfra-vpn`, если `/opt` симлинкован в `/var/opt`).
     - В systemd-юнитах в `/etc/systemd/system/devinfra-*.service` задать `Environment=HOST_VPN_LIB_DIR=/var/lib/devinfra-vpn/app` и `Environment=SING_BOX_BIN=/var/lib/devinfra-vpn/app/sing-box`, а симлинк `vpn-ctl` положить в `/var/lib/devinfra-vpn/bin` (или `~/.local/bin` пользователя `deck`).
     - На SteamOS в игровом режиме (GameScope / Wayland) `discover_desktop_session()` в `adapters.sh` уже умеет находить Wayland-сокет `/run/user/1000/wayland-*`.
2. **NixOS (декларативная ОС без FHS):**
   - Отсутствуют `/bin/bash`, `/usr/local/bin` и императивный `/etc`.
   - Адаптация оформляется в виде **`flake.nix` + NixOS Module (`services.ubuntu-vpn`)**:
     - `pkgs.sing-box` (закреплённый `1.12.8`) и `pkgs.python3` передаются через `SING_BOX_BIN` и `PATH` systemd-юнитов;
     - `HOST_VPN_LIB_DIR` указывает прямо на неизменяемый путь в `/nix/store/...-ubuntu-vpn-lib`;
     - секреты (`vpn.env` / `subscriptions.conf`) монтируются в `/run/secrets/devinfra-vpn` с правами `0600` через `sops-nix` или `agenix` (`HOST_VPN_ETC_DIR=/run/secrets/devinfra-vpn`).

---

### F. Минималистичные Non-systemd дистрибутивы, роутеры и встраиваемые ОС

| Платформа | Среда выполнения | Точная схема адаптации `v3.0` |
| :--- | :--- | :--- |
| **Alpine Linux** *(контейнеры, edge-серверы, база postmarketOS)* | `OpenRC` + **`musl libc`** + `BusyBox` + `nftables` | - Официальный бинарник `sing-box` собран статически (`CGO_ENABLED=0`) и работает на `musl` без пересборки.<br>- В `v3.0` горячие циклы уже очищены от GNU-специфичных вызовов `awk`/`stat`/`readlink` в пользу стандартной библиотеки Python (`apk add python3 bash iproute2 iptables curl util-linux` — пакет `util-linux` нужен для `flock` в shell).<br>- Сервисы запускаются через `OpenRC` `supervise-daemon` в `/etc/init.d/devinfra-sing-box` с `depend() { before net; }` для kill-switch. |
| **Void Linux / Artix / Devuan / Chimera** | `runit` / `dinit` / `s6` / `sysvinit` | - В `runit` (`/etc/sv/devinfra-sing-box/run`) нет аналога `Before=network-pre.target`: ранний kill-switch ставится в `/etc/runit/core-services/05-devinfra-killswitch.sh`, а сам `run`-скрипт вызывает `exec chpst ... sing-box run -c /var/lib/devinfra-vpn/config.active.json`. |
| **OpenWrt / ImmortalWrt / Keenetic (Entware)** | `procd` + **`fw4` (`nftables`)** + `dnsmasq` + MIPS/ARM + **Flash 16–128 МБ, RAM 128–512 МБ** | 1. **Защита Flash-памяти от износа:** задать `HOST_VPN_STATE_DIR=/tmp/devinfra-vpn/state` и `HOST_VPN_LOG_DIR=/tmp/devinfra-vpn/log` (`tmpfs` в RAM); во флеше (`/etc/devinfra-vpn`) хранить только `subscriptions.conf` и `selected_node`.<br>2. **Лимит RAM:** запускать `sing-box` с `GOMEMLIMIT=45MiB` и строго в односерверном режиме (`VPN_SINGLE_NODE_MODE=1`), ротацию `cache.db` снизить с `16 MiB` до `2 MiB`.<br>3. **Транзитный трафик LAN (`br-lan` -> `FORWARD`):** роутер проксирует клиентов сети, а не только свой `OUTPUT` — добавить include для `fw4` (`/etc/nftables.d/90-devinfra-vpn.nft`), обязательно включить **TCP MSS clamping** (`tcp flags syn tcp option maxseg size set rt mtu`) и на слабых MIPS/ARMv7 предпочесть **`redirect` / `TPROXY` inbound** вместо `TUN`.<br>4. На ультра-малых роутерах без Python (`< 32 МБ` Flash) конфиг компилируется ядром `ubuntu_vpn` на ПК и деплоится на роутер готовым JSON. |

---

### G. Экосистема Android (Non-Root, Root Magisk/KernelSU/APatch, Termux, Mobile Linux)

Android работает на ядре Linux, но радикально отличается от десктопного GNU/Linux в userspace: **Bionic libc**, отсутствие `systemd`/`glibc`/FHS, жёсткая песочница **SELinux** для каждого UID приложения, централизованный демон маршрутизации **`netd`** и агрессивное энергосбережение **Doze Mode**. Поэтому адаптация под Android делится на **3 чётких сценария**:

```mermaid
flowchart LR
    UVPN["Ядро ubuntu-vpn v3.0<br/>(Мультиподписка, фильтрация,<br/>URLTest, пиннинг, изоляция HWID)"]
    UVPN -->|"1. Готовый мост экспорта"| A1["Android Non-Root (SFA / Happ / NekoBox)<br/>vpn-ctl export-sfa -> profile.json<br/>vpn-ctl export-uris -> share URIs"]
    UVPN -->|"2. Собственный Android-клиент"| A2["Android Non-Root App (Kotlin + libbox.aar)<br/>android.net.VpnService + protect(fd)<br/>System Always-On Kill-Switch"]
    UVPN -->|"3. Root / Userspace режимы"| A3["Rooted Android (Magisk/KernelSU TPROXY)<br/>или Termux (Unprivileged Proxy :2080)"]
```

#### 1. Android Non-Root (99% смартфонов и планшетов, Android 10–15+)
Обычное приложение не имеет `CAP_NET_ADMIN` и не может вызывать `iptables` или открывать `/dev/net/tun` напрямую.

- **Уже работающая интеграция с `ubuntu-vpn` v3.0 сегодня:**
  - Команда `sudo vpn-ctl export-sfa android-profile.json` очищает Linux-специфичные поля (`auto_route`/`auto_redirect`, `routing_mark: 255`, `dns-in :1053`, локальный `clash_api` секрет) и выдаёт готовый профиль для официального клиента **`sing-box for Android (SFA)`**.
  - Команда `sudo vpn-ctl export-uris uris.txt [--source <name>]` синтезирует переносимые URI (включая параметры Reality и `allowInsecure=1` для pinned Xray-сертификатов) для импорта в **NekoBox for Android / v2rayNG / Happ / Hiddify**.
- **Архитектура нативного Android-порта (если переносится клиентское приложение поверх правил `ubuntu-vpn`):**
  1. **Движок:** `sing-box` собирается через `gomobile` в библиотеку **`libbox.aar`** и встраивается в Android `ForegroundService` (`foregroundServiceType="specialUse"` / `systemExempted` на Android 14+).
  2. **TUN и защита от петли:** вместо `ip tuntap` и `SO_MARK 0xff` вызывается `VpnService.Builder().setMtu(1280).addAddress("198.18.0.1", 30).addRoute("0.0.0.0", 0).addRoute("::", 0).addDnsServer("198.18.0.2").establish()`, который возвращает `ParcelFileDescriptor` (`tunFd`), передаваемый в `libbox`; каждый исходящий сокет прокси защищается вызовом `VpnService.protect(fd)`.
  3. **Kill-Switch уровня ОС:** включается системными настройками Android **«Постоянная VPN» (Always-on VPN)** + **«Блокировать соединения без VPN» (Block connections without VPN)** при `allowBypass()` = выкл. В этом режиме сам системный `netd` блокирует в ядре любой трафик (включая IPv6) мимо `tunFd` — с нулевым окном утечки при ребуте.
  4. **Ловушка Android Private DNS (DoT `:853`):** если в настройках Android включён «Персональный DNS-сервер» (`dns.google`), система шлёт DoT внутри `tunFd` на порт `853`; `sing-box` должен либо пропускать `:853` через прокси-outbound (а не блокировать, если резолвер внешний и доверенный), либо приложение должно предупреждать пользователя переключить Private DNS в режим «Авто».
  5. **Мобильные сети, Doze и Split Tunneling:**
     - Подписка на `ConnectivityManager.NetworkCallback` (`onAvailable` / `onCapabilitiesChanged`) вместо 15-секундного таймера `vpn-watchdog.sh` — мгновенный `resetNetwork()` при переходе Wi-Fi ↔ LTE/5G без разряда батареи.
     - Per-App исключения (банки, локальные сервисы, Android Auto) через `VpnService.Builder.addDisallowedApplication(pkg)`.
     - Для Happ-подписок на Android стабильный `x-hwid` формируется из `Settings.Secure.ANDROID_ID` (в Android 8+ он уже изолирован по ключу подписи приложения) с сохранением **строго того же правила `v3.0`**: никогда не отправлять `x-hwid` на не-Happ источники!

#### 2. Rooted Android (Magisk / KernelSU / APatch)
- Есть полный `root`, можно запускать статический `arm64` бинарник `sing-box` демоном из `/data/adb/service.d/`.
- **Критическая особенность `netd`:** Android управляет десятками таблиц маршрутизации (`wlan0`, `rmnet_data0`, IMS/VoLTE, Wi-Fi Hotspot) через правила `ip rule` с приоритетами `10000–32000`. Наивный `tun` + `auto_route` ломает **раздачу интернета (Hotspot)** и **звонки VoLTE/VoWiFi**!
- **Правильная адаптация:** использовать режим **`TPROXY`** в таблице `mangle` / `nftables` (или `ip rule` с приоритетом `9000` ниже локальных правил `netd`), обязательно исключая системные UID: `0` (`root`), `1000` (`system`), `1001` (`radio` — VoLTE/IMS), `1052` (`tethering` / `dnsmasq` точки доступа) и `1051` (`netd`).

#### 3. Android Termux (без Root, прямо из репозитория `ubuntu-vpn`!)
- Внутри Termux без root недоступны `/dev/net/tun` и `iptables`, **но управляющее Python-ядро `lib/ubuntu_vpn/` и режим `proxy` совместимы с Termux напрямую**:
  - Устанавливаются `pkg install python sing-box curl`;
  - Задаются пользовательские пути `HOST_VPN_ETC_DIR=$PREFIX/etc/devinfra-vpn`, `HOST_VPN_STATE_DIR=$PREFIX/var/lib/devinfra-vpn`, `HOST_VPN_RUN_DIR=$PREFIX/var/run/devinfra-vpn`, `SING_BOX_BIN=$PREFIX/bin/sing-box`;
  - В режиме `proxy` (`mixed-in` на `127.0.0.1:2080`, без TUN и без root) работают мультиподписки `update`, 2-фазный `urltest`, `select --best` и локальный SOCKS5/HTTP-прокси для всех CLI-инструментов и браузеров с поддержкой SOCKS5.

#### 4. Чистый Mobile Linux (postmarketOS, Mobian, Ubuntu Touch, Sailfish OS, Droidian)
- Полноценный Linux (`Alpine`/`Debian`/`systemd`), но смартфон засыпает в `Suspend-to-RAM` каждые 30–60 секунд и меняет базовые станции через `ModemManager`.
- Адаптация: отключить постоянный фоновый `vpn-watchdog.service` (чтобы не будить модем каждые 15 с) и опираться на хуки пробуждения (`hooks/devinfra-vpn-sleep` / D-Bus `org.freedesktop.login1.Manager.PrepareForSleep`) и события `ModemManager`.

---

### H. Виртуализация, WSL2, контейнеры и ChromeOS

| Среда | Специфика сети и ядра | Адаптация `ubuntu-vpn` v3.0 |
| :--- | :--- | :--- |
| **VirtualBox / VMware / QEMU NAT** *(проверено в `v3.0`)* | Ограниченная таблица NAT-трансляций гипервизора (`10.0.2.x`) захлёбывается при залпе из 60+ параллельных TLS/UDP соединений; при двойном VPN (хост + гость) падает эффективный MTU. | Уже встроено в `v3.0`: 2-фазный `urltest` ограничивает параллелизм L7 до `14` и автоматически снижает его (`14 -> 8 -> 4`) при серии таймаутов; при двойном VPN задаётся `VPN_MTU=1200`. |
| **WSL2 (Windows 10/11)** | Нет `systemd-resolved` (Windows генерирует `/etc/resolv.conf`), в старых ядрах Microsoft может не быть `xt_owner`; в Windows 11 23H2+ появился режим `networkingMode=mirrored`. | 1. В `/etc/wsl.conf` включить `[boot] systemd=true` и `[network] generateResolvConf=false`.<br>2. Если ядро WSL2 собрано без `xt_owner`, демон автоматически переключается в безопасный `vpn-ctl proxy` (`127.0.0.1:2080`, доступный и из самой Windows!). |
| **Proxmox LXC / LXD / Incus и Docker / Podman** | В непривилегированном контейнере нет `/dev/net/tun` и `CAP_NET_ADMIN`; в Docker нет `systemd`. | - **LXC:** пробросить `lxc.cgroup2.devices.allow: c 10:200 rwm` и `lxc.mount.entry: /dev/net/tun dev/net/tun none bind,create=file`.<br>- **Docker Sidecar:** запуск контейнера с `--cap-add=NET_ADMIN --device=/dev/net/tun` (`VPN_INIT_BACKEND=supervisor` или прямой `sing-box run`), остальные сервисы подключаются через `network_mode: "service:vpn"`. |
| **ChromeOS / FydeOS** | Linux-среда Crostini работает внутри LXD-контейнера `penguin` поверх VM `termina`. | Для системного VPN всей ChromeOS лучше экспортировать профиль в Android-подсистему (`vpn-ctl export-sfa` → SFA Android app в ChromeOS); внутри самого контейнера `penguin` работает режим `vpn-ctl proxy` (`:2080`). |

---

## 5. Практический Playbook: как адаптировать `ubuntu-vpn` v3.0 под новую Linux-ОС за 1 день

Благодаря модульности `v3.0`, портирование на любой новый дистрибутив **не затрагивает `lib/ubuntu_vpn/*.py`** и выполняется за **5 шагов**:

### Шаг 1. Проверить минимальные требования ядра и окружения (Preflight)
На целевой ОС должны выполняться три базовых условия:
- **Ядро Linux:** `/dev/net/tun` (`CONFIG_TUN`), Policy Routing (`CONFIG_IP_MULTIPLE_TABLES`), Netfilter (`CONFIG_NF_TABLES` + `CONFIG_NFT_FIB` / `CONFIG_NFT_SOCKET` либо `CONFIG_NETFILTER_XT_MARK` + `CONFIG_NETFILTER_XT_MATCH_OWNER` + `CONFIG_IP_NF_TARGET_REDIRECT`).
  ```bash
  # Быстрая однострочная проверка совместимости ядра и утилит на любой Linux-ОС:
  test -e /dev/net/tun && ip rule list >/dev/null && python3 -c 'import sys; assert sys.version_info >= (3, 10)' && echo "KERNEL & PYTHON READY"
  ```
- **Userspace:** статический бинарник `sing-box 1.12.8` под архитектуру процессора (`amd64`, `arm64`, `armv7`, `riscv64`), `python3 >= 3.10` (только stdlib), `iproute2`, `flock` (`util-linux`), `iptables` или `nft`, `curl`.

### Шаг 2. Сопоставить раскладку каталогов (если ОС не использует стандартный FHS)
Если `/usr/local` доступен на запись (Ubuntu, Debian, ALT, Fedora, Arch, openSUSE) — ничего менять не нужно.  
Для Immutable ОС (`/opt` или `/var/lib`), роутеров (`/tmp` `tmpfs`) или пакетов дистрибутива (`/usr/libexec`) задайте переменные окружения в сервисном юните:
- `HOST_VPN_LIB_DIR` — путь к `adapters.sh`, `vpn-ctl.sh` и пакету `ubuntu_vpn/`;
- `SING_BOX_BIN` — путь к `sing-box`;
- `HOST_VPN_ETC_DIR` — секреты `vpn.env` и `subscriptions.conf` (`0600`);
- `HOST_VPN_STATE_DIR` — каталог, метрики, кэш репутации и `selected_node`;
- `HOST_VPN_RUN_DIR` — `tmpfs` рантайм (`ctl.lock`, `metrics.lock`, `active_node.json`, `clash_secret`);
- `HOST_VPN_LOG_DIR` — автосохраняемые бандлы `diag/`.

### Шаг 3. Проверить или расширить 4 функции в `lib/adapters.sh`
Запустите `./install.sh --dry-run` на целевой ОС — он сразу напечатает автоопределённые адаптеры:
```text
[preflight] Architecture     : linux/amd64
[preflight] InitAdapter      : systemd | openrc | runit | none
[preflight] DnsAdapter       : systemd-resolved | resolvconf | nat-redirect
[preflight] FirewallAdapter  : iptables-nft | iptables-legacy | nftables
[preflight] NotifyAdapter    : dbus-notify | none
```
Если у ОС собственный init или сетевой диспетчер (например, `etcnet` в Альт Сервер или `procd` в OpenWrt), добавляется **только 1 ветка `case`** в `lib/adapters.sh` и 1 хук события сети.

### Шаг 4. Учесть политику MAC / привилегий дистрибутива
- **SELinux (Fedora / RHEL / РЕД ОС):** `restorecon -Rv` на каталоги бинарников и состояния.
- **AppArmor (Ubuntu / Debian `.deb`):** профиль с `CAP_NET_ADMIN` / `CAP_NET_RAW` и `/dev/net/tun`.
- **ALT Linux:** поддержка запуска как через `sudo`, так и через `su -` (`control`).
- **Astra Linux:** установка на высоком уровне целостности МКЦ (и подпись пакета при активном ЗПС).

### Шаг 5. Прогнать двухступенчатую верификацию (`V2` + `V3`)
1. **Автоматический гейт `V2` (без прав `root` и без вмешательства в сеть хоста):**
   ```bash
   REQUIRE_SINGBOX_CHECK=1 ./scripts/verify-all.sh --strict-lint
   ```
2. **Живая приёмка `V3` на целевой ОС:** 5 команд из [`V3_ACCEPTANCE.md`](../V3_ACCEPTANCE.md) (установка, `update` мультиподписки, `urltest` + `select --best`, проверка внешнего IP и блокировки IPv6, проверка `vpn-ctl diag` на отсутствие секретов).

---

## 6. Дорожная карта развития кросс-платформенного ядра (`v3.2+`)

Нативный атомарный бэкенд `nftables` (`table inet devinfra_vpn`), шаблоны `openrc`/`runit`/`supervisor`, хук `elogind`, адаптивный `preflight` / `select --force`, `locale_sync.py`, `captive-portal` и `scripts/check-browser-consistency.sh` **уже реализованы и поставляются в дереве**. Оставшиеся эволюционные шаги:

1. **Атомарная миграция пространства имён (`devinfra` -> `host-vpn`, Stage 4B):** единый коммит переименования юнитов, цепочек, путей и документации.
2. **Событийный Netlink / D-Bus монитор вместо периодического опроса:** мгновенная реакция на смену маршрута по умолчанию (`ip monitor route`), появление новых Docker-мостов и выход из сна без фоновых пробуждений CPU на ноутбуках и мобильном Linux.
3. **Помощники изолированных профилей браузера:** готовые профили Firefox/Chromium, согласованные с таймзоной выхода, `Accept-Language` и WebRTC-политикой (вместо хрупкого JS-prototype monkey-patching).
4. **Нативные системные пакеты (`.deb` / `.rpm` для ALT, Fedora, РЕД ОС / `flake.nix`) и опциональный статический агент для роутеров без Python.**
