# `V3_ACCEPTANCE.md` — Живая приёмка `ubuntu-vpn` v3.1 (`host-vpn`) на Linux / Ubuntu

Этот практический чеклист предназначен для финальной живой проверки (`V3`) релиза **`ubuntu-vpn` v3.1** (пространство имён **`host-vpn`**: `/etc/host-vpn`, `/var/lib/host-vpn`, `/run/host-vpn`, `/var/log/host-vpn`, цепочки `HOSTVPN_*` / `table inet host_vpn`, юниты `host-vpn-*`) по **4 целевым сценариям эксплуатации** из `docs/vpn-architect-prompt.md`.

> **Апгрейд с legacy `devinfra-vpn`:** ручное пересоздание `/etc/devinfra-vpn/vpn.env` **не требуется**. `sudo ./install.sh` автоматически выполняет двухфазную zero-config миграцию (`Step 3a` копирование → `Step 10b` снятие старых `devinfra-*` / `DEVINFRA_*` / `table inet devinfra_vpn` только после успешного `vpn-ctl sync-config`, `sing-box check -c` и `vpn-ctl init`).

---

## Подготовка и Сценарий 1 — Реальный Ubuntu-хост (и zero-config апгрейд с `devinfra-vpn`)

### 1.1 Установка / безопасный upgrade-in-place и проверка миграции
```bash
./install.sh --dry-run
sudo ./install.sh && sudo vpn-ctl restart
```
**Ожидаемый результат:**
- `install.sh` проверяет SHA256 уже установленного `sing-box 1.12.8` (`89126dde6342...`, переиспользование за ~2 с без повторного скачивания), создаёт pre-upgrade бэкап `lib/`, state-файлов, `vpn.env`, хуков, Polkit и юнитов (с автооткатом при ошибке `sing-box check` или `vpn-ctl init`).
- При наличии legacy `/etc/devinfra-vpn/vpn.env` и `/var/lib/devinfra-vpn/*` они атомарно мигрируют в `/etc/host-vpn/` (`0600 root:root`) и `/var/lib/host-vpn/` (с переписыванием пути `cache.db` в `config.active.json` / `config.last-good.json`), а старые `devinfra-*` юниты, хуки, `io.devinfra.vpn.policy` и правила `DEVINFRA_*` / `table inet devinfra_vpn` удаляются **только после** успешной валидации.

Быстрая проверка прав и отсутствия активных legacy-хвостов:
```bash
ls -la /etc/host-vpn/vpn.env
systemctl list-units 'devinfra-*' --no-legend || true
systemctl list-units 'host-vpn*' --no-legend
```
**Ожидаемый результат:** `/etc/host-vpn/vpn.env` имеет права `-rw------- root root` (`0600`); список `devinfra-*` пуст; юниты `host-vpn-killswitch.service`, `host-vpn-sing-box.service`, `host-vpn-watchdog.service`, `host-vpn-status.service` и `host-vpn-updater.timer` активны.

### 1.2 Подписка (одна `VPN_SUBSCRIPTION_URL` или мультиподписка `Happ` + `NekoBox`)

- **Вариант A — одна подписка:** оставьте или задайте `VPN_SUBSCRIPTION_URL=...` в `/etc/host-vpn/vpn.env`. По умолчанию активна двухшаговая политика **`VPN_SUB_SEND_HWID=auto`**:
  - для обычных `https://` URL шаг 1 идёт **без `x-hwid`**;
  - шаг 2 (`Happ/...` + `x-hwid` + `Linux-Desktop`) включается только если панель вернула сигнал Happ/HWID/заглушку, отказ по User-Agent или `0` валидных узлов;
  - ссылки `happ://...` стартуют сразу с шага 2; профиль **`nekobox` никогда не получает `x-hwid`**.
- **Вариант B — мультиподписка Happ + NekoBox одновременно (`/etc/host-vpn/subscriptions.conf` `0600`):**
```bash
sudo install -m 600 -o root -g root config/subscriptions.conf.example /etc/host-vpn/subscriptions.conf
sudo nano /etc/host-vpn/subscriptions.conf
# Пример строк:
# happ|https://ВАША_HAPP_ССЫЛКА|happ|hwid=on,pinned_tls_compat=on,allow_insecure=0
# neko|https://ВАША_NEKOBOX_ССЫЛКА|nekobox|hwid=off,allow_insecure=0
```

Обновление каталога (без сброса закреплённого `selected_node`):
```bash
sudo vpn-ctl update && sudo vpn-ctl list --no-lte | head -n 25
```
**Ожидаемый результат:** источники обновляются параллельно в одном окне `bootstrap-allow` (при сбое одного источника срабатывает fallback-кэш); в `list` видны узлы с метками `[happ]` / `[nekobox]` и стабильным `node_id`. При `VPN_PROBE_NODES=0` (дефолт) прямой `SO_MARK=255` пре-пробинг списка серверов до старта `sing-box` не выполняется.

### 1.3 Скорость `status`, блокировка IPv6, 6 metadata CIDRs, изоляция `vpnstatus` и `diag`
```bash
# Offline-статус (< 0.3s) и живое обновление через туннель
time vpn-ctl status
vpn-ctl status --refresh
curl -4 -fsS --max-time 5 https://ipinfo.io/json && echo

# IPv6 (дефолт VPN_IPV6_MODE=block) — ожидается немедленный отказ (rc=7)
(curl -6 -fsS --max-time 3 https://ifconfig.co 2>/dev/null && echo "WARN: IPv6 reachable") \
  || echo "OK: IPv6 strictly blocked (rc=$?)"

# Блокировка cloud/host metadata (169.254.169.254/32 и др. 5 CIDRs строго выше fwmark 0xff/LAN/BS/CP/Tailscale)
curl -m 2 -sS http://169.254.169.254/ >/dev/null 2>&1; echo "IMDS curl rc=$? (expected non-zero instant REJECT, not timeout)"

# Изоляция D4: vpnstatus НЕ состоит в systemd-journal
id -nG vpnstatus
```
**Ожидаемый результат:**
- `time vpn-ctl status` выполняется за `real < 0.3s` (строго локальные данные без ожидания GeoIP).
- `vpn-ctl status --refresh` и `ipinfo.io/json` показывают IP выбранного VPN-узла (метка `*` — реально проверенный `exit_ip`).
- IPv6 строго заблокирован (`rc=7`, без таймаута и без публичного IPv6-адреса).
- `http://169.254.169.254/` мгновенно отклоняется файрволом (код `7` / `Connection refused` или `admin-prohibited`, а не ожидание 2 с).
- `id -nG vpnstatus` содержит только `vpnstatus` (**нет `systemd-journal`**). Дашборд `http://127.0.0.1:9099` читает `0640 root:vpnstatus` `/run/host-vpn/status-snapshot.json` и `/var/log/host-vpn/sing-box.log`, а также `0644` `/run/host-vpn/status.env` (без доступа к `/etc/host-vpn`, `/var/lib/host-vpn`, `clash_secret` и `journalctl`; `nodes.metrics.json` и `ip_reputation_cache.json` читаются из `/run/host-vpn/`, если синхронизированы туда, а основной `0644` `/var/lib/host-vpn/nodes.metrics.json` закрыт `InaccessiblePaths`).

Проверка активного бэкенда файрвола (выполните релевантную строку):
```bash
sudo nft list table inet host_vpn 2>/dev/null | head -n 40 || sudo iptables -w 5 -S HOSTVPN_OUT
```

Redacted-диагностика (`≤ 5s`, `0600`, `O_NOFOLLOW`) и экспорт URI:
```bash
time sudo vpn-ctl diag
DIAG_FILE="$(ls -1t /var/log/host-vpn/diag/diag-*/diag-report.txt | head -n 1)"
echo "Saved: ${DIAG_FILE}"
ls -la "$DIAG_FILE"
# Проверка отсутствия несекретной/канареечной утечки (подставьте фрагмент вашего реального токена/UUID/HWID):
grep -F '<ФРАГМЕНТ_ТОКЕНА_ИЛИ_HWID>' "$DIAG_FILE" || echo "OK: canary secret not found in diag bundle"
grep -E 'PRIVATE KEY|vless://[^[:space:]\[]+@' "$DIAG_FILE" || echo "OK: no raw private keys or unredacted VLESS URIs"

OUT_URIS="$(mktemp)"
sudo vpn-ctl export-uris "$OUT_URIS" && wc -l "$OUT_URIS"
rm -f "$OUT_URIS"
```
**Ожидаемый результат:**
- `sudo vpn-ctl diag` завершается за `≤ 5s`, создаёт timestamped бандл `/var/log/host-vpn/diag/diag-YYYYMMDD-HHMMSS/diag-report.txt` с правами `0600` (доступен на чтение `$SUDO_USER` через ACL или fallback; при `--out <path>` права родительской директории вроде `/tmp` **не меняются**). Примечание: репозиторий всё ещё обновляет convenience-симлинк `diag/latest`, но для автоматизации и передачи отчётов используйте явный timestamped путь, который печатает `vpn-ctl diag`, или `--out <path>`.
- В отчёте 0 утечек URL подписок, токенов, UUID, `pbk`/`sid`, паролей, `x-hwid`, `clash_secret` и `Bearer`.
- `export-uris` выгружает валидный список URI для импорта в NekoBox (файл удаляется после проверки).
- *(Опционально — suspend/resume)* После цикла сна/пробуждения проверьте, что `selected_node`, `sing-tun`, kill-switch и NTP-гейт `hooks/host-vpn-sleep` (для `table inet host_vpn` и `HOSTVPN_OUT`/`HOSTVPN_OUT6`) восстановились автоматически: `vpn-ctl status && curl -4 -fsS --max-time 5 https://ipinfo.io/json`.

---

## Сценарий 2 — Ubuntu VM + host↔VM SSH/LAN и Docker

### 2.1 Сохранение активной SSH/LAN-сессии (`VPN_ALLOW_LAN=1`)
В `/etc/host-vpn/vpn.env` по умолчанию задано `VPN_ALLOW_LAN=1` (для узкого доступа можно перечислить конкретные приватные подсети в `VPN_LAN_ALLOW_CIDRS=192.168.56.0/24,10.0.2.0/24` — `/0`, публичные и metadata CIDRs отвергаются валидатором).

Проверьте из **существующей** SSH-сессии хост↔VM:
```bash
sudo vpn-ctl init
echo "SSH_ALIVE_OK"
curl -4 -fsS --max-time 5 https://ipinfo.io/json && echo
curl -m 2 -sS http://169.254.169.254/ >/dev/null 2>&1; echo "IMDS from LAN-mode rc=$? (expected non-zero)"
```
**Ожидаемый результат:** локальная SSH-сессия хост↔VM не обрывается, внешний трафик (включая **удалённый SSH через интернет**, `ssh user@remote-host`) идёт строго через `sing-tun`/VPN, а все 6 metadata CIDRs (`169.254.169.254/32`, `169.254.170.2/32`, `169.254.169.250/32`, `169.254.169.253/32`, `fd00:ec2::254/128`, `100.100.100.200/32`) остаются заблокированы **выше** правил LAN, `fwmark 0xff`, `bootstrap`, `captive-portal` и Tailscale.

### 2.2 Двухфазный VM-NAT-safe `urltest` и `select --best`
```bash
sudo vpn-ctl urltest --no-lte
sudo vpn-ctl select --best --no-lte
# При желании фильтровать только чистые (не VPN/Hosting) IP:
# sudo vpn-ctl select --best --no-lte --clean
```
**Ожидаемый результат:**
- `urltest` сначала выполняет быстрый TCP+DNS фильтр (`1.2s`), затем L7-бенчмарк через ephemeral no-TUN `sing-box` с безопасным для VirtualBox/VM NAT параллелизмом (`VPN_URLTEST_CONCURRENCY=14` и адаптивным снижением `14 -> 8 -> 4`), кэшируя IP-репутацию в `/var/lib/host-vpn/ip_reputation_cache.json`.
- `select --best` проверяет L7-доступность кандидата, переключает узел за `≤ 3s` (ровно 1 рестарт) и подтверждает выходной IP (при выборе мёртвого узла вручную отказ происходит за `≤ 3.5s` без обрыва текущего VPN).
- При двойном/вложенном VPN (host VPN + guest VM VPN) задайте `VPN_MTU=1200` в `/etc/host-vpn/vpn.env` и выполните `sudo vpn-ctl update && sudo vpn-ctl restart`.

### 2.3 Проверка `HOSTVPN_FWD` / `table inet host_vpn forward` и `rp_filter=2` для Docker
```bash
# Проверка политики FORWARD (iptables или нативный nftables)
sudo nft list chain inet host_vpn forward 2>/dev/null || sudo iptables -w 5 -S HOSTVPN_FWD

# Проверка loose reverse-path filtering на sing-tun и активных мостах (docker0/br-*/podman*/virbr*)
for iface in sing-tun docker0 virbr0; do
  if [ -r "/proc/sys/net/ipv4/conf/${iface}/rp_filter" ]; then
    printf '%s: rp_filter=%s\n' "$iface" "$(cat "/proc/sys/net/ipv4/conf/${iface}/rp_filter")"
  fi
done

# Если установлен Docker: внешний IP контейнера должен совпадать с VPN exit IP, а IMDS быть заблокирован
docker run --rm --network bridge curlimages/curl:8.11.1 -4 -fsS --max-time 8 https://ipinfo.io/json 2>/dev/null || true
docker run --rm --network bridge curlimages/curl:8.11.1 -m 2 -sS http://169.254.169.254/ >/dev/null 2>&1; echo "Docker IMDS rc=$? (expected non-zero)"
```
**Ожидаемый результат:** цепочка `HOSTVPN_FWD` (или `table inet host_vpn` `chain forward`) содержит REJECT для metadata CIDRs и разрешает транзит с Docker/Podman/VM-мостов исключительно в `sing-tun`; для `sing-tun` и мостов выставлен `rp_filter=2`; контейнер видит VPN exit IP и получает отказ на `169.254.169.254`.

---

## Сценарий 3 — Публичный Wi-Fi (кафе, аэропорты, отели)

### 3.1 L2/L3 тишина (`VPN_ALLOW_LAN=0`)
В `/etc/host-vpn/vpn.env` задайте `VPN_ALLOW_LAN=0` (и убедитесь, что `VPN_LAN_ALLOW_CIDRS=` пуст), затем примените правила:
```bash
sudo sed -i -E 's/^[[:space:]]*VPN_ALLOW_LAN=.*/VPN_ALLOW_LAN=0/' /etc/host-vpn/vpn.env
sudo vpn-ctl init
# Проверка: локальный шлюз/соседи по RFC1918 заблокированы, DHCP и VPN продолжают работать
GW="$(ip -4 route show default | awk 'NR==1{print $3}')"
echo "Default GW: ${GW:-n/a}"
[ -n "$GW" ] && (ping -c 1 -W 1 "$GW" >/dev/null 2>&1 && echo "WARN: gateway reachable" || echo "OK: LAN/GW isolated (strict L3 silence)")
```
**Ожидаемый результат:** обращения к RFC1918/LLA подсетям публичного Wi-Fi (соседи и шлюз, кроме IPv4 DHCP UDP `68->67`; IPv6 DHCP `546->547` и NDP разрешаются только при `VPN_IPV6_MODE=tunnel`) отклоняются правилами `HOSTVPN_OUT` / `table inet host_vpn output`. (После ухода из публичного Wi-Fi для доступа к локальному SSH/VM верните `VPN_ALLOW_LAN=1` и `sudo vpn-ctl init`.)

### 3.2 Ограниченное окно авторизации `captive-portal` (default `180s`, max `600s`)
```bash
sudo vpn-ctl captive-portal 180
vpn-ctl captive-portal status

# Даже при открытом окне captive-portal все 6 metadata CIDRs остаются жёстко заблокированы:
curl -m 2 -sS http://169.254.169.254/ >/dev/null 2>&1; echo "IMDS during captive-portal rc=$? (expected non-zero)"

# Откройте браузер и пройдите авторизацию на Wi-Fi портале, затем сразу закройте окно:
sudo vpn-ctl captive-portal off
vpn-ctl captive-portal status
```
**Ожидаемый результат:**
- `captive-portal 180` выводит `[vpn-ctl] Captive portal window armed for 180s (UDP/TCP 53, TCP 80/443; all 6 IMDS CIDRs remain blocked).`
- `captive-portal status` показывает `captive-portal: ACTIVE (remaining=...s, ttl=180s, pid=...)`, после `off` — `captive-portal: INACTIVE`.
- `captive-portal off` выводит `[vpn-ctl] Captive portal window closed; strict kill-switch rules restored.`
- Если не вызывать `off` вручную, `host-vpn-watchdog.service` автоматически закроет окно и сбросит цепочку `HOSTVPN_CP` / `captive_portal` по истечении TTL (а также при скачке часов, повреждённом lock-файле или осиротевших правилах).

---

## Сценарий 4 — `locale_sync` и Browser Consistency (Clean-Device Equivalence)

### 4.1 Отключение GNOME Automatic Time Zone (`geoclue`)
Чтобы GNOME не откатывал часовой пояс обратно по физической геолокации (`geoclue`), отключите автоматический часовой пояс в **Settings → System → Date & Time → Automatic Time Zone**, либо выполните:
```bash
gsettings set org.gnome.desktop.datetime automatic-timezone false
```

### 4.2 Проверка синхронизации TZ (и опционально локали) и `vpn-ctl consistency`
В `/etc/host-vpn/vpn.env` по умолчанию `VPN_SYNC_TIMEZONE=1` и `VPN_SYNC_LOCALE=0` (язык системы не меняется без явного включения `VPN_SYNC_LOCALE=1`). Запросы GeoIP идут **строго через `socks5h://127.0.0.1:${VPN_MIXED_PORT}`** (HTTPS-only, SSRF-guard, fail-soft при отказе API).

```bash
# Если меняли VPN_SYNC_TIMEZONE / VPN_SYNC_LOCALE, примените явно:
# sudo vpn-ctl locale-sync apply
vpn-ctl locale-sync status
sudo vpn-ctl consistency
sudo vpn-ctl consistency --json
```
**Ожидаемый результат:**
- `vpn-ctl locale-sync status` печатает `Locale Sync     : ACTIVE (backend=systemd)` (на non-`systemd` — `backend=fallback`), `Settings        : sync_timezone=1 sync_locale=0 ...`, `Current TZ      : <TZ выходного узла>`, `Original Backup : tz=<исходная TZ> locale=<исходная локаль>` (и предупреждение `GNOME Conflict`, если `automatic-timezone` ещё включён).
- `sudo vpn-ctl consistency` проверяет `Timezone`, `Locale`, `DNS` (`default_domain_resolver: "dns-remote"`, `dns.final: "dns-remote"`, `hijack-dns`) и `IPv6` (`VPN_IPV6_MODE=block` → `ipv4_only` + `ip_version: 6 -> reject`) по `/var/lib/host-vpn/config.active.json`. (Без `sudo` чтение `config.active.json` даст `WARN`.)
- Поле `"overall"` в `--json` (в текстовом выводе — `Overall`) равно **`MATCH`** (или **`WARN`**, если `VPN_SYNC_LOCALE=0` и локаль хоста отличается от страны выходного IP — это штатное поведение; при `MISMATCH` код возврата `1`).

### 4.3 Проверка в чистом / инкогнито профиле браузера
Демон `ubuntu-vpn` управляет **сетевым и системным слоями** (TUN, kill-switch, DNS, IPv6, OS TZ/locale) и **не патчит** внутренние JS API браузера. Для чистого профиля предпочтительнее конфигурация уровня движка/CDP (`TZ=...`, `LANG=...`, WebRTC policy flags, prefs изолированного профиля), а не хрупкий monkey-patching JS-прототипов; среди популярных расширений сообщества для согласования браузерного слоя используются **LocaCloak**, **GeoMirror**, **GeoTime-Spoofer** и **Anonymity Guard**.

Откройте в чистом/инкогнито профиле следующие проверки:
- `https://ipinfo.io/json` — IP, страна и `timezone` совпадают с `vpn-ctl status --refresh` и `timedatectl`.
- `https://ipleak.net` — страна DNS-резолвера совпадает со страной выходного IP; отсутствуют реальный IPv4/IPv6 и WebRTC ICE-утечки.
- `https://dnsleaktest.com` — расширенный тест показывает только DNS выходного узла/DoH через туннель (нет серверов ISP).
- `https://whoerip.com` — совпадение выходного IP, DNS и системной/браузерной таймзоны.

### 4.4 Проверка чистого отката исходной TZ/локали и возврата в `strict`
```bash
# Запоминаем исходную зону из backup и переходим в direct (или sudo vpn-ctl stop)
sudo vpn-ctl locale-sync status | grep 'Original Backup'
sudo vpn-ctl direct
timedatectl show -p Timezone --value

# Возврат в полную fail-closed защиту (и повторное применение locale_sync)
sudo vpn-ctl strict
timedatectl show -p Timezone --value
vpn-ctl consistency
```
**Ожидаемый результат:** после `sudo vpn-ctl direct` (или `sudo vpn-ctl stop`) `timedatectl` показывает исходную часовую зону хоста из однократного бэкапа `/var/lib/host-vpn/locale_sync.orig.json` (`0600`, `O_NOFOLLOW`), а после `sudo vpn-ctl strict` восстанавливаются туннель, kill-switch и TZ выходного узла.

---

## Экстренный обход и чистое удаление

- **Временный пароль-защищённый обход (`Polkit` `auth_admin`):** `pkexec /usr/local/lib/host-vpn/vpn-emergency-bypass.sh` (возврат: `sudo vpn-ctl strict`).
- **Удаление с сохранением `/etc/host-vpn/vpn.env` (и автооткатом `locale_sync`):** `sudo ./uninstall.sh` (полное удаление вместе с конфигами и state: `sudo ./uninstall.sh --purge`).
