# `V3_ACCEPTANCE.md` — Живая приёмка `ubuntu-vpn` v3.0.0 на Ubuntu VM (5 минут)

Этот чеклист из **5 copy-paste шагов** предназначен для финальной живой проверки (`V3`) на вашей Ubuntu / VirtualBox VM с реальными подписками **Happ** и **NekoBox** и живым системным TUN/iptables.

---

## Подготовка подписок (если добавляете вторую подписку NekoBox к существующему Happ)

Если у вас уже настроен `/etc/devinfra-vpn/vpn.env` (`VPN_SUBSCRIPTION_URL=...`), он продолжит работать **без правок** (zero-config upgrade).  
Чтобы подключить **Happ + NekoBox одновременно**, создайте `/etc/devinfra-vpn/subscriptions.conf` (`0600`):

```bash
sudo install -m 600 -o root -g root config/subscriptions.conf.example /etc/devinfra-vpn/subscriptions.conf
sudo nano /etc/devinfra-vpn/subscriptions.conf
# Пример строк:
# happ|https://ВАША_HAPP_ССЫЛКА|happ|hwid=on,pinned_tls_compat=on,allow_insecure=0
# neko|https://ВАША_NEKOBOX_ССЫЛКА|nekobox|hwid=off,allow_insecure=0
```

---

## 5 команд живой `V3`-приёмки

### 1. Безопасный upgrade-in-place поверх текущей установки
```bash
sudo ./install.sh && sudo vpn-ctl restart
```
**Ожидаемый результат:** `install.sh` проверяет SHA256 уже установленного `sing-box 1.12.8` (переиспользует бинарник за ~2 с без повторного скачивания), создаёт pre-upgrade бэкап `lib/` и state-файлов, обновляет пакет `lib/ubuntu_vpn/` и чисто перезапускает сервисы.

### 2. Параллельное обновление мультиподписки и проверка каталога
```bash
sudo vpn-ctl update && sudo vpn-ctl list --no-lte | head -n 25
```
**Ожидаемый результат:** оба источника (`[happ]` и `[nekobox]`) загружаются параллельно без сброса вашего закреплённого узла (`selected_node`); в `vpn-ctl list` видны серверы обоих провайдеров с метками источника.

### 3. Двухфазный VM-safe `urltest` и умный выбор лучшего сервера
```bash
sudo vpn-ctl urltest --no-lte && sudo vpn-ctl select --best --no-lte
```
**Ожидаемый результат:**
- `urltest` показывает живой прогресс-бар (TCP+DNS фильтр → L7 `sing-box` с безопасным для VirtualBox NAT параллелизмом), проставляет задержки (`ms`/`TIMEOUT`) и флаги IP-репутации (`CLEAN`, `VPN`, `VPN/HOSTING`) в кэш `ip_reputation_cache.json`.
- `select --best` автоматически проверяет L7-доступность лучшего кандидата и переключает туннель за `≤ 3 с` с подтверждением нового выходного IP.

### 4. Проверка скорости offline-статуса (`< 0.3 с`), живого `--refresh` и отсутствия утечки IPv6
```bash
time vpn-ctl status && vpn-ctl status --refresh && curl -4 -fsS --max-time 5 https://ipinfo.io/json && echo && (curl -6 -fsS --max-time 3 https://ifconfig.co 2>/dev/null && echo "WARN: IPv6 reachable" || echo "OK: IPv6 strictly blocked")
```
**Ожидаемый результат:**
- `vpn-ctl status` отрабатывает мгновенно (`real < 0.3s`), читая только локальные метаданные и кэш.
- `vpn-ctl status --refresh` и `ipinfo.io/json` показывают IP выбранного VPN-сервера (с честной меткой `*` для проверенного `exit_ip`), а прямой IPv6 строго заблокирован (`OK: IPv6 strictly blocked`).

### 5. Автосохраняемый redacted-бандл диагностики (`≤ 5 с`) и экспорт URI для NekoBox
```bash
time sudo vpn-ctl diag && ls -la /var/log/devinfra-vpn/diag/latest/diag-report.txt && sudo vpn-ctl export-uris /tmp/nekobox-import.txt && wc -l /tmp/nekobox-import.txt && rm -f /tmp/nekobox-import.txt
```
**Ожидаемый результат:**
- `sudo vpn-ctl diag` завершается за `≤ 5 с`, создаёт отчёт `/var/log/devinfra-vpn/diag/latest/diag-report.txt` (доступный на чтение вашему пользователю без раскрытия ни одного токена, UUID, `pbk`, `x-hwid` или пароля).
- `export-uris` выгружает готовый список валидных URI (`vless://`, `hysteria2://`, `trojan://`, `ss://`, ...) для прямого импорта в NekoBox.
