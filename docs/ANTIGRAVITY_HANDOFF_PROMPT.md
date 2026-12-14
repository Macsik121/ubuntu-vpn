# Промпт перехода для автономной разработки в Antigravity CLI (`ubuntu-vpn` → v3.0)

> **Режим:** «поставил на разработку → ушёл → вернулся к готовому V2-релизу (`STATUS: V2_COMPLETE`) + 5-минутной `V3`-приёмке».

---

## Шаг 0. Подготовка папки перед запуском (1 минута)

Распакуйте `ubuntu-vpn-repo.zip`, откройте папку `ubuntu-vpn/` и один раз инициализируйте локальный `git`, чтобы агент мог делать атомарные коммиты и безопасные откаты:

```bash
cd ubuntu-vpn
git init
git add -A
git commit -m "baseline: ubuntu-vpn v2.1.4 with roadmap and autonomous harness"
./scripts/verify-all.sh
```

Убедитесь, что в папке лежат:
- `AGENTS.md` (правила, красные линии, микроцикл и Circuit Breaker — Antigravity подхватывает автоматически)
- `docs/ROADMAP.md` (полная карта улучшений и DoD v3.0)
- `PROGRESS.md` (живой трекер шагов Волн 0 → 4)
- `scripts/verify-all.sh` (машинный гейт качества)

---

## Промпт A — Стартовый автономный запуск (вставить первым сообщением в Antigravity CLI)

```markdown
Работай в полностью автономном итеративном режиме над проектом `ubuntu-vpn` (v2.1.4 → v3.0) до достижения `STATUS: V2_COMPLETE` в `PROGRESS.md` (без остановок на промежуточные подтверждения между волнами).

## Стартовая последовательность
1. Прочитай `AGENTS.md`, `docs/ROADMAP.md` и `PROGRESS.md`.
2. Запусти `./scripts/verify-all.sh`, чтобы подтвердить зелёный baseline.
3. Далее иди строго по порядку по каждому незакрытому пункту `[ ]` в `PROGRESS.md` (Волна 0 → Волна 1 → Волна 2 → Волна 3 → Волна 4 → Final), выполняя на КАЖДОМ шаге 6-фазный микроцикл из `AGENTS.md`:
   - `Read State` (`PROGRESS.md` + `docs/ROADMAP.md`, отметить `[~]`)
   - `TDD Red` (написать/обновить тесты и фикстуры до фикса)
   - `Surgical Implement` (минимальные правки, Strangler Fig, stdlib-only, без нарушения красных линий)
   - `Verify Gate` (обязательный прогон `./scripts/verify-all.sh`; при падении — чинить до `exit 0`)
   - `Mini-[ST]` (проверить свой `git diff` на гонки `flock`/`DEVINFRA_BS`, утечки секретов/`x-hwid`, перегрузку VM NAT, совместимость с `install.sh` и `systemd`)
   - `Commit & Advance` (отметить `[x]` в `PROGRESS.md`, обновить `Gate History`, сделать атомарный `git commit` и сразу переходить к следующему пункту `[ ]`)

## Правила безопасности и предохранители
- **Не пропускай волны** и **не делай Big-Bang переписывания** (в Волне 1 оставляй `lib/vpn-sub-updater.py` рабочим shim-фасадом).
- **Не трогай живой системный `iptables`/TUN/systemd хоста** — вся автоматическая проверка идёт в границах `V2` (`./scripts/verify-all.sh`, unit/integration-тесты, реальный `sing-box check -c` на временных файлах).
- **Circuit Breaker:** максимум 3 попытки починить один и тот же сбой. Если после 3-й попытки `./scripts/verify-all.sh` красный — откати незавершённую правку (`git checkout -- .`), запиши точный диагноз в `PROGRESS.md` (`[BLOCKED]`) и не ломай остальной репозиторий.
- **Финал:** когда все пункты Волн 0 → 4 закрыты и `./scripts/verify-all.sh` зелёный, обнови `CHANGELOG.md` и `README.md`, создай `FINAL_REPORT.md` (краткий отчёт на русском: что сделано, результаты тестов/бенчмарка) и `V3_ACCEPTANCE.md` (короткий чеклист из 5 команд для моей живой проверки на Ubuntu VM), поставь `STATUS: V2_COMPLETE` в `PROGRESS.md` и сделай финальный коммит.

Начинай прямо сейчас: прочитай `AGENTS.md`, `docs/ROADMAP.md`, `PROGRESS.md`, прогони `./scripts/verify-all.sh` и бери первый пункт `W0.1`.
```

---

## Промпт B — Продолжение при лимите контекста (если сессия прервалась посередине)

Если длинная сессия упёрлась в лимит контекста (например, на Волне 2), просто откройте новую сессию Antigravity CLI в этой же папке и вставьте:

```markdown
Прочитай `AGENTS.md`, `docs/ROADMAP.md`, `PROGRESS.md` и `git log -n 5 --oneline`.
Проверь `./scripts/verify-all.sh` и продолжи автономный 6-фазный цикл с первого незакрытого пункта `[ ]` (или `[~]`) в `PROGRESS.md` до достижения `STATUS: V2_COMPLETE` (либо `STATUS: BLOCKED` по Circuit Breaker).
```
