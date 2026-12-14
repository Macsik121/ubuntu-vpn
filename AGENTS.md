# AGENTS.md — Autonomous Engineering Rules for `ubuntu-vpn` (v2.1.4 → v3.0)

This repository is a native Linux host VPN daemon powered by pinned `sing-box 1.12.8` (`stack: "mixed"`, `dns-in` on `127.0.0.1:1053`, dedicated iptables chains `DEVINFRA_*`), targeting Ubuntu Linux (including VirtualBox VM NAT `10.0.2.1`).

## 1. Source of Truth (Read on Every Session Start / After Context Compaction)
1. `docs/ROADMAP.md` — authoritative Definition of Done (DoD), SLOs, Waves 0 → 4, `Out of Scope`, and Anti-Regression Contract.
2. `PROGRESS.md` — live step-by-step state (`STATUS`, completed `[x]` / pending `[ ]` / `[BLOCKED]` items, gate history).
3. `scripts/verify-all.sh` — mandatory automated verification gate.

Never invent scope outside `docs/ROADMAP.md` (in particular, **Clash/Mihomo YAML**, GUI apps, and third-party `pip` packages are strictly **Out of Scope**).

## 2. Anti-Regression Contract (Red Lines — NEVER Violate)
1. **Zero silent failover:** `VPN_AUTO_FAILOVER=0` and `VPN_SINGLE_NODE_MODE=1` by default.
2. **No `direct` in `proxy-select`:** direct ISP bypass is allowed ONLY via explicit `sudo vpn-ctl direct`.
3. **Host-safe firewall:** operate strictly inside dedicated `DEVINFRA_*` chains; NEVER call `iptables -F OUTPUT` or `ip6tables -F OUTPUT`.
4. **Strict TLS default:** reject unpinned `allowInsecure: true` when `VPN_ALLOW_INSECURE=0` (exception ONLY for explicit Xray certificate pinning when `pinned_tls_compat=on`).
5. **HWID isolation:** send `x-hwid` / `x-device-*` headers ONLY to sources with `hwid=on` or `profile=happ`; NEVER leak HWID to `nekobox` or untrusted/arbitrary subscription hosts.
6. **Zero external Python dependencies:** Python 3.10+ standard library only (no `pip`, no `venv`).
7. **Zero-config upgrade & permissions:** existing `/etc/devinfra-vpn/vpn.env` (`VPN_SUBSCRIPTION_URL=...`) must continue working after `sudo ./install.sh` without manual edits; keep `0600` on secrets/catalog/HWID, `0644` on non-secret metrics, LF-only line endings, and `0755` (`+x`) on all executable scripts.
8. **Strangler Fig compatibility:** while modularizing `lib/vpn-sub-updater.py` into `lib/ubuntu_vpn/`, keep `lib/vpn-sub-updater.py` as a working compatibility shim and keep `systemd/*.service`, `install.sh`, `uninstall.sh`, and all existing tests green at every commit.

## 3. Autonomous Micro-Cycle (Execute Strictly for Every Step in `PROGRESS.md`)
Repeat the following 6-step loop for each unchecked `[ ]` item in `PROGRESS.md` in exact wave order (Wave 0 → Wave 4 → Final):

1. **Read State:** Read `PROGRESS.md` and the exact wave specification in `docs/ROADMAP.md`. Mark the active step `[~]` in `PROGRESS.md`.
2. **TDD Red:** Add or extend unit/integration tests (and fixtures in Wave 0) that verify the new behavior or bug fix.
3. **Surgical Implement:** Make minimal, focused edits respecting the Red Lines and VM NAT safety (default `urltest` concurrency `12–16`, `flock` synchronization, two-layer secret redaction).
4. **Verify Gate:** Run `./scripts/verify-all.sh`. **You MUST NOT mark a step `[x]`, commit, or advance while `./scripts/verify-all.sh` exits non-zero.**
5. **Mini-`[ST]` Self-Review:** Inspect `git diff --stat` and `git diff` critically for:
   - concurrency/file-locking races (`flock`, `DEVINFRA_BS`, atomic writes);
   - secret leaks (`vpn.env`, URLs without `/sub/`, UUID, `pbk`/`sid`, `x-hwid`, `clash_secret`);
   - VM NAT overload or regressions in `install.sh` / `systemd` / `vpn-ctl.sh`.
   If you spot any defect, fix it and re-run `./scripts/verify-all.sh`.
6. **Commit & Advance:** Update `PROGRESS.md` (`[x]`, gate summary, timestamp), create one atomic git commit (e.g. `wave0(w0.3): add auto-saving redacted vpn-ctl diag`), and **immediately proceed** to the next `[ ]` item without pausing for user input.

## 4. Circuit Breaker (Anti-Loop Safety)
- Maximum **3 fix attempts** per single failing test or defect.
- If `./scripts/verify-all.sh` still fails after attempt 3:
  1. Do NOT leave the repository broken: revert the failing partial edits (`git checkout -- .` and clean untracked temp files).
  2. Mark the item `[BLOCKED]` in `PROGRESS.md` and append the exact error output + root-cause hypothesis under `## Blockers`.
  3. If an independent step can proceed safely, continue; otherwise set `STATUS: BLOCKED` in `PROGRESS.md`, write a clear diagnosis in `FINAL_REPORT.md`, and stop cleanly.

## 5. Completion Criteria (`STATUS: V2_COMPLETE`)
Stop autonomously ONLY when:
- All Waves 0 → 4 items and Final steps in `PROGRESS.md` are `[x]`,
- `./scripts/verify-all.sh` passes with `exit 0` on the final commit,
- `CHANGELOG.md` and `README.md` reflect v3.0 changes,
- `FINAL_REPORT.md` (concise Russian summary of delivered waves, verified SLOs/tests, and any caveats) and `V3_ACCEPTANCE.md` (copy-paste 5-command live smoke test for the user's Ubuntu VM) are written,
- `PROGRESS.md` header is updated to `STATUS: V2_COMPLETE` and committed.

## 6. Language & Honesty
- Code, comments, CLI messages, test names, and git commits: crisp technical **English**.
- `PROGRESS.md` notes, `FINAL_REPORT.md`, `V3_ACCEPTANCE.md`, and responses to the user: **Russian**.
- Never claim a check passed without actual command output in the current session. Clearly distinguish `V2` (verified automatically) from `V3` (requires live Ubuntu TUN/iptables/subscriptions).
