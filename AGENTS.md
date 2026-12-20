# AGENTS.md — AI Coding Guide for Amnezia Control Panel

This document gives any AI coding assistant (Cursor, Claude Code, Antigravity, Windsurf, Codex, Copilot, Aider) instant, complete context about this repository. Read this before making edits.

## What This Project Is

**Amnezia Control Panel** is a local Windows desktop control panel (Python stdlib HTTP server + vanilla HTML/CSS/JS UI in Russian, launched windowless via `pythonw.exe`) paired with a zero-dependency Python agent (`acp-agent`) deployed over SSH onto self-hosted **AmneziaWG (2.0 / 3.1) + AmneziaDNS** Ubuntu/Debian VPS servers.

Core capabilities:
- **Zero re-pairing on IP ban / VPS migration:** Uses DuckDNS/Cloudflare DDNS + full backups (`/opt/amnezia/awg` + saved Docker images) so phones keep working with the exact same keys.
- **Multi-profile smart egress routing (`sing-box v1.10.7` + optional `gluetun` for OpenVPN):** Run 1 or 2+ upstream VPN profiles simultaneously (Cloudflare WARP, WireGuard `.conf`, OpenVPN `.ovpn`, `vless://`, `ss://`, `trojan://`, `socks5://`, `http://`), selective per-domain OR full-tunnel, with parallel live exit-IP verification.
- **Native AmneziaVPN client sharing:** Generates official `vpn://` URIs + chunked multi-frame Amnezia QR codes (`qrMagicCode=1984`), standalone `.conf` + plain QR, and patches existing `vpn://` / JSON / `.conf` keys to a domain.
- **Live client monitoring:** Reads `awg show <iface> dump` + `/opt/amnezia/awg/clientsTable` for real names, online/offline status, traffic, handshake age, rename & revoke.
- **Automated smart backups:** Scheduled + on-client-change snapshots with rotation that always preserves manual backups and the newest full image backup.

## Architecture

```
Windows PC (127.0.0.1:8787, pythonw.exe)
  app.py + static/{index.html,style.css,app.js}
    │
    │ AgentClient (direct to 172.29.172.1:8788 inside VPN,
    │              transparent fallback via Paramiko SSH direct-tcpip tunnel)
    ▼
VPS (Ubuntu/Debian)
  acp-agent.service (/opt/acp/acp_agent.py, pure Python 3 stdlib, Bearer auth)
  bound ONLY to Docker bridge gateway 172.29.172.1:8788
    │
    └── Docker network: amnezia-dns-net (172.29.172.0/24)
          ├── amnezia-awg2 / amnezia-awg  (client tunnel awg0/wg0, policy rule iif <if> -> table 200)
          ├── amnezia-dns                  (172.29.172.254)
          ├── acp-router                   (172.29.172.250, ghcr.io/sagernet/sing-box:v1.10.7)
          │     └── private probe_0..N mixed inbounds (10808, 10809, ...) for exit-IP checks
          └── acp-ovpn (optional)          (172.29.172.251, qmcgaw/gluetun:latest HTTP proxy :8888)
```

## Repository Map

- `app.py` — Local HTTP/SSE server (`127.0.0.1:8787`), REST API routes, auto-backup scheduler thread, single-instance check, `pythonw.exe` log redirection, Edge/Chrome `--app` launcher.
- `core/storage.py` — Thread-safe atomic JSON store (`data/state.json`), CRUD for `servers`, `profiles`, `routing_profiles`, `backups`, `auto_backup`, `PRESET_DOMAINS`, and smart backup rotation (`prune_auto_backups`).
- `core/config_parsers.py` — Parsers for WireGuard/WARP `.conf`, OpenVPN `.ovpn`, `vless://` (with Reality), `ss://` (SIP002 & legacy), `trojan://`, `socks5://`, `http://`; single (`build_singbox_config`) and multi-outbound (`build_singbox_config_multi`) `sing-box v1.10.7` config builders.
- `core/awg_client_rewrite.py` — Line-based `.conf` patcher, `vpn://` URI decoder/patcher/builder (`build_amnezia_vpn_uri`), Amnezia JSON patcher, X25519 keygen. Preserves ALL AmneziaWG 2.0/3.1 `[Interface]` parameters verbatim.
- `core/qr.py` — Offline SVG QR generator (`segno`) implementing BOTH plain single QR (`.conf`) and official AmneziaVPN chunked binary series (`qrMagicCode=1984`, 850-byte slices of `qCompress` bytes, `>hBBI` header).
- `core/warp.py` — 1-click free Cloudflare WARP registration (`api.cloudflareclient.com/v0a2158/reg`).
- `core/ddns.py` — DuckDNS & Cloudflare DNS API v4 (`ttl=60`, `proxied=False`) updaters.
- `core/ssh_client.py` — Paramiko SSH/SFTP wrapper with keepalive, 16MB window, prefetch, progress callbacks, partial-file cleanup, optional SOCKS5/HTTP proxy, and `http_over_tunnel` (`direct-tcpip`).
- `core/deployer.py` — `AgentClient`, `detect_server_state`, `backup_server`, `deploy_server`, `change_server_ip`, `make_progress_logger`, `_read_tar_json`.
- `server_agent/acp_agent.py` — Zero-dependency Python 3 VPS agent (`AgentController`, HTTP API, fail-open watchdog, DDNS auto-update, live client list/add/rename/remove, parallel multi-port exit-IP probing).
- `static/index.html`, `static/style.css`, `static/app.js`, `static/app.ico` — 3-tab Russian UI (1. Сменить IP для сайтов, 2. Телефоны и бэкапы, 3. Серверы и смена IP) with top status bar, global activity bar, collapsible bottom log drawer, animated multi-frame QR player, auto-backup panel, and IP-change panel.
- `tests/test_core.py` — Unit tests (`unittest`, mocked SSH/subprocess/HTTP; safe to run offline).
- `install.ps1` — 1-line Windows PowerShell installer & updater (auto-installs Python 3.12 via `winget` if missing, downloads repo via Git or ZIP, creates `.venv`, installs `requirements.txt`, creates Desktop & Start Menu shortcuts, launches panel).
- `install.bat` — Double-click wrapper for `install.ps1`.
- `update.bat` — Double-click updater (`install.ps1 -UpdateOnly -NoLaunch`, preserves `data/` and `.venv/`).
- `start.bat` — Windowless launcher via `.venv\Scripts\pythonw.exe` (auto-runs `install.bat` if `.venv` is missing).
- `.github/workflows/tests.yml` — GitHub Actions CI (`windows-latest` & `ubuntu-latest`, Python 3.12, `py_compile` + `unittest`).
- `assets/` — README hero banner (`banner.svg`) and synthetic-data UI previews (`preview-routing.png`, `preview-clients.png`).

## Critical Invariants & Real-World Pitfalls (DO NOT BREAK)

1. **Security boundary:** `acp-agent` MUST bind ONLY to the Docker bridge gateway IP (`172.29.172.1:8788`, never `0.0.0.0`) with Bearer auth. The PC web panel MUST bind ONLY to `127.0.0.1`. NEVER commit `data/` (contains SSH credentials, tokens, backups).
2. **Multi-NIC inside `amnezia-awg2`:** Real AmneziaWG containers attach to BOTH `eth0` (`172.17.0.0/16`) and `eth1` (`172.29.172.0/24`, `amnezia-dns-net`). ALWAYS detect `$DNS_IF` dynamically via `ip route show <dns_subnet>` — never hardcode `eth0`.
3. **Policy routing safety & fail-open:** Inside the AWG container, route ONLY client tunnel traffic via `ip rule add iif <awg0|wg0> lookup 200 priority 100`. NEVER modify the container's `main` default route (breaks incoming WireGuard handshakes). Keep the watchdog fail-open logic in `acp_agent.py`.
4. **AmneziaWG 2.0 / 3.1 parsing:** Auto-detect both `/opt/amnezia/awg/awg0.conf` (`awg0`) and `wg0.conf` (`wg0`), plus optional `wireguard_psk.key` and `clientsTable`. NEVER parse `.conf` with Python's `configparser` (it lowercases/drops custom keys like `Jc`, `Jmin`, `Jmax`, `S1-S4`, `H1-H4`, `I1-I5`, `HeaderProtectionKey`, `ContentPaddingAddition`, `RandomTrailers`, `DisableCookies`). Set `protocol_version: "3.1"` when `HeaderProtectionKey` is present.
5. **Official AmneziaVPN QR format:** AmneziaVPN mobile/desktop scanner rejects raw `vpn://` text QR codes! Always use `encode_amnezia_qr_chunks` / `make_amnezia_qr_svgs_from_vpn_uri` in `core/qr.py` (`struct.pack(">hBBI", 1984, count, idx, len(part)) + part`, Base64URL without `=`).
6. **Pinned `sing-box` version:** Keep `ghcr.io/sagernet/sing-box:v1.10.7` pinned so `tun` (`sniff: true`), `wireguard` (`reserved`), and `mixed` (`probe_0..N`) schemas remain deterministic.
7. **Single OpenVPN limit:** Only one distinct `openvpn` upstream profile may be active simultaneously (single `acp-ovpn` gluetun container on `172.29.172.251:8888`). Any number of WARP/WireGuard/VLESS/SS/Trojan/SOCKS5/HTTP profiles can run together.
8. **Local Amnezia Docker images:** Amnezia builds `amnezia-awg2` locally on the VPS (not on Docker Hub). Full backups store `docker save` tarballs, and `tar -C dir .` creates `./metadata.json` members — always use `_read_tar_json`.
9. **Windowless `pythonw.exe`:** Under `pythonw.exe`, `sys.stdout` and `sys.stderr` are `None`! Keep the `data/panel.log` redirection in `app.py`.
10. **Python syntax & UI language:** Keep UI text, error messages, and deploy logs in clear Russian. Avoid external CDN links in `static/` (must work offline).

## Verification Commands

```powershell
# 1. Syntax check all Python files
.venv\Scripts\python.exe -m py_compile app.py core\__init__.py core\storage.py core\config_parsers.py core\warp.py core\ddns.py core\awg_client_rewrite.py core\qr.py core\ssh_client.py core\deployer.py server_agent\acp_agent.py tests\test_core.py

# 2. Run unit test suite (must pass 100% offline)
.venv\Scripts\python.exe -m unittest discover -s tests -v

# 3. Quick headless HTTP smoke test (uses temp data dir)
.venv\Scripts\python.exe app.py --no-browser --port 18787 --data-dir "$env:TEMP\acp_test"
```

## Where to Edit Common Features

- **Add a new VPN protocol URI/config:** `core/config_parsers.py` (`parse_*`, `parse_any_profile`) + dropdown in `static/index.html` + unit test in `tests/test_core.py`.
- **Add/edit domain presets:** `PRESET_DOMAINS` in `core/storage.py`.
- **Change server-side routing, DDNS, or client logic:** `server_agent/acp_agent.py` (remember users re-run "Установить → Без бэкапа" on their VPS to push updated `acp_agent.py`!).
- **Add a local API route:** `app.py` (`PanelHandler.do_GET/do_POST/do_PUT/do_DELETE`).
- **UI changes:** `static/index.html`, `static/style.css`, `static/app.js` (served with `Cache-Control: no-store`, so `F5` refreshes without restarting the backend).
