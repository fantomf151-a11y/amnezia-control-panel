#!/usr/bin/env python3
"""Amnezia Control Panel - local web backend and desktop app window launcher."""

from __future__ import annotations

import argparse
import json
import mimetypes
import queue
import shutil
import socket
import struct
import subprocess
import sys
import threading
import urllib.request
import uuid
import webbrowser
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from core.awg_client_rewrite import (  # noqa: E402
    build_amnezia_vpn_uri,
    build_client_conf_from_server,
    generate_wg_keypair,
    patch_amnezia_config,
)
from core.config_parsers import build_singbox_config, build_singbox_config_multi, parse_any_profile  # noqa: E402
from core.ddns import update_ddns  # noqa: E402
from core.deployer import (  # noqa: E402
    AgentClient,
    backup_server,
    change_server_ip,
    deploy_server,
    detect_server_state,
)
from core.qr import (  # noqa: E402
    make_amnezia_qr_svgs_from_compressed,
    make_amnezia_qr_svgs_from_vpn_uri,
    make_qr_svg,
)
from core.storage import PRESET_DOMAINS, Store, normalize_domain_list, utc_now_iso  # noqa: E402
from core.warp import generate_warp_profile  # noqa: E402

STATIC_DIR = BASE_DIR / "static"


class JobManager:
    """In-memory background job runner with SSE log streaming."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._jobs: dict[str, dict[str, Any]] = {}

    def start(self, title: str, fn) -> str:
        job_id = uuid.uuid4().hex[:12]
        job: dict[str, Any] = {
            "id": job_id,
            "title": title,
            "status": "running",
            "logs": [],
            "result": None,
            "error": None,
            "subscribers": [],
        }
        with self._lock:
            self._jobs[job_id] = job

        def emit(event: dict[str, Any]) -> None:
            with self._lock:
                for q in list(job["subscribers"]):
                    q.put(event)

        def log_fn(msg: str) -> None:
            text = str(msg)
            with self._lock:
                job["logs"].append(text)
            emit({"type": "log", "message": text})

        def worker() -> None:
            try:
                res = fn(log_fn)
                with self._lock:
                    job["status"] = "done"
                    job["result"] = res
                emit({"type": "done", "result": res})
            except Exception as e:
                err_msg = str(e)
                with self._lock:
                    job["status"] = "error"
                    job["error"] = err_msg
                    job["logs"].append(f"ОШИБКА: {err_msg}")
                emit({"type": "error", "error": err_msg})

        threading.Thread(target=worker, daemon=True).start()
        return job_id

    def subscribe(self, job_id: str) -> tuple[list[str], str, Any, Any, queue.Queue] | None:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return None
            q: queue.Queue = queue.Queue()
            job["subscribers"].append(q)
            return list(job["logs"]), job["status"], job["result"], job["error"], q

    def unsubscribe(self, job_id: str, q: queue.Queue) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job and q in job["subscribers"]:
                job["subscribers"].remove(q)


def _apply_active_routing_profiles(store: Store, srv_id: str, active_rp_ids: list[str]) -> dict[str, Any]:
    """Build and apply 0, 1, or multiple simultaneous routing profiles to a server."""
    srv = store.get_server(srv_id)
    if not srv:
        raise ValueError("Сервер не найден")

    # Deduplicate while preserving order
    clean_ids: list[str] = []
    for x in active_rp_ids:
        sx = str(x or "").strip()
        if sx and sx not in clean_ids:
            clean_ids.append(sx)

    if not clean_ids:
        res = AgentClient(srv).apply_routing({"mode": "direct"})
        store.update_server(srv_id, {
            "routing_mode": "direct",
            "active_profile_id": "",
            "active_routing_profile_id": "",
            "active_routing_profile_ids": [],
        })
        return res

    entries: list[dict[str, Any]] = []
    ovpn_profile: dict[str, Any] | None = None
    all_domains: list[str] = []
    has_all = False

    for rp_id in clean_ids:
        rp = store.get_routing_profile(rp_id)
        if not rp:
            continue
        profile = store.get_profile(rp["profile_id"]) if rp.get("profile_id") else None
        if not profile:
            raise ValueError(f"У профиля «{rp['name']}» не выбран VPN/WARP (отредактируй профиль)")
        mode = "all" if rp.get("mode") == "all" else "selective"
        domains = normalize_domain_list(rp.get("domains"))
        if mode == "selective" and not domains:
            raise ValueError(f"В профиле «{rp['name']}» не указаны домены")
        if mode == "all":
            has_all = True
        else:
            all_domains.extend(domains)
        if str(profile.get("type") or "").lower() == "openvpn":
            ovpn_profile = profile
        entries.append({
            "rp_id": rp["id"],
            "rp_name": rp["name"],
            "mode": mode,
            "profile_id": profile["id"],
            "profile_name": profile["name"],
            "profile_type": profile.get("type", ""),
            "outbound": profile.get("parsed_outbound"),
            "domains": domains,
        })

    if not entries:
        return _apply_active_routing_profiles(store, srv_id, [])

    sb_cfg, probes = build_singbox_config_multi(entries)
    summary_mode = "all" if has_all else "selective"
    summary_name = " + ".join(e["rp_name"] for e in entries)
    ovpn_enabled = ovpn_profile is not None

    res = AgentClient(srv).apply_routing({
        "mode": summary_mode,
        "profile_name": summary_name,
        "singbox_config": sb_cfg,
        "probes": probes,
        "ovpn_enabled": ovpn_enabled,
        "ovpn_raw": ovpn_profile.get("raw_config", "") if ovpn_enabled else "",
        "ovpn_user": ovpn_profile.get("ovpn_user", "") if ovpn_enabled else "",
        "ovpn_pass": ovpn_profile.get("ovpn_pass", "") if ovpn_enabled else "",
    })
    applied_ids = [e["rp_id"] for e in entries]
    store.update_server(srv_id, {
        "routing_mode": summary_mode,
        "active_profile_id": entries[0]["profile_id"],
        "active_routing_profile_id": applied_ids[0],
        "active_routing_profile_ids": applied_ids,
        "domains": normalize_domain_list(all_domains),
    })
    return res


def _run_auto_backups_now(store: Store, log_fn=None) -> dict[str, Any]:
    ab = store.get_auto_backup()
    include_images = ab.get("mode") == "full"
    keep_last = int(ab.get("keep_last") or 5)
    servers = store.list_servers()
    if not servers:
        msg = "Нет серверов для авто-бэкапа"
        store.update_auto_backup({"last_run_at": utc_now_iso(), "last_status": "skipped", "last_message": msg})
        return {"ok": True, "count": 0, "message": msg}

    done = 0
    errors: list[str] = []
    for srv in servers:
        try:
            if log_fn:
                log_fn(f"Авто-бэкап: {srv['name']} ({'полный' if include_images else 'только ключи'})...")
            backup_server(srv, store, include_images=include_images, source="auto", log=log_fn or (lambda _m: None))
            pruned = store.prune_auto_backups(srv["id"], keep_last=keep_last)
            if pruned and log_fn:
                log_fn(f"Ротация: удалено старых авто-бэкапов: {len(pruned)}")
            done += 1
        except Exception as e:
            errors.append(f"{srv['name']}: {e}")
            if log_fn:
                log_fn(f"Ошибка авто-бэкапа {srv['name']}: {e}")

    status = "ok" if not errors else ("partial" if done > 0 else "error")
    msg = f"Создано: {done}" + (f", ошибок: {len(errors)} ({'; '.join(errors)[:160]})" if errors else "")
    store.update_auto_backup({"last_run_at": utc_now_iso(), "last_status": status, "last_message": msg})
    return {"ok": status != "error", "count": done, "errors": errors, "message": msg}


def _trigger_client_change_backup(store: Store, srv: dict[str, Any]) -> None:
    ab = store.get_auto_backup()
    if not ab.get("on_client_change"):
        return

    def worker() -> None:
        try:
            backup_server(srv, store, include_images=False, source="auto")
            store.prune_auto_backups(srv["id"], keep_last=int(ab.get("keep_last") or 5))
            store.update_auto_backup({
                "last_run_at": utc_now_iso(),
                "last_status": "ok",
                "last_message": f"Авто-снимок ключей ({srv['name']}) после изменения клиентов",
            })
        except Exception:
            pass

    threading.Thread(target=worker, daemon=True).start()


def make_handler(store: Store, jobs: JobManager, shutdown_cb=None):
    class PanelHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, code: int, payload: Any) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _send_file(self, path: Path) -> None:
            if not path.exists() or not path.is_file():
                self._send_json(404, {"ok": False, "error": "Not found"})
                return
            mime, _ = mimetypes.guess_type(str(path))
            data = path.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", f"{mime or 'application/octet-stream'}; charset=utf-8" if mime and mime.startswith(("text/", "application/javascript", "application/json")) else (mime or "application/octet-stream"))
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length") or "0")
            if length <= 0:
                return {}
            body = self.rfile.read(length).decode("utf-8")
            return json.loads(body) if body.strip() else {}

        def _handle_sse(self, job_id: str) -> None:
            sub = jobs.subscribe(job_id)
            if sub is None:
                self._send_json(404, {"ok": False, "error": "Задача не найдена"})
                return
            existing_logs, status, result, error, q = sub
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.end_headers()

            def send_event(obj: dict[str, Any]) -> bool:
                try:
                    data = f"data: {json.dumps(obj, ensure_ascii=False)}\n\n".encode("utf-8")
                    self.wfile.write(data)
                    self.wfile.flush()
                    return True
                except OSError:
                    return False

            try:
                for line in existing_logs:
                    if not send_event({"type": "log", "message": line}):
                        return
                if status == "done":
                    send_event({"type": "done", "result": result})
                    return
                if status == "error":
                    send_event({"type": "error", "error": error})
                    return

                while True:
                    try:
                        event = q.get(timeout=15)
                        if not send_event(event):
                            return
                        if event.get("type") in ("done", "error"):
                            return
                    except queue.Empty:
                        if not send_event({"type": "ping"}):
                            return
            finally:
                jobs.unsubscribe(job_id, q)

        def do_GET(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            if path in ("/", "/index.html"):
                self._send_file(STATIC_DIR / "index.html")
                return
            if path.startswith("/static/"):
                rel = path[len("/static/"):]
                candidate = (STATIC_DIR / rel).resolve()
                if str(candidate).startswith(str(STATIC_DIR.resolve())):
                    self._send_file(candidate)
                else:
                    self._send_json(403, {"ok": False, "error": "Forbidden"})
                return
            if path == "/api/state":
                store.ensure_default_routing_profiles()
                snap = store.snapshot()
                snap["presets"] = PRESET_DOMAINS
                self._send_json(200, snap)
                return
            if path.startswith("/api/jobs/") and path.endswith("/stream"):
                job_id = path[len("/api/jobs/"):-len("/stream")].strip("/")
                self._handle_sse(job_id)
                return
            if path.startswith("/api/servers/") and path.endswith("/clients"):
                parts = [p for p in path.split("/") if p]
                if len(parts) == 4:
                    srv = store.get_server(parts[2])
                    if not srv:
                        self._send_json(404, {"ok": False, "error": "Сервер не найден"})
                        return
                    try:
                        self._send_json(200, AgentClient(srv).list_clients())
                    except Exception as e:
                        self._send_json(400, {"ok": False, "error": str(e)})
                    return
            self._send_json(404, {"ok": False, "error": "Not found"})

        def do_POST(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            try:
                body = self._read_json()

                if path == "/api/servers":
                    srv = store.add_server(body)
                    self._send_json(201, {"ok": True, "server": srv})
                    return

                if path.startswith("/api/servers/"):
                    parts = [p for p in path.split("/") if p]
                    # /api/servers/<id>/<action>
                    if len(parts) == 4:
                        srv_id, action = parts[2], parts[3]
                        srv = store.get_server(srv_id)
                        if not srv:
                            self._send_json(404, {"ok": False, "error": "Сервер не найден"})
                            return

                        if action == "test":
                            info = detect_server_state(srv)
                            updates: dict[str, Any] = {}
                            if info.get("public_ip"):
                                updates["last_ip"] = info["public_ip"]
                            if info.get("awg_container"):
                                updates["awg_container"] = info["awg_container"]
                            if info.get("bridge_gateway"):
                                updates["bridge_gateway"] = info["bridge_gateway"]
                            if updates:
                                store.update_server(srv_id, updates)
                            self._send_json(200, {"ok": True, "info": info})
                            return

                        if action == "status":
                            res = AgentClient(srv).status()
                            if res.get("direct_ip"):
                                store.update_server(srv_id, {"last_ip": res["direct_ip"]})
                            self._send_json(200, res)
                            return

                        if action == "deploy":
                            backup_id = body.get("backup_id") or None
                            job_id = jobs.start(
                                f"Установка на {srv['name']}",
                                lambda log_fn: deploy_server(srv, store, backup_id=backup_id, log=log_fn),
                            )
                            self._send_json(200, {"ok": True, "job_id": job_id})
                            return

                        if action == "backup":
                            include_images = bool(body.get("include_images", True))
                            job_id = jobs.start(
                                f"Бэкап {srv['name']}",
                                lambda log_fn: backup_server(srv, store, include_images=include_images, log=log_fn),
                            )
                            self._send_json(200, {"ok": True, "job_id": job_id})
                            return

                        if action == "routing":
                            mode = str(body.get("mode") or "direct")
                            profile_id = str(body.get("profile_id") or "")
                            routing_profile_id = str(body.get("routing_profile_id") or "")
                            domains = normalize_domain_list(body.get("domains"))
                            profile = store.get_profile(profile_id) if profile_id else None

                            if mode in ("selective", "all") and not profile:
                                raise ValueError("Выберите профиль фришного VPN / WARP")
                            if mode == "selective" and not domains:
                                raise ValueError("Добавьте хотя бы один домен для режима «Только выбранные сайты»")

                            outbound = profile.get("parsed_outbound") if profile else None
                            sb_cfg = build_singbox_config(mode=mode, outbound=outbound, domains=domains)
                            ovpn_enabled = bool(profile and profile.get("type") == "openvpn")

                            agent_payload: dict[str, Any] = {
                                "mode": mode,
                                "profile_name": profile["name"] if profile else "",
                                "singbox_config": sb_cfg,
                                "ovpn_enabled": ovpn_enabled,
                                "ovpn_raw": profile.get("raw_config", "") if ovpn_enabled else "",
                                "ovpn_user": profile.get("ovpn_user", "") if ovpn_enabled else "",
                                "ovpn_pass": profile.get("ovpn_pass", "") if ovpn_enabled else "",
                            }
                            res = AgentClient(srv).apply_routing(agent_payload)
                            store.update_server(srv_id, {
                                "routing_mode": mode,
                                "active_profile_id": profile_id if mode != "direct" else "",
                                "active_routing_profile_id": routing_profile_id if mode != "direct" else "",
                                "active_routing_profile_ids": [routing_profile_id] if (mode != "direct" and routing_profile_id) else [],
                                "domains": domains,
                            })
                            self._send_json(200, res)
                            return

                        if action == "change-ip":
                            new_host = str(body.get("new_host") or "").strip()
                            new_pass = body.get("new_password")
                            migrate_backup_id = body.get("backup_id") or None
                            job_id = jobs.start(
                                f"Смена IP {srv['name']} → {new_host}",
                                lambda log_fn: change_server_ip(
                                    srv,
                                    store,
                                    new_host=new_host,
                                    new_password=str(new_pass) if new_pass is not None else None,
                                    migrate_backup_id=migrate_backup_id,
                                    log=log_fn,
                                ),
                            )
                            self._send_json(200, {"ok": True, "job_id": job_id})
                            return

                        if action == "ddns":
                            provider = srv.get("ddns_provider", "none")
                            domain = srv.get("domain", "")
                            token = srv.get("ddns_token", "")
                            cf_zone = srv.get("cf_zone_id", "")
                            ip = str(body.get("ip") or srv.get("last_ip") or "").strip()
                            if provider == "none" or not domain or not token:
                                raise ValueError("Сначала настройте DDNS (домен и токен) в карточке сервера")
                            if not ip:
                                info = detect_server_state(srv)
                                ip = info.get("public_ip") or ""
                            if not ip:
                                raise ValueError("Не удалось определить IP сервера")
                            res = update_ddns(provider, domain, token, ip, cf_zone_id=cf_zone)
                            store.update_server(srv_id, {"last_ip": ip})
                            self._send_json(200, res)
                            return

                        if action == "clients":
                            client_name = str(body.get("client_name") or "device").strip()
                            priv_key, pub_key = generate_wg_keypair()
                            res = AgentClient(srv).add_client(client_name, pub_key)
                            endpoint_host = srv.get("domain") or srv.get("last_ip") or srv.get("host")
                            awg_port = int(res.get("awg_port") or 51820)
                            vpn_uri, conf = build_amnezia_vpn_uri(
                                server_wg0_conf=res["server_wg0_conf"],
                                client_private_key=priv_key,
                                client_public_key=pub_key,
                                client_ip=res["client_ip"],
                                endpoint_host=endpoint_host,
                                endpoint_port=awg_port,
                                container_name=srv.get("awg_container") or "amnezia-awg2",
                                description=srv.get("name") or "AmneziaVPN",
                                preshared_key=res.get("preshared_key", ""),
                            )
                            qr_vpn_svgs: list[str] = []
                            qr_conf_svgs: list[str] = []
                            try:
                                qr_vpn_svgs = make_amnezia_qr_svgs_from_vpn_uri(vpn_uri, scale=4, border=3)
                            except Exception:
                                pass
                            try:
                                qr_conf_svgs = [make_qr_svg(conf, scale=4, border=3)]
                            except Exception:
                                pass
                            _trigger_client_change_backup(store, srv)
                            self._send_json(200, {
                                "ok": True,
                                "client_name": client_name,
                                "client_ip": res["client_ip"],
                                "endpoint_host": endpoint_host,
                                "vpn_uri": vpn_uri,
                                "conf": conf,
                                "qr_vpn_svgs": qr_vpn_svgs,
                                "qr_conf_svgs": qr_conf_svgs,
                                "qr_vpn_svg": qr_vpn_svgs[0] if qr_vpn_svgs else "",
                                "qr_conf_svg": qr_conf_svgs[0] if qr_conf_svgs else "",
                            })
                            return

                    # /api/servers/<id>/routing-profiles/<rp_id>/activate|deactivate
                    if len(parts) == 6 and parts[3] == "routing-profiles" and parts[5] in ("activate", "deactivate"):
                        srv_id, rp_id, rp_action = parts[2], parts[4], parts[5]
                        srv = store.get_server(srv_id)
                        if not srv:
                            self._send_json(404, {"ok": False, "error": "Сервер не найден"})
                            return
                        cur_ids = list(srv.get("active_routing_profile_ids") or [])
                        if rp_action == "deactivate":
                            new_ids = [x for x in cur_ids if x != rp_id]
                            res = _apply_active_routing_profiles(store, srv_id, new_ids)
                            self._send_json(200, {"ok": True, "active_ids": new_ids, "result": res})
                            return

                        rp = store.get_routing_profile(rp_id)
                        if not rp:
                            self._send_json(404, {"ok": False, "error": "Профиль маршрутизации не найден"})
                            return
                        if rp.get("server_id") and str(rp["server_id"]) != srv_id:
                            raise ValueError("Этот профиль принадлежит другому серверу")
                        # Allow multiple simultaneous selective profiles + at most one 'all' profile
                        if rp.get("mode") == "all":
                            new_ids = [
                                x for x in cur_ids
                                if x != rp_id and (store.get_routing_profile(x) or {}).get("mode") != "all"
                            ]
                            new_ids.append(rp_id)
                        else:
                            new_ids = [x for x in cur_ids if x != rp_id]
                            new_ids.append(rp_id)
                        res = _apply_active_routing_profiles(store, srv_id, new_ids)
                        self._send_json(200, {"ok": True, "profile": rp, "active_ids": new_ids, "result": res})
                        return

                    # /api/servers/<id>/clients/<subaction>
                    if len(parts) == 5 and parts[3] == "clients":
                        srv_id, subaction = parts[2], parts[4]
                        srv = store.get_server(srv_id)
                        if not srv:
                            self._send_json(404, {"ok": False, "error": "Сервер не найден"})
                            return
                        if subaction == "rename":
                            res = AgentClient(srv).rename_client(
                                str(body.get("public_key") or ""),
                                str(body.get("client_name") or ""),
                            )
                            self._send_json(200, res)
                            return
                        if subaction == "remove":
                            res = AgentClient(srv).remove_client(str(body.get("public_key") or ""))
                            _trigger_client_change_backup(store, srv)
                            self._send_json(200, res)
                            return

                if path == "/api/profiles/warp":
                    name = str(body.get("name") or "Cloudflare WARP").strip()
                    profile_data = generate_warp_profile(name=name)
                    saved = store.add_profile(profile_data)
                    self._send_json(201, {"ok": True, "profile": saved})
                    return

                if path == "/api/profiles/import":
                    raw = str(body.get("raw_config") or "")
                    ptype = str(body.get("type") or "auto")
                    ovpn_user = str(body.get("ovpn_user") or "")
                    ovpn_pass = str(body.get("ovpn_pass") or "")
                    detected_type, outbound, preview = parse_any_profile(
                        raw,
                        profile_type=ptype,
                        ovpn_user=ovpn_user,
                        ovpn_pass=ovpn_pass,
                    )
                    name = str(body.get("name") or f"{detected_type.upper()} {preview}").strip()
                    saved = store.add_profile({
                        "name": name,
                        "type": detected_type,
                        "raw_config": raw,
                        "ovpn_user": ovpn_user,
                        "ovpn_pass": ovpn_pass,
                        "endpoint_preview": preview,
                        "parsed_outbound": outbound,
                    })
                    self._send_json(201, {"ok": True, "profile": saved})
                    return

                if path == "/api/routing-profiles":
                    rp = store.add_routing_profile(body)
                    self._send_json(201, {"ok": True, "routing_profile": rp})
                    return

                if path == "/api/auto-backup/run":
                    job_id = jobs.start(
                        "Авто-бэкап серверов",
                        lambda log_fn: _run_auto_backups_now(store, log_fn=log_fn),
                    )
                    self._send_json(200, {"ok": True, "job_id": job_id})
                    return

                if path == "/api/tools/patch-conf":
                    conf_text = str(body.get("conf") or "")
                    new_host = str(body.get("domain") or "")
                    raw_port = body.get("port")
                    new_port = int(raw_port) if raw_port not in (None, "", 0, "0") else None
                    patched, fmt = patch_amnezia_config(conf_text, new_host, new_port=new_port)
                    qr_svgs: list[str] = []
                    try:
                        if fmt == "vpn_uri":
                            qr_svgs = make_amnezia_qr_svgs_from_vpn_uri(patched, scale=4, border=3)
                        elif fmt == "json":
                            raw_bytes = patched.encode("utf-8")
                            compressed = struct.pack(">I", len(raw_bytes)) + zlib.compress(raw_bytes, level=8)
                            qr_svgs = make_amnezia_qr_svgs_from_compressed(compressed, scale=4, border=3)
                        else:
                            qr_svgs = [make_qr_svg(patched, scale=4, border=3)]
                    except Exception:
                        pass
                    self._send_json(200, {
                        "ok": True,
                        "patched": patched,
                        "format": fmt,
                        "qr_svgs": qr_svgs,
                        "qr_svg": qr_svgs[0] if qr_svgs else "",
                    })
                    return

                if path == "/api/tools/qr":
                    text = str(body.get("text") or "")
                    svg = make_qr_svg(text, scale=6, border=3)
                    self._send_json(200, {"ok": True, "svg": svg})
                    return

                if path == "/api/shutdown":
                    self._send_json(200, {"ok": True})
                    if shutdown_cb is not None:
                        threading.Timer(0.2, shutdown_cb).start()
                    return

                self._send_json(404, {"ok": False, "error": "Not found"})
            except Exception as e:
                self._send_json(400, {"ok": False, "error": str(e)})

        def do_PUT(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            try:
                body = self._read_json()
                parts = [p for p in path.split("/") if p]
                if len(parts) == 3 and parts[0] == "api" and parts[1] == "servers":
                    updated = store.update_server(parts[2], body)
                    if not updated:
                        self._send_json(404, {"ok": False, "error": "Сервер не найден"})
                        return
                    self._send_json(200, {"ok": True, "server": updated})
                    return
                if len(parts) == 3 and parts[0] == "api" and parts[1] == "routing-profiles":
                    updated = store.update_routing_profile(parts[2], body)
                    if not updated:
                        self._send_json(404, {"ok": False, "error": "Профиль не найден"})
                        return
                    self._send_json(200, {"ok": True, "routing_profile": updated})
                    return
                if path == "/api/auto-backup":
                    updated = store.update_auto_backup(body)
                    self._send_json(200, {"ok": True, "auto_backup": updated})
                    return
                self._send_json(404, {"ok": False, "error": "Not found"})
            except Exception as e:
                self._send_json(400, {"ok": False, "error": str(e)})

        def do_DELETE(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            parts = [p for p in path.split("/") if p]
            if len(parts) == 3 and parts[0] == "api":
                kind, item_id = parts[1], parts[2]
                if kind == "servers":
                    ok = store.delete_server(item_id)
                elif kind == "profiles":
                    ok = store.delete_profile(item_id)
                elif kind == "backups":
                    ok = store.delete_backup(item_id)
                elif kind == "routing-profiles":
                    ok = store.delete_routing_profile(item_id)
                else:
                    ok = False
                if not ok:
                    self._send_json(404, {"ok": False, "error": "Не найдено"})
                    return
                self._send_json(200, {"ok": True})
                return
            self._send_json(404, {"ok": False, "error": "Not found"})

    return PanelHandler


def _find_free_port(preferred: int = 8787) -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        if s.connect_ex(("127.0.0.1", preferred)) != 0:
            return preferred
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _open_app_window(url: str) -> None:
    candidates = [
        shutil.which("msedge"),
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        shutil.which("chrome"),
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    ]
    for exe in candidates:
        if exe and Path(exe).exists():
            try:
                subprocess.Popen(
                    [exe, f"--app={url}", "--window-size=1220,820"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                return
            except Exception:
                continue
    webbrowser.open(url)


def _is_panel_already_running(port: int) -> bool:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/state", timeout=0.8) as resp:
            if resp.status != 200:
                return False
            data = json.loads(resp.read().decode("utf-8"))
            return isinstance(data, dict) and "servers" in data
    except Exception:
        return False


def main() -> int:
    parser = argparse.ArgumentParser(description="Amnezia Control Panel")
    parser.add_argument("--port", type=int, default=8787, help="Local port (default: 8787)")
    parser.add_argument("--data-dir", type=str, default=str(BASE_DIR / "data"), help="Data directory")
    parser.add_argument("--no-browser", action="store_true", help="Do not open desktop window")
    args = parser.parse_args()

    data_dir = Path(args.data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)

    # Under pythonw.exe stdout/stderr are None — redirect to panel.log to avoid AttributeError
    log_file = None
    if sys.stdout is None or sys.stderr is None:
        log_file = (data_dir / "panel.log").open("a", encoding="utf-8", buffering=1)
        if sys.stdout is None:
            sys.stdout = log_file
        if sys.stderr is None:
            sys.stderr = log_file

    # Single-instance check: if already running, just re-open the desktop window
    if not args.no_browser and _is_panel_already_running(args.port):
        _open_app_window(f"http://127.0.0.1:{args.port}")
        if log_file is not None:
            log_file.close()
        return 0

    store = Store(data_dir)
    jobs = JobManager()
    port = args.port if args.no_browser else _find_free_port(args.port)
    holder: dict[str, ThreadingHTTPServer] = {}

    def _trigger_shutdown() -> None:
        srv = holder.get("server")
        if srv is not None:
            srv.shutdown()

    server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(store, jobs, shutdown_cb=_trigger_shutdown))
    holder["server"] = server
    url = f"http://127.0.0.1:{port}"
    print(f"Amnezia Control Panel running at {url}", flush=True)

    if not args.no_browser:
        threading.Timer(0.4, _open_app_window, args=(url,)).start()

        def _auto_backup_loop() -> None:
            from datetime import datetime, timezone

            stop_wait = threading.Event()
            while not stop_wait.wait(60):
                try:
                    ab = store.get_auto_backup()
                    if not ab.get("enabled"):
                        continue
                    interval_sec = max(1, int(ab.get("interval_hours") or 24)) * 3600
                    last_raw = str(ab.get("last_run_at") or "").strip()
                    due = True
                    if last_raw:
                        try:
                            last_dt = datetime.strptime(last_raw, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                            due = (datetime.now(timezone.utc) - last_dt).total_seconds() >= interval_sec
                        except ValueError:
                            due = True
                    if due:
                        _run_auto_backups_now(store)
                except Exception:
                    pass

        threading.Thread(target=_auto_backup_loop, daemon=True).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        if log_file is not None:
            try:
                log_file.close()
            except Exception:
                pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
