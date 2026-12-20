"""Thread-safe JSON storage for servers, upstream profiles, and backups."""

from __future__ import annotations

import json
import os
import secrets
import tempfile
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PRESET_DOMAINS: dict[str, list[str]] = {
    "OpenAI / ChatGPT": [
        "openai.com",
        "chatgpt.com",
        "oaistatic.com",
        "oaiusercontent.com",
        "sora.com",
        "chatgpt.livekit.cloud",
    ],
    "Anthropic / Claude": ["anthropic.com", "claude.ai"],
    "Google Gemini": [
        "gemini.google.com",
        "aistudio.google.com",
        "generativelanguage.googleapis.com",
        "ai.google.dev",
        "makersuite.google.com",
        "bard.google.com",
        "deepmind.google",
        "labs.google",
        "alkalimakersuite-pa.clients6.google.com",
        "proactivebackend-pa.googleapis.com",
        "robinfrontend-pa.googleapis.com",
        "geller-pa.googleapis.com",
        "waa-pa.clients6.google.com",
    ],
    "Meta / Instagram": ["instagram.com", "cdninstagram.com", "facebook.com", "fbcdn.net", "threads.net"],
    "YouTube": ["youtube.com", "googlevideo.com", "ytimg.com", "youtu.be"],
    "Spotify": ["spotify.com", "scdn.co", "spotifycdn.com"],
    "Discord": ["discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media"],
    "X / Twitter": ["x.com", "twitter.com", "twimg.com", "t.co"],
    "Netflix": ["netflix.com", "nflxvideo.net", "nflxext.com", "nflximg.net"],
    "Twitch": ["twitch.tv", "ttvnw.net", "jtvnw.net"],
    "Notion": ["notion.so", "notion.site"],
    "GitHub Copilot": ["copilot.github.com", "githubcopilot.com"],
    "JetBrains": ["jetbrains.com", "jetbrains.ai"],
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _default_auto_backup() -> dict[str, Any]:
    return {
        "enabled": False,
        "interval_hours": 24,
        "mode": "keys",
        "keep_last": 5,
        "on_client_change": True,
        "last_run_at": "",
        "last_status": "",
        "last_message": "",
    }


def _default_state() -> dict[str, Any]:
    return {
        "servers": [],
        "profiles": [],
        "routing_profiles": [],
        "routing_profiles_initialized": False,
        "backups": [],
        "auto_backup": _default_auto_backup(),
    }


def normalize_hostname(raw: Any) -> str:
    dom = str(raw or "").strip().lower()
    for prefix in ("https://", "http://"):
        if dom.startswith(prefix):
            dom = dom[len(prefix) :]
    return dom.split("/", 1)[0].split(":", 1)[0].strip().strip(".")


def normalize_domain_list(domains: list[str] | str | None) -> list[str]:
    if not domains:
        return []
    if isinstance(domains, str):
        raw_items = [x.strip() for x in domains.replace(",", "\n").splitlines()]
    else:
        raw_items = [str(x).strip() for x in domains]
    cleaned: list[str] = []
    seen: set[str] = set()
    for item in raw_items:
        if not item or item.startswith("#"):
            continue
        item = item.lower()
        for prefix in ("https://", "http://"):
            if item.startswith(prefix):
                item = item[len(prefix) :]
        item = item.split("/", 1)[0].split(":", 1)[0].strip().lstrip(".")
        if item and item not in seen:
            seen.add(item)
            cleaned.append(item)
    return cleaned


class Store:
    """Thread-safe persistent JSON store with atomic writes."""

    def __init__(self, data_dir: Path | str):
        self.data_dir = Path(data_dir)
        self.backups_dir = self.data_dir / "backups"
        self.state_path = self.data_dir / "state.json"
        self._lock = threading.RLock()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.backups_dir.mkdir(parents=True, exist_ok=True)
        self._state = self._load()
        self._sanitize_loaded_servers()
        self._migrate_routing_profile_servers()

    def _sanitize_loaded_servers(self) -> None:
        with self._lock:
            changed = False
            for srv in self._state.get("servers", []):
                if not isinstance(srv, dict):
                    continue
                old_dom = srv.get("domain", "")
                new_dom = normalize_hostname(old_dom)
                if new_dom != old_dom:
                    srv["domain"] = new_dom
                    changed = True
                old_tok = srv.get("ddns_token", "")
                new_tok = str(old_tok or "").strip()
                if new_tok != old_tok:
                    srv["ddns_token"] = new_tok
                    changed = True
            if changed:
                self._save_locked()

    def _migrate_routing_profile_servers(self) -> None:
        with self._lock:
            servers = self._state.get("servers") or []
            if not servers:
                return
            default_srv_id = str(servers[0].get("id") or "")
            rp_owner: dict[str, str] = {}
            for srv in servers:
                sid = str(srv.get("id") or "")
                for rid in srv.get("active_routing_profile_ids") or []:
                    if rid:
                        rp_owner.setdefault(str(rid), sid)
                single = str(srv.get("active_routing_profile_id") or "")
                if single:
                    rp_owner.setdefault(single, sid)
            changed = False
            for rp in self._state.get("routing_profiles") or []:
                if not isinstance(rp, dict):
                    continue
                if not str(rp.get("server_id") or "").strip():
                    rp["server_id"] = rp_owner.get(str(rp.get("id") or ""), default_srv_id)
                    changed = True
            if changed:
                self._save_locked()

    def _load(self) -> dict[str, Any]:
        if not self.state_path.exists():
            return _default_state()
        try:
            with self.state_path.open("r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                return _default_state()
            data.setdefault("servers", [])
            data.setdefault("profiles", [])
            data.setdefault("routing_profiles", [])
            data.setdefault("routing_profiles_initialized", False)
            data.setdefault("backups", [])
            ab = data.get("auto_backup")
            merged_ab = _default_auto_backup()
            if isinstance(ab, dict):
                merged_ab.update(ab)
            data["auto_backup"] = merged_ab
            return data
        except (OSError, json.JSONDecodeError):
            return _default_state()

    def _save_locked(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(prefix="state_", suffix=".tmp", dir=str(self.data_dir))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(self._state, f, ensure_ascii=False, indent=2)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, self.state_path)
        except Exception:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return json.loads(json.dumps(self._state))

    # --- Servers ---

    def list_servers(self) -> list[dict[str, Any]]:
        with self._lock:
            return json.loads(json.dumps(self._state["servers"]))

    def get_server(self, server_id: str) -> dict[str, Any] | None:
        with self._lock:
            for srv in self._state["servers"]:
                if srv["id"] == server_id:
                    return json.loads(json.dumps(srv))
        return None

    def add_server(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            server = self._normalize_server(payload, existing=None)
            self._state["servers"].append(server)
            self._save_locked()
            return json.loads(json.dumps(server))

    def update_server(self, server_id: str, payload: dict[str, Any]) -> dict[str, Any] | None:
        with self._lock:
            for idx, srv in enumerate(self._state["servers"]):
                if srv["id"] == server_id:
                    updated = self._normalize_server(payload, existing=srv)
                    self._state["servers"][idx] = updated
                    self._save_locked()
                    return json.loads(json.dumps(updated))
        return None

    def delete_server(self, server_id: str) -> bool:
        with self._lock:
            before = len(self._state["servers"])
            self._state["servers"] = [s for s in self._state["servers"] if s["id"] != server_id]
            if len(self._state["servers"]) != before:
                self._state["routing_profiles"] = [
                    rp for rp in self._state["routing_profiles"]
                    if str(rp.get("server_id") or "") != server_id
                ]
                self._save_locked()
                return True
        return False

    def _normalize_server(self, payload: dict[str, Any], existing: dict[str, Any] | None) -> dict[str, Any]:
        base = dict(existing) if existing else {
            "id": uuid.uuid4().hex[:12],
            "name": "",
            "host": "",
            "ssh_port": 22,
            "ssh_user": "root",
            "auth_type": "password",
            "ssh_password": "",
            "ssh_key_path": "",
            "proxy_url": "",
            "agent_token": secrets.token_hex(32),
            "agent_port": 8788,
            "bridge_gateway": "172.29.172.1",
            "ddns_provider": "none",
            "domain": "",
            "ddns_token": "",
            "cf_zone_id": "",
            "awg_container": "amnezia-awg",
            "last_ip": "",
            "routing_mode": "direct",
            "active_profile_id": "",
            "active_routing_profile_id": "",
            "active_routing_profile_ids": [],
            "domains": [],
            "created_at": utc_now_iso(),
        }
        allowed_fields = (
            "name", "host", "ssh_port", "ssh_user", "auth_type",
            "ssh_password", "ssh_key_path", "proxy_url",
            "agent_token", "agent_port", "bridge_gateway",
            "ddns_provider", "domain", "ddns_token", "cf_zone_id",
            "awg_container", "last_ip", "routing_mode", "active_profile_id",
            "active_routing_profile_id", "active_routing_profile_ids", "domains", "updated_at",
        )
        for key in allowed_fields:
            if key in payload:
                base[key] = payload[key]
        base["name"] = str(base.get("name") or base.get("host") or "Сервер").strip()
        base["host"] = str(base.get("host") or "").strip()
        base["ssh_port"] = int(base.get("ssh_port") or 22)
        base["ssh_user"] = str(base.get("ssh_user") or "root").strip()
        base["auth_type"] = base.get("auth_type") if base.get("auth_type") in ("password", "key") else "password"
        base["agent_port"] = int(base.get("agent_port") or 8788)
        if not base.get("agent_token"):
            base["agent_token"] = secrets.token_hex(32)
        base["bridge_gateway"] = str(base.get("bridge_gateway") or "172.29.172.1").strip()
        base["ddns_provider"] = base.get("ddns_provider") if base.get("ddns_provider") in ("none", "duckdns", "cloudflare") else "none"
        base["domain"] = normalize_hostname(base.get("domain"))
        base["ddns_token"] = str(base.get("ddns_token") or "").strip()
        base["routing_mode"] = base.get("routing_mode") if base.get("routing_mode") in ("direct", "selective", "all") else "direct"
        ids_raw = base.get("active_routing_profile_ids")
        if not isinstance(ids_raw, list):
            ids_raw = [base["active_routing_profile_id"]] if base.get("active_routing_profile_id") else []
        cleaned_ids: list[str] = []
        for x in ids_raw:
            sx = str(x).strip()
            if sx and sx not in cleaned_ids:
                cleaned_ids.append(sx)
        base["active_routing_profile_ids"] = cleaned_ids
        if cleaned_ids and not base.get("active_routing_profile_id"):
            base["active_routing_profile_id"] = cleaned_ids[0]
        elif not cleaned_ids:
            base["active_routing_profile_id"] = ""
        base["domains"] = normalize_domain_list(base.get("domains"))
        base["updated_at"] = utc_now_iso()
        return base

    # --- Profiles ---

    def list_profiles(self) -> list[dict[str, Any]]:
        with self._lock:
            return json.loads(json.dumps(self._state["profiles"]))

    def get_profile(self, profile_id: str) -> dict[str, Any] | None:
        with self._lock:
            for p in self._state["profiles"]:
                if p["id"] == profile_id:
                    return json.loads(json.dumps(p))
        return None

    def add_profile(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            profile = {
                "id": uuid.uuid4().hex[:12],
                "name": str(payload.get("name") or "Профиль").strip(),
                "type": str(payload.get("type") or "wireguard"),
                "raw_config": str(payload.get("raw_config") or ""),
                "ovpn_user": str(payload.get("ovpn_user") or ""),
                "ovpn_pass": str(payload.get("ovpn_pass") or ""),
                "endpoint_preview": str(payload.get("endpoint_preview") or ""),
                "parsed_outbound": payload.get("parsed_outbound") or {},
                "created_at": utc_now_iso(),
            }
            self._state["profiles"].append(profile)
            self._save_locked()
            return json.loads(json.dumps(profile))

    def delete_profile(self, profile_id: str) -> bool:
        with self._lock:
            before = len(self._state["profiles"])
            self._state["profiles"] = [p for p in self._state["profiles"] if p["id"] != profile_id]
            if len(self._state["profiles"]) != before:
                for srv in self._state["servers"]:
                    if srv.get("active_profile_id") == profile_id:
                        srv["active_profile_id"] = ""
                for rp in self._state["routing_profiles"]:
                    if rp.get("profile_id") == profile_id:
                        rp["profile_id"] = ""
                self._save_locked()
                return True
        return False

    # --- Routing Profiles (1-click presets for Tab 1) ---

    def ensure_default_routing_profiles(self) -> None:
        with self._lock:
            if self._state.get("routing_profiles_initialized"):
                return
            if not self._state["profiles"]:
                return
            if not self._state["routing_profiles"]:
                upstream = self._state["profiles"][0]
                up_id = upstream["id"]
                up_short = "WARP" if upstream.get("type") == "warp" else upstream.get("name", "VPN")
                ai_domains = normalize_domain_list(
                    PRESET_DOMAINS["OpenAI / ChatGPT"]
                    + PRESET_DOMAINS["Anthropic / Claude"]
                    + PRESET_DOMAINS["Google Gemini"]
                )
                default_srv_id = str(self._state["servers"][0]["id"]) if self._state["servers"] else ""
                self._state["routing_profiles"].extend([
                    {
                        "id": uuid.uuid4().hex[:12],
                        "name": f"ИИ через {up_short}",
                        "mode": "selective",
                        "profile_id": up_id,
                        "server_id": default_srv_id,
                        "domains": ai_domains,
                        "created_at": utc_now_iso(),
                    },
                    {
                        "id": uuid.uuid4().hex[:12],
                        "name": f"Весь трафик через {up_short}",
                        "mode": "all",
                        "profile_id": up_id,
                        "server_id": default_srv_id,
                        "domains": [],
                        "created_at": utc_now_iso(),
                    },
                ])
            self._state["routing_profiles_initialized"] = True
            self._save_locked()

    def list_routing_profiles(self) -> list[dict[str, Any]]:
        with self._lock:
            return json.loads(json.dumps(self._state["routing_profiles"]))

    def get_routing_profile(self, rp_id: str) -> dict[str, Any] | None:
        with self._lock:
            for rp in self._state["routing_profiles"]:
                if rp["id"] == rp_id:
                    return json.loads(json.dumps(rp))
        return None

    def add_routing_profile(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            mode = payload.get("mode") if payload.get("mode") in ("selective", "all") else "selective"
            rp = {
                "id": uuid.uuid4().hex[:12],
                "name": str(payload.get("name") or "Профиль").strip(),
                "mode": mode,
                "profile_id": str(payload.get("profile_id") or "").strip(),
                "server_id": str(payload.get("server_id") or "").strip(),
                "domains": normalize_domain_list(payload.get("domains")) if mode == "selective" else [],
                "created_at": utc_now_iso(),
            }
            self._state["routing_profiles"].append(rp)
            self._state["routing_profiles_initialized"] = True
            self._save_locked()
            return json.loads(json.dumps(rp))

    def update_routing_profile(self, rp_id: str, payload: dict[str, Any]) -> dict[str, Any] | None:
        with self._lock:
            for idx, rp in enumerate(self._state["routing_profiles"]):
                if rp["id"] == rp_id:
                    updated = dict(rp)
                    if "name" in payload:
                        updated["name"] = str(payload["name"] or "Профиль").strip()
                    if "mode" in payload and payload["mode"] in ("selective", "all"):
                        updated["mode"] = payload["mode"]
                    if "profile_id" in payload:
                        updated["profile_id"] = str(payload["profile_id"] or "").strip()
                    if "server_id" in payload:
                        updated["server_id"] = str(payload["server_id"] or "").strip()
                    if "domains" in payload:
                        updated["domains"] = normalize_domain_list(payload["domains"])
                    if updated["mode"] == "all":
                        updated["domains"] = []
                    updated["updated_at"] = utc_now_iso()
                    self._state["routing_profiles"][idx] = updated
                    self._save_locked()
                    return json.loads(json.dumps(updated))
        return None

    def delete_routing_profile(self, rp_id: str) -> bool:
        with self._lock:
            before = len(self._state["routing_profiles"])
            self._state["routing_profiles"] = [rp for rp in self._state["routing_profiles"] if rp["id"] != rp_id]
            if len(self._state["routing_profiles"]) != before:
                for srv in self._state["servers"]:
                    if srv.get("active_routing_profile_id") == rp_id:
                        srv["active_routing_profile_id"] = ""
                    cur_ids = srv.get("active_routing_profile_ids") or []
                    if rp_id in cur_ids:
                        new_ids = [x for x in cur_ids if x != rp_id]
                        srv["active_routing_profile_ids"] = new_ids
                        srv["active_routing_profile_id"] = new_ids[0] if new_ids else ""
                self._state["routing_profiles_initialized"] = True
                self._save_locked()
                return True
        return False

    # --- Auto-backup config & smart rotation ---

    def get_auto_backup(self) -> dict[str, Any]:
        with self._lock:
            merged = _default_auto_backup()
            if isinstance(self._state.get("auto_backup"), dict):
                merged.update(self._state["auto_backup"])
            return dict(merged)

    def update_auto_backup(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            ab = _default_auto_backup()
            if isinstance(self._state.get("auto_backup"), dict):
                ab.update(self._state["auto_backup"])
            for k in ("enabled", "interval_hours", "mode", "keep_last", "on_client_change", "last_run_at", "last_status", "last_message"):
                if k in payload:
                    ab[k] = payload[k]
            ab["enabled"] = bool(ab.get("enabled", False))
            ab["on_client_change"] = bool(ab.get("on_client_change", True))
            ab["interval_hours"] = max(1, min(720, int(ab.get("interval_hours") or 24)))
            ab["keep_last"] = max(1, min(50, int(ab.get("keep_last") or 5)))
            ab["mode"] = "full" if ab.get("mode") == "full" else "keys"
            self._state["auto_backup"] = ab
            self._save_locked()
            return dict(ab)

    def prune_auto_backups(self, server_id: str, keep_last: int = 5) -> list[str]:
        """Keep all manual backups + newest full image backup; prune oldest auto backups beyond keep_last."""
        removed_ids: list[str] = []
        removed_files: list[str] = []
        keep = max(1, int(keep_last or 5))
        with self._lock:
            srv_backups = [b for b in self._state["backups"] if b.get("server_id") == server_id]
            # Backups list is stored newest-first
            newest_full_id = ""
            for b in srv_backups:
                if b.get("has_images"):
                    newest_full_id = b["id"]
                    break
            kept_auto = 0
            new_all: list[dict[str, Any]] = []
            for b in self._state["backups"]:
                if b.get("server_id") != server_id:
                    new_all.append(b)
                    continue
                if b.get("source", "manual") != "auto" or b["id"] == newest_full_id:
                    new_all.append(b)
                    continue
                if kept_auto < keep:
                    kept_auto += 1
                    new_all.append(b)
                else:
                    removed_ids.append(b["id"])
                    if b.get("filename"):
                        removed_files.append(b["filename"])
            if removed_ids:
                self._state["backups"] = new_all
                self._save_locked()
        for fname in removed_files:
            path = self.backups_dir / fname
            try:
                if path.exists():
                    path.unlink()
            except OSError:
                pass
        return removed_ids

    # --- Backups ---

    def list_backups(self) -> list[dict[str, Any]]:
        with self._lock:
            return json.loads(json.dumps(self._state["backups"]))

    def get_backup(self, backup_id: str) -> dict[str, Any] | None:
        with self._lock:
            for b in self._state["backups"]:
                if b["id"] == backup_id:
                    return json.loads(json.dumps(b))
        return None

    def add_backup(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            backup = {
                "id": str(payload.get("id") or uuid.uuid4().hex[:12]),
                "server_id": str(payload.get("server_id") or ""),
                "server_name": str(payload.get("server_name") or ""),
                "filename": str(payload.get("filename") or ""),
                "container_name": str(payload.get("container_name") or "amnezia-awg"),
                "awg_port": int(payload.get("awg_port") or 0),
                "awg_subnet": str(payload.get("awg_subnet") or ""),
                "has_images": bool(payload.get("has_images", False)),
                "size_bytes": int(payload.get("size_bytes") or 0),
                "source": "auto" if payload.get("source") == "auto" else "manual",
                "created_at": utc_now_iso(),
            }
            self._state["backups"].insert(0, backup)
            self._save_locked()
            return json.loads(json.dumps(backup))

    def delete_backup(self, backup_id: str) -> bool:
        with self._lock:
            target = None
            for b in self._state["backups"]:
                if b["id"] == backup_id:
                    target = b
                    break
            if not target:
                return False
            self._state["backups"] = [b for b in self._state["backups"] if b["id"] != backup_id]
            self._save_locked()
        if target.get("filename"):
            path = self.backups_dir / target["filename"]
            try:
                if path.exists():
                    path.unlink()
            except OSError:
                pass
        return True
