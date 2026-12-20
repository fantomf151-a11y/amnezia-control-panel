#!/usr/bin/env python3
"""Amnezia Control Panel VPS Agent (zero external dependencies, Python 3 stdlib).

Listens strictly on the Docker bridge gateway IP (e.g. 172.29.172.1:8788),
authenticated via Bearer token. Manages sing-box smart routing, optional
gluetun OpenVPN upstream, policy routing inside amnezia-awg, DDNS updates,
and live client registration.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shlex
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

AGENT_VERSION = "1.0"
SINGBOX_IMAGE = "ghcr.io/sagernet/sing-box:v1.10.7"
GLUETUN_IMAGE = "qmcgaw/gluetun:latest"
ROUTER_CONTAINER = "acp-router"
OVPN_CONTAINER = "acp-ovpn"

DEFAULT_BASE_DIR = Path("/opt/acp")


RunnerFn = Callable[[list[str], int], tuple[int, str, str]]


def default_runner(cmd: list[str], timeout: int = 60) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return 124, "", f"Timeout after {timeout}s: {' '.join(cmd)}"
    except Exception as e:
        return 1, "", str(e)


def _fetch_url_text(url: str, timeout: int = 6) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "AmneziaControlPanel-Agent/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace").strip()


def update_ddns_stdlib(ddns_cfg: dict[str, Any], ip: str) -> dict[str, Any]:
    provider = str(ddns_cfg.get("provider") or "none").lower()
    domain = str(ddns_cfg.get("domain") or "").strip().lower()
    for prefix in ("https://", "http://"):
        if domain.startswith(prefix):
            domain = domain[len(prefix) :]
    domain = domain.split("/", 1)[0].split(":", 1)[0].strip().strip(".")
    token = str(ddns_cfg.get("token") or "").strip()
    zone_id = str(ddns_cfg.get("cf_zone_id") or "").strip()

    if provider == "none" or not domain or not token:
        return {"ok": False, "skipped": True, "reason": "DDNS не настроен"}

    if provider == "duckdns":
        sub = domain[:-len(".duckdns.org")] if domain.endswith(".duckdns.org") else domain
        q = urllib.parse.urlencode({"domains": sub, "token": token, "ip": ip})
        body = _fetch_url_text(f"https://www.duckdns.org/update?{q}", timeout=15)
        if body.upper() != "OK":
            raise RuntimeError(f"DuckDNS error: {body!r}")
        return {"ok": True, "provider": "duckdns", "domain": f"{sub}.duckdns.org", "ip": ip}

    if provider == "cloudflare":
        if not zone_id:
            raise ValueError("Cloudflare Zone ID не указан")
        fqdn = domain.rstrip(".")
        q = urllib.parse.urlencode({"type": "A", "name": fqdn})
        req = urllib.request.Request(
            f"https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records?{q}",
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            listing = json.loads(resp.read().decode("utf-8"))
        records = listing.get("result") or []
        payload = json.dumps({"type": "A", "name": fqdn, "content": ip, "ttl": 60, "proxied": False}).encode("utf-8")
        if records:
            rec_id = records[0]["id"]
            method = "PUT"
            url = f"https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records/{rec_id}"
        else:
            method = "POST"
            url = f"https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records"
        req2 = urllib.request.Request(
            url,
            data=payload,
            method=method,
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req2, timeout=15) as resp2:
            res = json.loads(resp2.read().decode("utf-8"))
        if not res.get("success"):
            raise RuntimeError(f"Cloudflare API error: {res.get('errors')}")
        return {"ok": True, "provider": "cloudflare", "domain": fqdn, "ip": ip}

    raise ValueError(f"Неизвестный провайдер DDNS: {provider}")


class AgentController:
    """Encapsulates all Docker, routing, DDNS, and AWG operations."""

    def __init__(
        self,
        config: dict[str, Any],
        base_dir: Path = DEFAULT_BASE_DIR,
        runner: RunnerFn = default_runner,
    ):
        self.config = config
        self.base_dir = Path(base_dir)
        self.runner = runner
        self.state_path = self.base_dir / "routing_state.json"
        self.lock = threading.RLock()
        self.last_ddns_ip = ""
        self.last_ddns_check = 0.0
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self.routing_state = self._load_state()

    @property
    def awg_container(self) -> str:
        return str(self.config.get("awg_container") or "amnezia-awg")

    @property
    def dns_container(self) -> str:
        return str(self.config.get("dns_container") or "amnezia-dns")

    @property
    def docker_net(self) -> str:
        return str(self.config.get("docker_net") or "amnezia-dns-net")

    @property
    def dns_subnet(self) -> str:
        return str(self.config.get("dns_subnet") or "172.29.172.0/24")

    @property
    def router_ip(self) -> str:
        return str(self.config.get("router_ip") or "172.29.172.250")

    @property
    def ovpn_ip(self) -> str:
        return str(self.config.get("ovpn_ip") or "172.29.172.251")

    @property
    def awg_subnet(self) -> str:
        return str(self.config.get("awg_subnet") or "10.8.1.0/24")

    @property
    def token(self) -> str:
        return str(self.config.get("token") or "")

    def _load_state(self) -> dict[str, Any]:
        if not self.state_path.exists():
            return {"mode": "direct", "profile_name": "", "ovpn_enabled": False}
        try:
            with self.state_path.open("r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {"mode": "direct", "profile_name": "", "ovpn_enabled": False}

    def _save_state(self, state: dict[str, Any]) -> None:
        self.routing_state = state
        tmp = self.state_path.with_suffix(".tmp")
        with tmp.open("w", encoding="utf-8") as f:
            json.dump(state, f, ensure_ascii=False, indent=2)
        os.replace(tmp, self.state_path)

    def _container_running(self, name: str) -> bool:
        rc, out, _ = self.runner(["docker", "inspect", "-f", "{{.State.Running}}", name], 10)
        return rc == 0 and out.strip().lower() == "true"

    def _is_policy_rule_active(self) -> bool:
        rc, out, _ = self.runner(["docker", "exec", self.awg_container, "ip", "rule", "show"], 10)
        if rc != 0:
            return False
        for line in out.splitlines():
            if "lookup 200" in line and ("iif wg0" in line or "iif awg0" in line):
                return True
        return False

    def _detect_public_ip(self) -> str:
        for url in ("https://api.ipify.org", "https://ifconfig.me/ip", "https://icanhazip.com"):
            try:
                ip = _fetch_url_text(url, timeout=5)
                ipaddress.ip_address(ip)
                return ip
            except Exception:
                continue
        return ""

    def _probe_port_ip(self, port: int, timeout: int = 6) -> str:
        proxy_url = f"http://{self.router_ip}:{port}"
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
        )
        for url in ("https://api.ipify.org", "https://ifconfig.me/ip", "https://icanhazip.com"):
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "AmneziaControlPanel-Agent/1.0"})
                with opener.open(req, timeout=timeout) as resp:
                    ip = resp.read().decode("utf-8", errors="replace").strip()
                ipaddress.ip_address(ip)
                return ip
            except Exception:
                continue
        return ""

    def _detect_active_exits(self, mode: str, direct_ip: str) -> list[dict[str, Any]]:
        if mode == "direct" or not self._container_running(ROUTER_CONTAINER):
            return []
        probes = self.routing_state.get("probes") or []
        if not probes:
            probes = [{
                "rp_id": "",
                "rp_name": self.routing_state.get("profile_name", "") or "Активный профиль",
                "profile_name": self.routing_state.get("profile_name", ""),
                "mode": mode,
                "port": 10808,
            }]
        unique_ports = sorted({int(p.get("port") or 10808) for p in probes})
        port_ips: dict[int, str] = {}
        with ThreadPoolExecutor(max_workers=min(4, max(1, len(unique_ports)))) as pool:
            futs = {port: pool.submit(self._probe_port_ip, port) for port in unique_ports}
            for port, fut in futs.items():
                try:
                    port_ips[port] = fut.result(timeout=12)
                except Exception:
                    port_ips[port] = ""

        exits: list[dict[str, Any]] = []
        for p in probes:
            port = int(p.get("port") or 10808)
            ip = port_ips.get(port, "")
            exits.append({
                "rp_id": str(p.get("rp_id") or ""),
                "rp_name": str(p.get("rp_name") or p.get("profile_name") or ""),
                "profile_name": str(p.get("profile_name") or ""),
                "mode": str(p.get("mode") or mode),
                "port": port,
                "ip": ip,
                "ok": bool(ip),
                "changed": bool(ip and direct_ip and ip != direct_ip),
            })
        return exits

    def _detect_exit_ip(self, mode: str, direct_ip: str) -> str:
        if mode == "direct" or not self._container_running(ROUTER_CONTAINER):
            return direct_ip
        return self._probe_port_ip(10808)

    def _detect_awg_conf_and_iface(self) -> tuple[str, str, str]:
        """Auto-detect awg0.conf (amnezia-awg2) or wg0.conf (amnezia-awg)."""
        last_err = ""
        for candidate_path, candidate_iface in (
            ("/opt/amnezia/awg/awg0.conf", "awg0"),
            ("/opt/amnezia/awg/wg0.conf", "wg0"),
        ):
            rc, out, err = self.runner(
                ["docker", "exec", self.awg_container, "cat", candidate_path],
                15,
            )
            if rc == 0 and out.strip():
                return candidate_path, candidate_iface, out
            last_err = err or out
        raise RuntimeError(f"Не удалось прочитать awg0.conf/wg0.conf: {last_err}")

    def _read_clients_table(self) -> list[dict[str, Any]]:
        rc, out, _ = self.runner(
            ["docker", "exec", self.awg_container, "cat", "/opt/amnezia/awg/clientsTable"],
            10,
        )
        if rc != 0 or not out.strip():
            return []
        try:
            data = json.loads(out)
            return data if isinstance(data, list) else []
        except Exception:
            return []

    def _write_clients_table(self, entries: list[dict[str, Any]]) -> None:
        raw = json.dumps(entries, ensure_ascii=False, indent=4)
        proc = subprocess.run(
            ["docker", "exec", "-i", self.awg_container, "sh", "-c", "cat > /opt/amnezia/awg/clientsTable"],
            input=raw,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=15,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"Не удалось обновить clientsTable: {proc.stderr or proc.stdout}")

    @staticmethod
    def _extract_conf_peer_names(conf_text: str) -> dict[str, str]:
        """Extract '# name' comment immediately preceding each [Peer] block."""
        names: dict[str, str] = {}
        last_comment = ""
        in_peer = False
        pending_name = ""
        for raw_line in conf_text.splitlines():
            s = raw_line.strip()
            if not s:
                continue
            if s.startswith("#"):
                last_comment = s.lstrip("#").strip()
                continue
            if s.lower() == "[peer]":
                in_peer = True
                pending_name = last_comment
                last_comment = ""
                continue
            if s.startswith("["):
                in_peer = False
                pending_name = ""
                last_comment = ""
                continue
            last_comment = ""
            if in_peer and "=" in s:
                k, v = s.split("=", 1)
                if k.strip().lower() == "publickey" and pending_name:
                    names[v.strip()] = pending_name
        return names

    def list_clients(self) -> dict[str, Any]:
        with self.lock:
            try:
                _conf_path, iface_name, conf_text = self._detect_awg_conf_and_iface()
            except Exception:
                iface_name, conf_text = "awg0", ""

            # Run awg show <iface> dump (fallback to wg)
            rc, dump_out, dump_err = self.runner(
                [
                    "docker", "exec", self.awg_container,
                    "sh", "-c",
                    f"awg show {shlex.quote(iface_name)} dump 2>/dev/null || wg show {shlex.quote(iface_name)} dump",
                ],
                15,
            )
            if rc != 0:
                # If iface detection fell back to awg0, try wg0
                alt = "wg0" if iface_name == "awg0" else "awg0"
                rc2, dump_out2, dump_err2 = self.runner(
                    [
                        "docker", "exec", self.awg_container,
                        "sh", "-c",
                        f"awg show {shlex.quote(alt)} dump 2>/dev/null || wg show {shlex.quote(alt)} dump",
                    ],
                    15,
                )
                if rc2 != 0:
                    raise RuntimeError(f"Не удалось получить список клиентов: {dump_err2 or dump_err}")
                iface_name, dump_out = alt, dump_out2

            table_entries = self._read_clients_table()
            table_map: dict[str, dict[str, Any]] = {}
            for entry in table_entries:
                if isinstance(entry, dict) and entry.get("clientId"):
                    table_map[str(entry["clientId"]).strip()] = entry
            comment_names = self._extract_conf_peer_names(conf_text) if conf_text else {}

            now = int(time.time())
            clients: list[dict[str, Any]] = []
            online_count = 0
            total_rx = 0
            total_tx = 0

            lines = [ln for ln in dump_out.splitlines() if ln.strip()]
            for line in lines[1:]:
                parts = line.split("\t")
                if len(parts) < 8:
                    continue
                pub_key = parts[0].strip()
                endpoint_raw = parts[2].strip()
                endpoint = "" if endpoint_raw in ("", "(none)") else endpoint_raw
                allowed_ips = parts[3].strip()
                try:
                    latest_hs = int(parts[4].strip())
                except ValueError:
                    latest_hs = 0
                try:
                    rx_bytes = int(parts[5].strip())
                except ValueError:
                    rx_bytes = 0
                try:
                    tx_bytes = int(parts[6].strip())
                except ValueError:
                    tx_bytes = 0
                keepalive = parts[7].strip()

                hs_ago = max(0, now - latest_hs) if latest_hs > 0 else None
                online = bool(latest_hs > 0 and hs_ago is not None and hs_ago <= 180)
                if online:
                    online_count += 1
                total_rx += rx_bytes
                total_tx += tx_bytes

                entry = table_map.get(pub_key) or {}
                user_data = entry.get("userData") if isinstance(entry.get("userData"), dict) else {}
                short_ip = allowed_ips.split(",", 1)[0].split("/", 1)[0].strip()
                name = (
                    str(user_data.get("clientName") or "").strip()
                    or comment_names.get(pub_key, "")
                    or (f"Устройство {short_ip}" if short_ip else pub_key[:10])
                )
                creation_date = str(user_data.get("creationDate") or "").strip()

                clients.append({
                    "public_key": pub_key,
                    "name": name,
                    "allowed_ips": allowed_ips,
                    "ip": short_ip,
                    "endpoint": endpoint,
                    "latest_handshake": latest_hs,
                    "handshake_ago_sec": hs_ago,
                    "online": online,
                    "rx_bytes": rx_bytes,
                    "tx_bytes": tx_bytes,
                    "keepalive": keepalive,
                    "creation_date": creation_date,
                })

            clients.sort(
                key=lambda c: (
                    not c["online"],
                    c["handshake_ago_sec"] if c["handshake_ago_sec"] is not None else 10**12,
                    c["name"].lower(),
                )
            )
            return {
                "ok": True,
                "interface": iface_name,
                "server_time": now,
                "total": len(clients),
                "online_count": online_count,
                "total_rx_bytes": total_rx,
                "total_tx_bytes": total_tx,
                "clients": clients,
            }

    def get_status(self) -> dict[str, Any]:
        with self.lock:
            awg_up = self._container_running(self.awg_container)
            dns_up = self._container_running(self.dns_container)
            router_up = self._container_running(ROUTER_CONTAINER)
            ovpn_up = self._container_running(OVPN_CONTAINER)
            rule_active = self._is_policy_rule_active() if awg_up else False
            mode = str(self.routing_state.get("mode") or "direct")
            direct_ip = self._detect_public_ip()
            active_exits = self._detect_active_exits(mode, direct_ip)
            if mode == "direct":
                exit_ip = direct_ip
            else:
                exit_ip = next((e["ip"] for e in active_exits if e.get("ip")), "")
            clients_total = 0
            clients_online = 0
            if awg_up:
                try:
                    c_res = self.list_clients()
                    clients_total = int(c_res.get("total") or 0)
                    clients_online = int(c_res.get("online_count") or 0)
                except Exception:
                    pass
            return {
                "ok": True,
                "version": AGENT_VERSION,
                "containers": {
                    "awg": {"name": self.awg_container, "running": awg_up},
                    "dns": {"name": self.dns_container, "running": dns_up},
                    "router": {"name": ROUTER_CONTAINER, "running": router_up},
                    "ovpn": {"name": OVPN_CONTAINER, "running": ovpn_up},
                },
                "policy_rule_active": rule_active,
                "mode": mode,
                "profile_name": self.routing_state.get("profile_name", ""),
                "direct_ip": direct_ip,
                "exit_ip": exit_ip,
                "active_exits": active_exits,
                "clients_total": clients_total,
                "clients_online": clients_online,
                "ddns_domain": (self.config.get("ddns") or {}).get("domain", ""),
                "last_ddns_ip": self.last_ddns_ip,
            }

    def _remove_awg_policy_routing(self) -> None:
        script = (
            "while ip rule del priority 100 2>/dev/null; do :; done; "
            "ip route flush table 200 2>/dev/null || true"
        )
        self.runner(["docker", "exec", self.awg_container, "sh", "-c", script], 15)

    def _apply_awg_policy_routing(self) -> None:
        # Detect active wg interface name (wg0 or awg0)
        rc, out, _ = self.runner(
            ["docker", "exec", self.awg_container, "sh", "-c", "ip -o link show | awk -F': ' '{print $2}'"],
            10,
        )
        wg_if = "wg0"
        if rc == 0:
            ifaces = [x.split("@")[0].strip() for x in out.splitlines() if x.strip()]
            for candidate in ("awg0", "wg0"):
                if candidate in ifaces:
                    wg_if = candidate
                    break
        q_dns_net = shlex.quote(self.dns_subnet)
        q_awg_net = shlex.quote(self.awg_subnet)
        q_router_ip = shlex.quote(self.router_ip)
        q_wg_if = shlex.quote(wg_if)
        script = (
            f"set -e; "
            f"DNS_IF=$(ip route show {q_dns_net} | awk '{{for(i=1;i<=NF;i++) if($i==\"dev\") {{print $(i+1); exit}}}}'); "
            f"[ -n \"$DNS_IF\" ] || DNS_IF=$(ip route show default | awk '{{for(i=1;i<=NF;i++) if($i==\"dev\") {{print $(i+1); exit}}}}'); "
            f"[ -n \"$DNS_IF\" ] || DNS_IF=eth0; "
            f"sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true; "
            f"sysctl -w net.ipv4.conf.default.rp_filter=0 >/dev/null 2>&1 || true; "
            f"sysctl -w net.ipv4.conf.${{DNS_IF}}.rp_filter=0 >/dev/null 2>&1 || true; "
            f"sysctl -w net.ipv4.conf.all.send_redirects=0 >/dev/null 2>&1 || true; "
            f"sysctl -w net.ipv4.conf.${{DNS_IF}}.send_redirects=0 >/dev/null 2>&1 || true; "
            f"ip route flush table 200 2>/dev/null || true; "
            f"ip route replace {q_dns_net} dev \"$DNS_IF\" table 200; "
            f"ip route replace {q_awg_net} dev {q_wg_if} table 200; "
            f"ip route replace default via {q_router_ip} dev \"$DNS_IF\" table 200; "
            f"while ip rule del priority 100 2>/dev/null; do :; done; "
            f"ip rule add iif {q_wg_if} lookup 200 priority 100"
        )
        rc2, out2, err2 = self.runner(["docker", "exec", self.awg_container, "sh", "-c", script], 20)
        if rc2 != 0:
            raise RuntimeError(f"Не удалось настроить маршрутизацию в {self.awg_container}: {err2 or out2}")

    def _stop_container(self, name: str) -> None:
        self.runner(["docker", "rm", "-f", name], 20)

    def _start_ovpn_container(self, raw_ovpn: str, user: str = "", password: str = "") -> None:
        ovpn_dir = self.base_dir / "ovpn"
        ovpn_dir.mkdir(parents=True, exist_ok=True)
        ovpn_path = ovpn_dir / "custom.ovpn"
        ovpn_path.write_text(raw_ovpn, encoding="utf-8")
        self._stop_container(OVPN_CONTAINER)

        cmd = [
            "docker", "run", "-d",
            "--name", OVPN_CONTAINER,
            "--restart", "unless-stopped",
            "--cap-add=NET_ADMIN",
            "--device=/dev/net/tun",
            "--network", self.docker_net,
            "--ip", self.ovpn_ip,
            "-v", f"{ovpn_dir}:/gluetun:ro",
            "-e", "VPN_SERVICE_PROVIDER=custom",
            "-e", "VPN_TYPE=openvpn",
            "-e", "OPENVPN_CUSTOM_CONFIG=/gluetun/custom.ovpn",
            "-e", "HTTPPROXY=on",
            "-e", "HTTPPROXY_LISTENING_ADDRESS=:8888",
            "-e", f"FIREWALL_OUTBOUND_SUBNETS={self.dns_subnet}",
        ]
        if user:
            cmd.extend(["-e", f"OPENVPN_USER={user}"])
        if password:
            cmd.extend(["-e", f"OPENVPN_PASSWORD={password}"])
        cmd.append(GLUETUN_IMAGE)

        rc, out, err = self.runner(cmd, 120)
        if rc != 0:
            raise RuntimeError(f"Не удалось запустить {OVPN_CONTAINER}: {err or out}")

    def _start_router_container(self, singbox_config: dict[str, Any]) -> None:
        sb_dir = self.base_dir / "singbox"
        sb_dir.mkdir(parents=True, exist_ok=True)
        cfg_path = sb_dir / "config.json"
        cfg_path.write_text(json.dumps(singbox_config, ensure_ascii=False, indent=2), encoding="utf-8")

        entrypoint = sb_dir / "entrypoint.sh"
        entrypoint_script = f"""#!/bin/sh
set -e
sing-box run -c /etc/sing-box/config.json &
SB_PID=$!

i=0
while [ $i -lt 20 ]; do
  if ip link show tun0 >/dev/null 2>&1; then
    break
  fi
  sleep 0.25
  i=$((i + 1))
done

sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true
sysctl -w net.ipv4.conf.default.rp_filter=0 >/dev/null 2>&1 || true
sysctl -w net.ipv4.conf.eth0.rp_filter=0 >/dev/null 2>&1 || true
sysctl -w net.ipv4.conf.tun0.rp_filter=0 >/dev/null 2>&1 || true
sysctl -w net.ipv4.conf.all.send_redirects=0 >/dev/null 2>&1 || true
sysctl -w net.ipv4.conf.eth0.send_redirects=0 >/dev/null 2>&1 || true

ip route replace default dev tun0 table 100
while ip rule del priority 90 2>/dev/null; do :; done
while ip rule del priority 100 2>/dev/null; do :; done
ip rule add iif eth0 to {self.dns_subnet} lookup main priority 90
ip rule add iif eth0 lookup 100 priority 100

wait $SB_PID
"""
        entrypoint.write_text(entrypoint_script, encoding="utf-8", newline="\n")
        try:
            os.chmod(entrypoint, 0o755)
        except OSError:
            pass

        self._stop_container(ROUTER_CONTAINER)
        cmd = [
            "docker", "run", "-d",
            "--name", ROUTER_CONTAINER,
            "--restart", "unless-stopped",
            "--cap-add=NET_ADMIN",
            "--device=/dev/net/tun",
            "--network", self.docker_net,
            "--ip", self.router_ip,
            "--sysctl", "net.ipv4.ip_forward=1",
            "--sysctl", "net.ipv4.conf.all.rp_filter=0",
            "--sysctl", "net.ipv4.conf.default.rp_filter=0",
            "--sysctl", "net.ipv4.conf.all.send_redirects=0",
            "-v", f"{cfg_path}:/etc/sing-box/config.json:ro",
            "-v", f"{entrypoint}:/entrypoint.sh:ro",
            "--entrypoint", "/bin/sh",
            SINGBOX_IMAGE,
            "/entrypoint.sh",
        ]
        rc, out, err = self.runner(cmd, 120)
        if rc != 0:
            raise RuntimeError(f"Не удалось запустить {ROUTER_CONTAINER}: {err or out}")

    def apply_routing(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self.lock:
            mode = str(payload.get("mode") or "direct").lower()
            if mode not in ("direct", "selective", "all"):
                raise ValueError(f"Неизвестный режим маршрутизации: {mode}")

            profile_name = str(payload.get("profile_name") or "")
            ovpn_enabled = bool(payload.get("ovpn_enabled", False))

            if mode == "direct":
                self._remove_awg_policy_routing()
                self._stop_container(ROUTER_CONTAINER)
                self._stop_container(OVPN_CONTAINER)
                state = {"mode": "direct", "profile_name": "", "ovpn_enabled": False, "probes": []}
                self._save_state(state)
                direct_ip = self._detect_public_ip()
                return {
                    "ok": True,
                    "mode": "direct",
                    "direct_ip": direct_ip,
                    "exit_ip": direct_ip,
                    "active_exits": [],
                    "message": "Прямой выход активирован",
                }

            singbox_config = payload.get("singbox_config")
            if not isinstance(singbox_config, dict):
                raise ValueError("Отсутствует singbox_config")

            probes = payload.get("probes") if isinstance(payload.get("probes"), list) else []

            if ovpn_enabled:
                raw_ovpn = str(payload.get("ovpn_raw") or "")
                if not raw_ovpn.strip():
                    raise ValueError("Включён OpenVPN, но не передан .ovpn конфиг")
                self._start_ovpn_container(
                    raw_ovpn,
                    user=str(payload.get("ovpn_user") or ""),
                    password=str(payload.get("ovpn_pass") or ""),
                )
            else:
                self._stop_container(OVPN_CONTAINER)

            self._start_router_container(singbox_config)
            time.sleep(2.0)
            if not self._container_running(ROUTER_CONTAINER):
                _, logs, _ = self.runner(["docker", "logs", "--tail", "30", ROUTER_CONTAINER], 10)
                self._remove_awg_policy_routing()
                raise RuntimeError(f"{ROUTER_CONTAINER} не запустился:\n{logs}")

            self._apply_awg_policy_routing()
            state = {
                "mode": mode,
                "profile_name": profile_name,
                "ovpn_enabled": ovpn_enabled,
                "singbox_config": singbox_config,
                "probes": probes,
            }
            self._save_state(state)
            direct_ip = self._detect_public_ip()
            active_exits = self._detect_active_exits(mode, direct_ip)
            exit_ip = next((e["ip"] for e in active_exits if e.get("ip")), "")
            return {
                "ok": True,
                "mode": mode,
                "profile_name": profile_name,
                "direct_ip": direct_ip,
                "exit_ip": exit_ip,
                "active_exits": active_exits,
                "message": "Маршрутизация применена",
            }

    def trigger_ddns(self) -> dict[str, Any]:
        ip = self._detect_public_ip()
        if not ip:
            raise RuntimeError("Не удалось определить внешний IP сервера")
        ddns_cfg = self.config.get("ddns") or {}
        res = update_ddns_stdlib(ddns_cfg, ip)
        if res.get("ok"):
            self.last_ddns_ip = ip
        return res

    def add_client(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self.lock:
            client_name = str(payload.get("client_name") or "client").strip()
            public_key = str(payload.get("public_key") or "").strip()
            if not public_key:
                raise ValueError("Не указан public_key клиента")

            conf_path, iface_name, wg0_conf = self._detect_awg_conf_and_iface()

            # Optional PresharedKey used by AmneziaWG / amnezia-awg2
            psk = ""
            rc_psk, out_psk, _ = self.runner(
                ["docker", "exec", self.awg_container, "cat", "/opt/amnezia/awg/wireguard_psk.key"],
                10,
            )
            if rc_psk == 0 and out_psk.strip():
                psk = out_psk.strip()

            # Pick next free IP
            net = ipaddress.ip_network(self.awg_subnet, strict=False)
            used: set[str] = set()
            for line in wg0_conf.splitlines():
                s = line.strip()
                if s.startswith("#") or "=" not in s:
                    continue
                k, v = s.split("=", 1)
                if k.strip().lower() in ("address", "allowedips"):
                    for part in v.split(","):
                        ip_part = part.strip().split("/", 1)[0].strip()
                        try:
                            addr = ipaddress.ip_address(ip_part)
                            if addr in net:
                                used.add(str(addr))
                        except ValueError:
                            pass
            hosts = list(net.hosts())
            client_ip = ""
            for h in hosts[1:]:
                if str(h) not in used:
                    client_ip = str(h)
                    break
            if not client_ip:
                raise RuntimeError(f"Нет свободных IP в подсети {self.awg_subnet}")

            # Append [Peer] block
            psk_line = f"PresharedKey = {psk}\n" if psk else ""
            peer_block = (
                f"\n# {client_name}\n[Peer]\n"
                f"PublicKey = {public_key}\n"
                f"{psk_line}"
                f"AllowedIPs = {client_ip}/32\n"
            )
            updated_conf = wg0_conf.rstrip() + "\n" + peer_block

            q_conf = shlex.quote(conf_path)
            q_iface = shlex.quote(iface_name)
            q_pub = shlex.quote(public_key)
            q_ip = shlex.quote(f"{client_ip}/32")
            write_cmd = (
                f"cat > {q_conf} && "
                "if command -v awg >/dev/null 2>&1; then "
                f"  awg syncconf {q_iface} <(awg-quick strip {q_conf}) 2>/dev/null || "
                f"  awg set {q_iface} peer {q_pub} allowed-ips {q_ip}; "
                "else "
                f"  wg syncconf {q_iface} <(wg-quick strip {q_conf}) 2>/dev/null || "
                f"  wg set {q_iface} peer {q_pub} allowed-ips {q_ip}; "
                "fi"
            )
            proc = subprocess.run(
                ["docker", "exec", "-i", self.awg_container, "bash", "-c", write_cmd],
                input=updated_conf,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=20,
                check=False,
            )
            if proc.returncode != 0:
                raise RuntimeError(f"Ошибка добавления клиента в {self.awg_container}: {proc.stderr or proc.stdout}")

            # Update clientsTable so both AmneziaVPN and panel show the client name
            try:
                entries = self._read_clients_table()
                entries = [e for e in entries if str(e.get("clientId") or "").strip() != public_key]
                entries.append({
                    "clientId": public_key,
                    "userData": {
                        "clientName": client_name,
                        "creationDate": datetime.now(timezone.utc).strftime("%a %b %d %H:%M:%S %Y"),
                        "allowed_ips": f"{client_ip}/32",
                    },
                })
                self._write_clients_table(entries)
            except Exception:
                pass

            # Detect ListenPort
            awg_port = 51820
            for line in wg0_conf.splitlines():
                m = re.match(r"^\s*ListenPort\s*=\s*(\d+)", line, flags=re.IGNORECASE)
                if m:
                    awg_port = int(m.group(1))
                    break

            return {
                "ok": True,
                "client_name": client_name,
                "client_ip": client_ip,
                "awg_port": awg_port,
                "interface": iface_name,
                "preshared_key": psk,
                "server_wg0_conf": updated_conf,
            }

    def rename_client(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self.lock:
            public_key = str(payload.get("public_key") or "").strip()
            client_name = str(payload.get("client_name") or "").strip()
            if not public_key or not client_name:
                raise ValueError("Нужны public_key и новое имя client_name")

            entries = self._read_clients_table()
            found = False
            for entry in entries:
                if isinstance(entry, dict) and str(entry.get("clientId") or "").strip() == public_key:
                    ud = entry.setdefault("userData", {})
                    if isinstance(ud, dict):
                        ud["clientName"] = client_name
                    found = True
                    break
            if not found:
                entries.append({
                    "clientId": public_key,
                    "userData": {
                        "clientName": client_name,
                        "creationDate": datetime.now(timezone.utc).strftime("%a %b %d %H:%M:%S %Y"),
                    },
                })
            self._write_clients_table(entries)
            return {"ok": True, "public_key": public_key, "client_name": client_name}

    @staticmethod
    def _strip_peer_from_conf(conf_text: str, public_key: str) -> str:
        """Remove the [Peer] block matching public_key (and its preceding # comment) from conf_text."""
        lines = conf_text.splitlines(keepends=True)
        # Split into sections: (kind, lines)
        sections: list[tuple[str, list[str]]] = []
        current: list[str] = []
        kind = "header"
        for line in lines:
            stripped = line.strip()
            if stripped.startswith("[") and stripped.endswith("]"):
                # Carry trailing comment lines attached to the upcoming [Peer] block
                trailing_comments: list[str] = []
                while current and (current[-1].strip().startswith("#") or current[-1].strip() == ""):
                    trailing_comments.insert(0, current.pop())
                if current:
                    sections.append((kind, current))
                kind = stripped.lower()
                current = trailing_comments + [line]
            else:
                current.append(line)
        if current:
            sections.append((kind, current))

        kept: list[str] = []
        for sec_kind, sec_lines in sections:
            if sec_kind == "[peer]":
                block_text = "".join(sec_lines)
                m = re.search(r"^\s*PublicKey\s*=\s*(\S+)", block_text, flags=re.IGNORECASE | re.MULTILINE)
                if m and m.group(1).strip() == public_key:
                    continue
            kept.extend(sec_lines)
        return "".join(kept)

    def remove_client(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self.lock:
            public_key = str(payload.get("public_key") or "").strip()
            if not public_key:
                raise ValueError("Не указан public_key клиента")

            conf_path, iface_name, wg0_conf = self._detect_awg_conf_and_iface()
            updated_conf = self._strip_peer_from_conf(wg0_conf, public_key)

            q_conf = shlex.quote(conf_path)
            q_iface = shlex.quote(iface_name)
            q_pub = shlex.quote(public_key)
            rm_cmd = (
                f"cat > {q_conf} && "
                "if command -v awg >/dev/null 2>&1; then "
                f"  awg set {q_iface} peer {q_pub} remove || true; "
                "else "
                f"  wg set {q_iface} peer {q_pub} remove || true; "
                "fi"
            )
            proc = subprocess.run(
                ["docker", "exec", "-i", self.awg_container, "bash", "-c", rm_cmd],
                input=updated_conf,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=20,
                check=False,
            )
            if proc.returncode != 0:
                raise RuntimeError(f"Ошибка удаления клиента: {proc.stderr or proc.stdout}")

            try:
                entries = self._read_clients_table()
                entries = [e for e in entries if str(e.get("clientId") or "").strip() != public_key]
                self._write_clients_table(entries)
            except Exception:
                pass

            return {"ok": True, "removed": public_key, "interface": iface_name}

    def watchdog_tick(self) -> None:
        """Fail-open watchdog: keeps VPN alive if router crashes, reapplies rule after AWG restart."""
        try:
            with self.lock:
                mode = str(self.routing_state.get("mode") or "direct")
                awg_up = self._container_running(self.awg_container)
                if awg_up and mode != "direct":
                    router_up = self._container_running(ROUTER_CONTAINER)
                    rule_active = self._is_policy_rule_active()
                    if not router_up and rule_active:
                        # Fail-open: never leave clients blackholed
                        self._remove_awg_policy_routing()
                    elif router_up and not rule_active:
                        self._apply_awg_policy_routing()
        except Exception:
            pass

        # DDNS check every 120s
        now = time.monotonic()
        if now - self.last_ddns_check >= 120:
            self.last_ddns_check = now
            ddns_cfg = self.config.get("ddns") or {}
            if str(ddns_cfg.get("provider") or "none").lower() != "none":
                try:
                    ip = self._detect_public_ip()
                    if ip and ip != self.last_ddns_ip:
                        res = update_ddns_stdlib(ddns_cfg, ip)
                        if res.get("ok"):
                            self.last_ddns_ip = ip
                except Exception:
                    pass


def make_handler(controller: AgentController):
    class AgentHTTPHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _check_auth(self) -> bool:
            expected = controller.token
            if not expected:
                return False
            auth = self.headers.get("Authorization", "")
            return auth == f"Bearer {expected}"

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length") or "0")
            if length <= 0:
                return {}
            body = self.rfile.read(length).decode("utf-8")
            return json.loads(body) if body.strip() else {}

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/health":
                self._send_json(200, {"ok": True, "version": AGENT_VERSION})
                return
            if not self._check_auth():
                self._send_json(401, {"ok": False, "error": "Unauthorized"})
                return
            if path == "/status":
                try:
                    self._send_json(200, controller.get_status())
                except Exception as e:
                    self._send_json(500, {"ok": False, "error": str(e)})
                return
            if path == "/clients":
                try:
                    self._send_json(200, controller.list_clients())
                except Exception as e:
                    self._send_json(500, {"ok": False, "error": str(e)})
                return
            self._send_json(404, {"ok": False, "error": "Not found"})

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if not self._check_auth():
                self._send_json(401, {"ok": False, "error": "Unauthorized"})
                return
            try:
                payload = self._read_json()
                if path == "/routing/apply":
                    self._send_json(200, controller.apply_routing(payload))
                elif path == "/ddns/update":
                    self._send_json(200, controller.trigger_ddns())
                elif path == "/clients/add":
                    self._send_json(200, controller.add_client(payload))
                elif path == "/clients/rename":
                    self._send_json(200, controller.rename_client(payload))
                elif path == "/clients/remove":
                    self._send_json(200, controller.remove_client(payload))
                else:
                    self._send_json(404, {"ok": False, "error": "Not found"})
            except Exception as e:
                self._send_json(500, {"ok": False, "error": str(e)})

    return AgentHTTPHandler


def _watchdog_loop(controller: AgentController, stop_event: threading.Event) -> None:
    while not stop_event.wait(30):
        controller.watchdog_tick()


def main() -> int:
    cfg_path = DEFAULT_BASE_DIR / "agent_config.json"
    if len(sys.argv) > 1:
        cfg_path = Path(sys.argv[1])
    with cfg_path.open("r", encoding="utf-8") as f:
        config = json.load(f)

    bind_host = str(config.get("bind_host") or "172.29.172.1")
    port = int(config.get("port") or 8788)
    controller = AgentController(config=config, base_dir=cfg_path.parent)
    handler = make_handler(controller)
    server = ThreadingHTTPServer((bind_host, port), handler)

    stop_event = threading.Event()
    t = threading.Thread(target=_watchdog_loop, args=(controller, stop_event), daemon=True)
    t.start()

    print(f"acp-agent {AGENT_VERSION} listening on {bind_host}:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop_event.set()
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
