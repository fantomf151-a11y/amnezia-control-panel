"""1-click free Cloudflare WARP WireGuard profile generator."""

from __future__ import annotations

import base64
import json
import secrets
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from core.config_parsers import parse_wireguard_conf

WARP_REG_URL = "https://api.cloudflareclient.com/v0a2158/reg"


def _generate_x25519_keypair() -> tuple[str, str]:
    priv = X25519PrivateKey.generate()
    pub = priv.public_key()
    priv_b64 = base64.b64encode(
        priv.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
    ).decode("ascii")
    pub_b64 = base64.b64encode(
        pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    ).decode("ascii")
    return priv_b64, pub_b64


def _decode_reserved(client_id_b64: str) -> list[int]:
    if not client_id_b64:
        return [0, 0, 0]
    padded = client_id_b64 + "=" * ((-len(client_id_b64)) % 4)
    raw = base64.b64decode(padded)
    if len(raw) >= 3:
        return [raw[0], raw[1], raw[2]]
    return [0, 0, 0]


def generate_warp_profile(name: str = "Cloudflare WARP", timeout: int = 20) -> dict[str, Any]:
    """Register a fresh free Cloudflare WARP device and return a profile dict."""
    priv_key, pub_key = _generate_x25519_keypair()
    tos = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    install_id = secrets.token_urlsafe(16)
    payload = {
        "key": pub_key,
        "install_id": install_id,
        "fcm_token": f"{install_id}:APA91b{secrets.token_urlsafe(64)}",
        "tos": tos,
        "model": "PC",
        "serial_number": secrets.token_hex(8),
        "locale": "en_US",
    }
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        WARP_REG_URL,
        data=data,
        method="POST",
        headers={
            "Content-Type": "application/json; charset=UTF-8",
            "User-Agent": "okhttp/3.12.1",
            "CF-Client-Version": "a-6.11-2223",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            reg = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"Ошибка регистрации WARP (HTTP {e.code}): {body[:300]}") from e
    except Exception as e:
        raise RuntimeError(f"Не удалось подключиться к Cloudflare WARP API: {e}") from e

    cfg = reg.get("config") or {}
    iface = cfg.get("interface") or {}
    addrs = iface.get("addresses") or {}
    v4 = addrs.get("v4", "172.16.0.2")
    v6 = addrs.get("v6", "")
    peers = cfg.get("peers") or [{}]
    peer = peers[0] if peers else {}
    peer_pub = peer.get("public_key", "")
    endpoint_obj = peer.get("endpoint") or {}
    host = endpoint_obj.get("host", "engage.cloudflareclient.com:2408")
    if ":" not in host:
        host = f"{host}:2408"
    if not peer_pub:
        raise RuntimeError("Ответ Cloudflare WARP не содержит peer public_key")

    client_id = cfg.get("client_id", "")
    reserved = _decode_reserved(client_id)
    address_line = f"{v4}/32" + (f", {v6}/128" if v6 else "")

    raw_conf = (
        "[Interface]\n"
        f"PrivateKey = {priv_key}\n"
        f"Address = {address_line}\n"
        "DNS = 1.1.1.1, 1.0.0.1\n"
        "MTU = 1280\n"
        f"# Reserved = {reserved[0]},{reserved[1]},{reserved[2]}\n"
        "\n"
        "[Peer]\n"
        f"PublicKey = {peer_pub}\n"
        "AllowedIPs = 0.0.0.0/0, ::/0\n"
        f"Endpoint = {host}\n"
    )
    outbound = parse_wireguard_conf(raw_conf)
    return {
        "name": name,
        "type": "warp",
        "raw_config": raw_conf,
        "endpoint_preview": host,
        "parsed_outbound": outbound,
    }
