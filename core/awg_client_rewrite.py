"""Line-based AmneziaWG .conf / vpn:// / JSON patcher and client config generator.

Preserves ALL AmneziaWG 2.0 / 3.1 obfuscation parameters verbatim
(Jc, Jmin, Jmax, S1-S4, H1-H4, I1-I5, HeaderProtectionKey, ContentPaddingAddition, etc.).
"""

from __future__ import annotations

import base64
import json
import re
import struct
import zlib
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

# Keys that are either server-only or explicitly emitted in client [Interface]
_SKIP_SERVER_INTERFACE_KEYS = {
    "privatekey",
    "address",
    "listenport",
    "dns",
    "mtu",
    "table",
    "preup",
    "postup",
    "predown",
    "postdown",
    "saveconfig",
}


def generate_wg_keypair() -> tuple[str, str]:
    """Generate a WireGuard/AmneziaWG X25519 base64 (private_key, public_key) pair."""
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


def derive_wg_public_key(private_key_b64: str) -> str:
    """Derive base64 WireGuard public key from a base64 private key."""
    raw = base64.b64decode(private_key_b64.strip())
    priv = X25519PrivateKey.from_private_bytes(raw)
    pub = priv.public_key()
    return base64.b64encode(
        pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    ).decode("ascii")


def patch_awg_conf_endpoint(conf_text: str, new_host: str, new_port: int | None = None) -> str:
    """Replace only the Endpoint host (and optionally port) while preserving every other line verbatim."""
    host = new_host.strip()
    if not host:
        raise ValueError("Не указан новый домен или IP")
    if ":" in host and not host.startswith("["):
        formatted_host = f"[{host}]"
    else:
        formatted_host = host

    lines = conf_text.splitlines(keepends=True)
    out: list[str] = []
    replaced = False

    for line in lines:
        m = re.match(r"^(\s*Endpoint\s*=\s*)([^\r\n]+?)(\r?\n?)$", line, flags=re.IGNORECASE)
        if m and not line.lstrip().startswith(("#", ";")):
            prefix, old_ep, eol = m.group(1), m.group(2).strip(), m.group(3)
            port: int | None = new_port
            if port is None:
                if old_ep.startswith("["):
                    pm = re.match(r"^\[[^\]]+\]:(\d+)$", old_ep)
                    port = int(pm.group(1)) if pm else None
                elif ":" in old_ep:
                    _, p_str = old_ep.rsplit(":", 1)
                    port = int(p_str.strip()) if p_str.strip().isdigit() else None
            if port is None:
                raise ValueError(f"Не удалось определить порт в Endpoint: {old_ep}")
            out.append(f"{prefix}{formatted_host}:{port}{eol}")
            replaced = True
        else:
            out.append(line)

    if not replaced:
        raise ValueError("В конфиге не найдена строка Endpoint = ... (если это ключ vpn://..., скопируйте его целиком)")
    return "".join(out)


def _patch_amnezia_json_obj(obj: dict[str, Any], new_host: str, new_port: int | None = None) -> bool:
    """Mutate an AmneziaVPN JSON config object in place. Returns True if any host/endpoint was updated."""
    changed = False
    if "hostName" in obj and isinstance(obj["hostName"], str):
        obj["hostName"] = new_host
        changed = True

    containers = obj.get("containers")
    if isinstance(containers, list):
        for cont in containers:
            if not isinstance(cont, dict):
                continue
            for val in cont.values():
                if not isinstance(val, dict):
                    continue
                if new_port is not None and "port" in val:
                    val["port"] = str(new_port)
                last_cfg_raw = val.get("last_config")
                if isinstance(last_cfg_raw, str) and last_cfg_raw.strip():
                    try:
                        last_cfg = json.loads(last_cfg_raw)
                    except json.JSONDecodeError:
                        # Sometimes last_config itself can be plain .conf text
                        if re.search(r"^\s*Endpoint\s*=", last_cfg_raw, flags=re.IGNORECASE | re.MULTILINE):
                            val["last_config"] = patch_awg_conf_endpoint(last_cfg_raw, new_host, new_port=new_port)
                            changed = True
                        continue
                    if isinstance(last_cfg, dict):
                        lc_changed = False
                        if "hostName" in last_cfg and isinstance(last_cfg["hostName"], str):
                            last_cfg["hostName"] = new_host
                            lc_changed = True
                        if new_port is not None and "port" in last_cfg:
                            last_cfg["port"] = str(new_port)
                        inner_cfg = last_cfg.get("config")
                        if isinstance(inner_cfg, str) and re.search(
                            r"^\s*Endpoint\s*=", inner_cfg, flags=re.IGNORECASE | re.MULTILINE
                        ):
                            last_cfg["config"] = patch_awg_conf_endpoint(inner_cfg, new_host, new_port=new_port)
                            lc_changed = True
                        if lc_changed:
                            val["last_config"] = json.dumps(last_cfg, ensure_ascii=False, indent=2)
                            changed = True
    return changed


def patch_vpn_uri(uri: str, new_host: str, new_port: int | None = None) -> str:
    """Decode an AmneziaVPN vpn:// URI (Qt qCompress + base64url), replace host/Endpoint, re-encode."""
    host = new_host.strip()
    if not host:
        raise ValueError("Не указан новый домен или IP")
    text = uri.strip()
    if not text.startswith("vpn://"):
        raise ValueError("Ожидается ссылка, начинающаяся с vpn://")
    b64_part = text[6:].strip()
    padded = b64_part + "=" * ((-len(b64_part)) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded)
    except Exception as e:
        raise ValueError(f"Не удалось декодировать base64 в vpn://: {e}") from e
    if len(raw) < 5:
        raise ValueError("Слишком короткий ключ vpn://")

    # Qt qCompress format: 4-byte big-endian uncompressed length + zlib payload
    _expected_len = struct.unpack(">I", raw[:4])[0]
    try:
        decompressed = zlib.decompress(raw[4:])
    except zlib.error as e:
        raise ValueError(f"Не удалось распаковать ключ vpn:// (zlib): {e}") from e

    try:
        obj = json.loads(decompressed.decode("utf-8"))
    except Exception as e:
        raise ValueError(f"Не удалось разобрать JSON внутри vpn://: {e}") from e
    if not isinstance(obj, dict):
        raise ValueError("Внутри vpn:// ожидается JSON-объект")

    if not _patch_amnezia_json_obj(obj, host, new_port=new_port):
        raise ValueError("В ключе vpn:// не найдены поля hostName или Endpoint для замены")

    encoded_json = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    compressed = zlib.compress(encoded_json, level=8)
    packed = struct.pack(">I", len(encoded_json)) + compressed
    new_b64 = base64.urlsafe_b64encode(packed).decode("ascii").rstrip("=")
    return f"vpn://{new_b64}"


def patch_amnezia_config(raw_text: str, new_host: str, new_port: int | None = None) -> tuple[str, str]:
    """Auto-detect vpn://, Amnezia JSON, or WireGuard/AmneziaWG .conf and replace host/IP.

    Returns (patched_text, format_id) where format_id is 'vpn_uri', 'json', or 'conf'.
    """
    host = new_host.strip()
    if not host:
        raise ValueError("Не указан новый домен или IP")
    text = raw_text.strip()
    if not text:
        raise ValueError("Вставьте ключ vpn://..., JSON или файл .conf")

    if text.startswith("vpn://"):
        return patch_vpn_uri(text, host, new_port=new_port), "vpn_uri"

    if text.startswith("{"):
        try:
            obj = json.loads(text)
        except json.JSONDecodeError as e:
            raise ValueError(f"Некорректный JSON конфиг: {e}") from e
        if not isinstance(obj, dict):
            raise ValueError("В JSON ожидается объект конфигурации Amnezia")
        if not _patch_amnezia_json_obj(obj, host, new_port=new_port):
            raise ValueError("В JSON не найдены поля hostName или Endpoint для замены")
        return json.dumps(obj, ensure_ascii=False, indent=2), "json"

    return patch_awg_conf_endpoint(text, host, new_port=new_port), "conf"


def _extract_interface_items(wg0_conf: str) -> list[tuple[str, str]]:
    in_interface = False
    items: list[tuple[str, str]] = []
    for raw_line in wg0_conf.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        sec = re.match(r"^\[([^\]]+)\]$", line)
        if sec:
            in_interface = sec.group(1).strip().lower() == "interface"
            continue
        if in_interface and "=" in line:
            k, v = line.split("=", 1)
            items.append((k.strip(), v.strip()))
    return items


def build_client_conf_from_server(
    server_wg0_conf: str,
    client_private_key: str,
    client_ip: str,
    endpoint_host: str,
    endpoint_port: int,
    dns_ip: str = "172.29.172.254",
    preshared_key: str = "",
    allowed_ips: str = "0.0.0.0/0, ::/0",
    mtu: int | None = None,
    keepalive: int = 25,
) -> str:
    """Build a ready-to-import AmneziaWG 2.0/3.1 client .conf using server awg0.conf/wg0.conf parameters."""
    items = _extract_interface_items(server_wg0_conf)
    server_priv = ""
    obfuscation_lines: list[str] = []
    server_listen_port: int | None = None
    seen_keys: set[str] = set()

    for k, v in items:
        kl = k.lower()
        if kl == "privatekey":
            server_priv = v
        elif kl == "listenport" and v.isdigit():
            server_listen_port = int(v)
        elif kl not in _SKIP_SERVER_INTERFACE_KEYS and kl not in seen_keys:
            seen_keys.add(kl)
            obfuscation_lines.append(f"{k} = {v}")

    if not server_priv:
        raise ValueError("В серверном awg0.conf/wg0.conf не найден PrivateKey")
    server_pub = derive_wg_public_key(server_priv)
    port = int(endpoint_port or server_listen_port or 51820)
    host = endpoint_host.strip()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    addr = client_ip.strip()
    if "/" not in addr:
        addr = f"{addr}/32"

    lines: list[str] = [
        "[Interface]",
        f"Address = {addr}",
        f"DNS = {dns_ip}",
        f"PrivateKey = {client_private_key.strip()}",
    ]
    if mtu:
        lines.append(f"MTU = {mtu}")
    lines.extend(obfuscation_lines)
    lines.extend([
        "",
        "[Peer]",
        f"PublicKey = {server_pub}",
    ])
    if preshared_key.strip():
        lines.append(f"PresharedKey = {preshared_key.strip()}")
    lines.extend([
        f"AllowedIPs = {allowed_ips}",
        f"Endpoint = {host}:{port}",
        f"PersistentKeepalive = {keepalive}",
        "",
    ])
    return "\n".join(lines)


def build_amnezia_vpn_uri(
    server_wg0_conf: str,
    client_private_key: str,
    client_public_key: str,
    client_ip: str,
    endpoint_host: str,
    endpoint_port: int,
    container_name: str = "amnezia-awg2",
    description: str = "AmneziaVPN",
    dns1: str = "172.29.172.254",
    dns2: str = "1.1.1.1",
    preshared_key: str = "",
    awg_subnet: str = "10.8.1.0/24",
    mtu: int = 1280,
) -> tuple[str, str]:
    """Build native AmneziaVPN vpn:// URI (Qt qCompress + base64url) and standalone .conf.

    Preserves ALL AmneziaWG 2.0 / 3.1 parameters (HeaderProtectionKey, ContentPaddingAddition, etc.)
    in both outer 'awg' dict and inner 'last_config' JSON dict.
    """
    import ipaddress

    items = _extract_interface_items(server_wg0_conf)
    server_priv = ""
    server_listen_port: int | None = None
    obf_params: dict[str, str] = {}
    for k, v in items:
        kl = k.lower()
        if kl == "privatekey":
            server_priv = v
        elif kl == "listenport" and v.isdigit():
            server_listen_port = int(v)
        elif kl not in _SKIP_SERVER_INTERFACE_KEYS and k not in obf_params:
            obf_params[k] = v

    if not server_priv:
        raise ValueError("В серверном awg0.conf/wg0.conf не найден PrivateKey")
    server_pub = derive_wg_public_key(server_priv)
    port = int(endpoint_port or server_listen_port or 51820)
    host = endpoint_host.strip()
    is_awg2 = "awg2" in (container_name or "").lower()

    try:
        net = ipaddress.ip_network(awg_subnet, strict=False)
        subnet_ip = str(net.network_address)
    except ValueError:
        subnet_ip = "10.8.1.0"

    standalone_conf = build_client_conf_from_server(
        server_wg0_conf=server_wg0_conf,
        client_private_key=client_private_key,
        client_ip=client_ip,
        endpoint_host=host,
        endpoint_port=port,
        dns_ip=dns1,
        preshared_key=preshared_key,
        allowed_ips="0.0.0.0/0, ::/0",
        mtu=mtu,
        keepalive=25,
    )
    inner_conf = build_client_conf_from_server(
        server_wg0_conf=server_wg0_conf,
        client_private_key=client_private_key,
        client_ip=client_ip,
        endpoint_host=host,
        endpoint_port=port,
        dns_ip="$PRIMARY_DNS, $SECONDARY_DNS",
        preshared_key=preshared_key,
        allowed_ips="0.0.0.0/0, ::/0",
        mtu=mtu,
        keepalive=25,
    )

    if "HeaderProtectionKey" in obf_params:
        proto_ver = "3.1"
    elif "S3" in obf_params or "S4" in obf_params or is_awg2:
        proto_ver = "2"
    elif any(k in obf_params for k in ("I1", "I2", "I3", "I4", "I5")):
        proto_ver = "1.5"
    else:
        proto_ver = "1"

    inner_last_config: dict[str, Any] = dict(obf_params)
    inner_last_config.update({
        "allowed_ips": ["0.0.0.0/0", "::/0"],
        "clientId": client_public_key,
        "client_ip": client_ip,
        "client_priv_key": client_private_key,
        "client_pub_key": client_public_key,
        "config": inner_conf,
        "hostName": host,
        "mtu": str(mtu),
        "persistent_keep_alive": "25",
        "port": port,
        "psk_key": preshared_key,
        "server_pub_key": server_pub,
        "protocol_version": proto_ver,
    })

    awg_block: dict[str, Any] = dict(obf_params)
    awg_block.update({
        "isThirdPartyConfig": False,
        "last_config": json.dumps(inner_last_config, ensure_ascii=False, separators=(",", ":")),
        "port": str(port),
        "protocol_version": proto_ver,
        "subnet_address": subnet_ip,
        "transport_proto": "udp",
    })

    payload: dict[str, Any] = {
        "containers": [
            {
                "awg": awg_block,
                "container": container_name or "amnezia-awg2",
            }
        ],
        "defaultContainer": container_name or "amnezia-awg2",
        "description": description or "AmneziaVPN",
        "dns1": dns1,
        "dns2": dns2,
        "hostName": host,
    }

    raw_json = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    compressed = zlib.compress(raw_json, level=8)
    packed = struct.pack(">I", len(raw_json)) + compressed
    b64 = base64.urlsafe_b64encode(packed).decode("ascii").rstrip("=")
    return f"vpn://{b64}", standalone_conf


def pick_next_client_ip(server_wg0_conf: str, subnet_cidr: str = "10.8.1.0/24") -> str:
    """Find next free IPv4 address in the AWG subnet not used by server or peers."""
    import ipaddress

    net = ipaddress.ip_network(subnet_cidr, strict=False)
    used: set[str] = set()
    for raw_line in server_wg0_conf.splitlines():
        line = raw_line.strip()
        if line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        kl = k.strip().lower()
        if kl in ("address", "allowedips"):
            for part in v.split(","):
                ip_part = part.strip().split("/", 1)[0].strip()
                try:
                    addr = ipaddress.ip_address(ip_part)
                    if addr in net:
                        used.add(str(addr))
                except ValueError:
                    pass
    for host in net.hosts():
        s = str(host)
        if s.endswith(".1") and not used:
            continue
        if s not in used and s != str(next(net.hosts())):
            return s
    raise RuntimeError(f"В подсети {subnet_cidr} не осталось свободных IP-адресов")
