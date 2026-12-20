"""Parsers for upstream VPN configs/URIs and sing-box v1.10.7 config builder."""

from __future__ import annotations

import base64
import ipaddress
import re
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from core.storage import normalize_domain_list

OVPN_PROXY_HOST = "172.29.172.251"
OVPN_PROXY_PORT = 8888


def _split_host_port(endpoint: str) -> tuple[str, int]:
    ep = endpoint.strip()
    if ep.startswith("["):
        m = re.match(r"^\[([^\]]+)\]:(\d+)$", ep)
        if not m:
            raise ValueError(f"Некорректный Endpoint: {endpoint}")
        return m.group(1), int(m.group(2))
    if ":" not in ep:
        raise ValueError(f"В Endpoint отсутствует порт: {endpoint}")
    host, port_str = ep.rsplit(":", 1)
    return host.strip(), int(port_str.strip())


def _normalize_cidr(addr: str) -> str:
    addr = addr.strip()
    if "/" in addr:
        return addr
    try:
        ip = ipaddress.ip_address(addr)
        return f"{addr}/32" if ip.version == 4 else f"{addr}/128"
    except ValueError:
        return f"{addr}/32"


def parse_wireguard_conf(raw: str) -> dict[str, Any]:
    """Line-based parser for WireGuard / WARP .conf into sing-box v1.10.7 outbound."""
    section = ""
    iface: dict[str, str] = {}
    peer: dict[str, str] = {}
    reserved: list[int] | None = None

    for raw_line in raw.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("#") or line.startswith(";"):
            # Support "# Reserved = 1,2,3" comment for WARP round-trip
            m_res = re.match(r"^[#;]\s*Reserved\s*=\s*([0-9,\s]+)$", line, flags=re.IGNORECASE)
            if m_res:
                vals = [int(x.strip()) for x in m_res.group(1).split(",") if x.strip()]
                if len(vals) == 3:
                    reserved = vals
            continue
        sec_match = re.match(r"^\[([^\]]+)\]$", line)
        if sec_match:
            section = sec_match.group(1).strip().lower()
            continue
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if section == "interface":
            iface[key.lower()] = val
        elif section == "peer":
            # Keep first peer
            peer.setdefault(key.lower(), val)

    private_key = iface.get("privatekey", "")
    address_raw = iface.get("address", "")
    peer_pub = peer.get("publickey", "")
    endpoint = peer.get("endpoint", "")
    if not private_key:
        raise ValueError("В WireGuard конфиге отсутствует PrivateKey")
    if not address_raw:
        raise ValueError("В WireGuard конфиге отсутствует Address")
    if not peer_pub:
        raise ValueError("В WireGuard конфиге отсутствует Peer PublicKey")
    if not endpoint:
        raise ValueError("В WireGuard конфиге отсутствует Endpoint")

    server, server_port = _split_host_port(endpoint)
    local_addresses = [_normalize_cidr(a) for a in address_raw.split(",") if a.strip()]

    outbound: dict[str, Any] = {
        "type": "wireguard",
        "tag": "proxy",
        "server": server,
        "server_port": server_port,
        "local_address": local_addresses,
        "private_key": private_key,
        "peer_public_key": peer_pub,
    }
    if peer.get("presharedkey"):
        outbound["pre_shared_key"] = peer["presharedkey"]
    if reserved is None and iface.get("reserved"):
        vals = [int(x.strip()) for x in iface["reserved"].split(",") if x.strip()]
        if len(vals) == 3:
            reserved = vals
    if reserved:
        outbound["reserved"] = reserved
    if iface.get("mtu"):
        try:
            outbound["mtu"] = int(iface["mtu"])
        except ValueError:
            pass
    return outbound


def _parse_transport(params: dict[str, list[str]]) -> dict[str, Any] | None:
    net_type = (params.get("type", ["tcp"])[0] or "tcp").lower()
    if net_type == "ws":
        ws: dict[str, Any] = {"type": "ws"}
        path = params.get("path", [""])[0]
        host = params.get("host", [""])[0]
        if path:
            ws["path"] = path
        if host:
            ws["headers"] = {"Host": host}
        return ws
    if net_type == "grpc":
        grpc: dict[str, Any] = {"type": "grpc"}
        service = params.get("serviceName", params.get("servicename", [""]))[0]
        if service:
            grpc["service_name"] = service
        return grpc
    if net_type in ("httpupgrade",):
        hu: dict[str, Any] = {"type": "httpupgrade"}
        path = params.get("path", [""])[0]
        host = params.get("host", [""])[0]
        if path:
            hu["path"] = path
        if host:
            hu["host"] = host
        return hu
    return None


def _parse_tls(params: dict[str, list[str]], default_sni: str = "") -> dict[str, Any] | None:
    security = (params.get("security", ["none"])[0] or "none").lower()
    if security not in ("tls", "reality"):
        return None
    sni = params.get("sni", [default_sni])[0] or default_sni
    tls: dict[str, Any] = {"enabled": True}
    if sni:
        tls["server_name"] = sni
    if params.get("allowInsecure", ["0"])[0] in ("1", "true"):
        tls["insecure"] = True
    alpn = params.get("alpn", [""])[0]
    if alpn:
        tls["alpn"] = [a.strip() for a in alpn.split(",") if a.strip()]
    fp = params.get("fp", [""])[0]
    if fp:
        tls["utls"] = {"enabled": True, "fingerprint": fp}
    if security == "reality":
        pbk = params.get("pbk", [""])[0]
        sid = params.get("sid", [""])[0]
        if not pbk:
            raise ValueError("Для VLESS Reality не указан параметр pbk")
        tls["reality"] = {
            "enabled": True,
            "public_key": pbk,
            "short_id": sid,
        }
        if "utls" not in tls:
            tls["utls"] = {"enabled": True, "fingerprint": "chrome"}
    return tls


def parse_vless_uri(uri: str) -> dict[str, Any]:
    parsed = urlparse(uri.strip())
    if parsed.scheme.lower() != "vless":
        raise ValueError("Ожидается ссылка vless://")
    uuid_val = unquote(parsed.username or "")
    host = parsed.hostname or ""
    port = parsed.port or 443
    if not uuid_val or not host:
        raise ValueError("Некорректная ссылка vless:// (нет UUID или хоста)")
    params = parse_qs(parsed.query, keep_blank_values=True)
    outbound: dict[str, Any] = {
        "type": "vless",
        "tag": "proxy",
        "server": host,
        "server_port": port,
        "uuid": uuid_val,
    }
    flow = params.get("flow", [""])[0]
    if flow:
        outbound["flow"] = flow
    tls = _parse_tls(params, default_sni=host)
    if tls:
        outbound["tls"] = tls
    transport = _parse_transport(params)
    if transport:
        outbound["transport"] = transport
    return outbound


def _b64decode_padded(data: str) -> bytes:
    s = data.strip()
    pad = (-len(s)) % 4
    s += "=" * pad
    try:
        return base64.urlsafe_b64decode(s)
    except Exception:
        return base64.b64decode(s)


def parse_shadowsocks_uri(uri: str) -> dict[str, Any]:
    raw = uri.strip()
    if not raw.lower().startswith("ss://"):
        raise ValueError("Ожидается ссылка ss://")
    body = raw[5:].split("#", 1)[0].split("?", 1)[0]
    if "@" in body:
        # SIP002: base64(method:password)@host:port or plain method:password@host:port
        userinfo, hostport = body.rsplit("@", 1)
        userinfo = unquote(userinfo)
        if ":" in userinfo:
            method, password = userinfo.split(":", 1)
        else:
            decoded = _b64decode_padded(userinfo).decode("utf-8")
            method, password = decoded.split(":", 1)
        host, port = _split_host_port(hostport)
    else:
        # Legacy: base64(method:password@host:port)
        decoded = _b64decode_padded(body).decode("utf-8")
        if "@" not in decoded:
            raise ValueError("Некорректная ссылка ss://")
        userinfo, hostport = decoded.rsplit("@", 1)
        method, password = userinfo.split(":", 1)
        host, port = _split_host_port(hostport)

    return {
        "type": "shadowsocks",
        "tag": "proxy",
        "server": host,
        "server_port": port,
        "method": method.strip(),
        "password": password,
    }


def parse_trojan_uri(uri: str) -> dict[str, Any]:
    parsed = urlparse(uri.strip())
    if parsed.scheme.lower() != "trojan":
        raise ValueError("Ожидается ссылка trojan://")
    password = unquote(parsed.username or "")
    host = parsed.hostname or ""
    port = parsed.port or 443
    if not password or not host:
        raise ValueError("Некорректная ссылка trojan:// (нет пароля или хоста)")
    params = parse_qs(parsed.query, keep_blank_values=True)
    # Trojan normally requires TLS unless explicitly disabled
    if "security" not in params:
        params["security"] = ["tls"]
    outbound: dict[str, Any] = {
        "type": "trojan",
        "tag": "proxy",
        "server": host,
        "server_port": port,
        "password": password,
    }
    tls = _parse_tls(params, default_sni=host)
    if tls:
        outbound["tls"] = tls
    transport = _parse_transport(params)
    if transport:
        outbound["transport"] = transport
    return outbound


def parse_proxy_uri(uri: str) -> dict[str, Any]:
    parsed = urlparse(uri.strip())
    scheme = parsed.scheme.lower()
    if scheme in ("socks5", "socks5h", "socks"):
        p_type = "socks"
        default_port = 1080
    elif scheme in ("http", "https"):
        p_type = "http"
        default_port = 443 if scheme == "https" else 8080
    else:
        raise ValueError(f"Неподдерживаемая схема прокси: {scheme}")

    host = parsed.hostname or ""
    port = parsed.port or default_port
    if not host:
        raise ValueError(f"В ссылке {scheme}:// отсутствует хост")

    outbound: dict[str, Any] = {
        "type": p_type,
        "tag": "proxy",
        "server": host,
        "server_port": port,
    }
    if parsed.username:
        outbound["username"] = unquote(parsed.username)
    if parsed.password:
        outbound["password"] = unquote(parsed.password)
    if scheme == "https":
        outbound["tls"] = {"enabled": True, "server_name": host}
    return outbound


def parse_openvpn_profile(raw: str, user: str = "", password: str = "") -> tuple[dict[str, Any], str]:
    """Validate an .ovpn file and return a sing-box HTTP outbound targeting acp-ovpn (gluetun)."""
    remotes: list[str] = []
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith(";"):
            continue
        if stripped.lower().startswith("remote "):
            parts = stripped.split()
            if len(parts) >= 2:
                host = parts[1]
                port = parts[2] if len(parts) >= 3 else "1194"
                remotes.append(f"{host}:{port}")
    if not remotes:
        raise ValueError("В файле .ovpn не найдена директива remote")

    outbound: dict[str, Any] = {
        "type": "http",
        "tag": "proxy",
        "server": OVPN_PROXY_HOST,
        "server_port": OVPN_PROXY_PORT,
    }
    return outbound, remotes[0]


def _preview_from_outbound(outbound: dict[str, Any]) -> str:
    srv = outbound.get("server", "")
    port = outbound.get("server_port", "")
    return f"{srv}:{port}" if srv and port else str(srv)


def parse_any_profile(
    raw: str,
    profile_type: str = "auto",
    ovpn_user: str = "",
    ovpn_pass: str = "",
) -> tuple[str, dict[str, Any], str]:
    """Auto-detect or force-parse any supported VPN profile or URI.

    Returns (detected_type, singbox_outbound, endpoint_preview).
    """
    text = raw.strip()
    if not text:
        raise ValueError("Пустой конфиг или ссылка")

    ptype = (profile_type or "auto").lower()
    if ptype == "auto":
        lower = text.lower()
        if lower.startswith("vless://"):
            ptype = "vless"
        elif lower.startswith("ss://"):
            ptype = "shadowsocks"
        elif lower.startswith("trojan://"):
            ptype = "trojan"
        elif lower.startswith(("socks5://", "socks5h://", "socks://")):
            ptype = "socks"
        elif lower.startswith(("http://", "https://")):
            ptype = "http"
        elif "[interface]" in lower and "[peer]" in lower:
            ptype = "wireguard"
        elif re.search(r"^\s*remote\s+\S+", text, flags=re.IGNORECASE | re.MULTILINE):
            ptype = "openvpn"
        else:
            raise ValueError(
                "Не удалось определить формат. Поддерживаются: WireGuard .conf, OpenVPN .ovpn, vless://, ss://, trojan://, socks5://, http://"
            )

    if ptype in ("wireguard", "warp"):
        ob = parse_wireguard_conf(text)
        return ptype, ob, _preview_from_outbound(ob)
    if ptype == "vless":
        ob = parse_vless_uri(text)
        return "vless", ob, _preview_from_outbound(ob)
    if ptype == "shadowsocks":
        ob = parse_shadowsocks_uri(text)
        return "shadowsocks", ob, _preview_from_outbound(ob)
    if ptype == "trojan":
        ob = parse_trojan_uri(text)
        return "trojan", ob, _preview_from_outbound(ob)
    if ptype in ("socks", "http"):
        ob = parse_proxy_uri(text)
        return ob["type"], ob, _preview_from_outbound(ob)
    if ptype == "openvpn":
        ob, preview = parse_openvpn_profile(text, user=ovpn_user, password=ovpn_pass)
        return "openvpn", ob, preview

    raise ValueError(f"Неизвестный тип профиля: {profile_type}")


def build_singbox_config(
    mode: str,
    outbound: dict[str, Any] | None,
    domains: list[str] | None = None,
    dns_server: str = "172.29.172.254",
) -> dict[str, Any]:
    """Build a deterministic sing-box v1.10.7 configuration."""
    mode = mode if mode in ("direct", "selective", "all") else "direct"
    cleaned_domains = normalize_domain_list(domains)

    outbounds: list[dict[str, Any]] = [
        {"type": "direct", "tag": "direct"},
        {"type": "block", "tag": "block"},
    ]

    use_proxy = mode in ("selective", "all") and outbound is not None
    if use_proxy:
        proxy_ob = dict(outbound)  # type: ignore[arg-type]
        proxy_ob["tag"] = "proxy"
        outbounds.insert(0, proxy_ob)

    inbounds: list[dict[str, Any]] = [
        {
            "type": "tun",
            "tag": "tun-in",
            "interface_name": "tun0",
            "address": ["172.19.0.1/30"],
            "mtu": 1280,
            "auto_route": False,
            "strict_route": False,
            "stack": "system",
            "sniff": True,
            "sniff_override_destination": True,
        }
    ]

    rules: list[dict[str, Any]] = [
        {"ip_is_private": True, "outbound": "direct"},
    ]

    if use_proxy:
        # Force HTTP/3 QUIC (UDP/443) to fall back to HTTP/2 over TCP/443 so domain sniffing
        # works reliably and browsers avoid UDP MTU-1280 blackholes over WARP/WireGuard.
        rules.append({"inbound": ["tun-in"], "network": "udp", "port": 443, "outbound": "block"})
        # Internal-only mixed proxy bound inside private docker network (no published host port)
        # so acp-agent can reliably probe the active proxy exit IP in both selective & all modes.
        inbounds.append({
            "type": "mixed",
            "tag": "probe-in",
            "listen": "0.0.0.0",
            "listen_port": 10808,
        })
        rules.append({"inbound": ["probe-in"], "outbound": "proxy"})

    if mode == "selective" and use_proxy and cleaned_domains:
        rules.append({"domain_suffix": cleaned_domains, "outbound": "proxy"})

    final_tag = "proxy" if (mode == "all" and use_proxy) else "direct"

    return {
        "log": {"level": "warn"},
        "dns": {
            "strategy": "ipv4_only",
            "servers": [
                {"tag": "local-dns", "address": dns_server, "detour": "direct"},
            ],
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "rules": rules,
            "final": final_tag,
            "auto_detect_interface": True,
        },
    }


def build_singbox_config_multi(
    entries: list[dict[str, Any]],
    dns_server: str = "172.29.172.254",
    base_probe_port: int = 10808,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Build a sing-box v1.10.7 configuration supporting multiple simultaneous profiles.

    Each entry dict must contain:
      rp_id, rp_name, mode ('selective'|'all'), profile_id, profile_name,
      profile_type, outbound (dict), domains (list[str]).

    Returns (singbox_config, probes) where each probe maps a routing profile to its
    internal mixed proxy port on acp-router for live exit-IP verification.
    """
    if not entries:
        return build_singbox_config("direct", None, [], dns_server=dns_server), []

    ovpn_profile_ids = {
        str(e.get("profile_id") or "")
        for e in entries
        if str(e.get("profile_type") or "").lower() == "openvpn"
    }
    if len(ovpn_profile_ids) > 1:
        raise ValueError(
            "Одновременно можно использовать только один OpenVPN (.ovpn) конфиг "
            "(но можно совмещать его с любым числом WARP, WireGuard, VLESS, Shadowsocks, Trojan или SOCKS5)."
        )

    inbounds: list[dict[str, Any]] = [
        {
            "type": "tun",
            "tag": "tun-in",
            "interface_name": "tun0",
            "address": ["172.19.0.1/30"],
            "mtu": 1280,
            "auto_route": False,
            "strict_route": False,
            "stack": "system",
            "sniff": True,
            "sniff_override_destination": True,
        }
    ]

    rules: list[dict[str, Any]] = [
        {"ip_is_private": True, "outbound": "direct"},
        # Force HTTP/3 QUIC (UDP/443) fallback to TCP/443 for reliable SNI sniffing & MTU-1280 stability
        {"inbound": ["tun-in"], "network": "udp", "port": 443, "outbound": "block"},
    ]

    outbounds: list[dict[str, Any]] = []
    profile_tag_map: dict[str, tuple[str, int]] = {}
    probes: list[dict[str, Any]] = []
    final_tag = "direct"

    for e in entries:
        pid = str(e.get("profile_id") or "")
        raw_ob = e.get("outbound")
        if not pid or not isinstance(raw_ob, dict):
            continue
        if pid not in profile_tag_map:
            idx = len(profile_tag_map)
            tag = f"proxy_{idx}"
            probe_port = base_probe_port + idx
            probe_tag = f"probe_{idx}"

            ob = dict(raw_ob)
            ob["tag"] = tag
            outbounds.append(ob)

            inbounds.append({
                "type": "mixed",
                "tag": probe_tag,
                "listen": "0.0.0.0",
                "listen_port": probe_port,
            })
            rules.append({"inbound": [probe_tag], "outbound": tag})
            profile_tag_map[pid] = (tag, probe_port)

        tag, probe_port = profile_tag_map[pid]
        mode = "all" if e.get("mode") == "all" else "selective"
        if mode == "all":
            final_tag = tag
        else:
            cleaned = normalize_domain_list(e.get("domains"))
            if cleaned:
                rules.append({"domain_suffix": cleaned, "outbound": tag})

        probes.append({
            "rp_id": str(e.get("rp_id") or ""),
            "rp_name": str(e.get("rp_name") or e.get("profile_name") or ""),
            "profile_id": pid,
            "profile_name": str(e.get("profile_name") or ""),
            "mode": mode,
            "port": probe_port,
        })

    outbounds.extend([
        {"type": "direct", "tag": "direct"},
        {"type": "block", "tag": "block"},
    ])

    cfg = {
        "log": {"level": "warn"},
        "dns": {
            "strategy": "ipv4_only",
            "servers": [
                {"tag": "local-dns", "address": dns_server, "detour": "direct"},
            ],
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "rules": rules,
            "final": final_tag,
            "auto_detect_interface": True,
        },
    }
    return cfg, probes
