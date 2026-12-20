"""DDNS updater supporting DuckDNS and Cloudflare DNS API v4."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


def _clean_domain(raw: str) -> str:
    dom = str(raw or "").strip().lower()
    for prefix in ("https://", "http://"):
        if dom.startswith(prefix):
            dom = dom[len(prefix) :]
    dom = dom.split("/", 1)[0].split(":", 1)[0].strip().strip(".")
    return dom


def update_duckdns(domain: str, token: str, ip: str, timeout: int = 15) -> dict[str, Any]:
    sub = _clean_domain(domain)
    if sub.endswith(".duckdns.org"):
        sub = sub[: -len(".duckdns.org")]
    tok = str(token or "").strip()
    clean_ip = str(ip or "").strip()
    if not sub or not tok or not clean_ip:
        raise ValueError("Для DuckDNS нужны домен, токен и IP")

    query = urllib.parse.urlencode({"domains": sub, "token": tok, "ip": clean_ip})
    url = f"https://www.duckdns.org/update?{query}"
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": "AmneziaControlPanel/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read().decode("utf-8", errors="replace").strip()
    if body.upper() != "OK":
        raise RuntimeError(
            f"DuckDNS вернул ошибку: {body!r} — проверьте, что домен '{sub}.duckdns.org' "
            "создан в вашем аккаунте DuckDNS и токен указан верно"
        )
    return {"ok": True, "provider": "duckdns", "domain": f"{sub}.duckdns.org", "ip": clean_ip}


def _cf_request(method: str, path: str, token: str, body: dict[str, Any] | None = None, timeout: int = 15) -> dict[str, Any]:
    url = f"https://api.cloudflare.com/client/v4{path}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={
            "Authorization": f"Bearer {token.strip()}",
            "Content-Type": "application/json",
            "User-Agent": "AmneziaControlPanel/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        err_body = e.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"Cloudflare API HTTP {e.code}: {err_body[:300]}") from e


def update_cloudflare(domain: str, token: str, zone_id: str, ip: str, timeout: int = 15) -> dict[str, Any]:
    fqdn = _clean_domain(domain)
    zid = zone_id.strip()
    if not fqdn or not token or not zid or not ip:
        raise ValueError("Для Cloudflare нужны домен, API Token, Zone ID и IP")

    query = urllib.parse.urlencode({"type": "A", "name": fqdn})
    listing = _cf_request("GET", f"/zones/{zid}/dns_records?{query}", token, timeout=timeout)
    if not listing.get("success"):
        raise RuntimeError(f"Cloudflare list error: {listing.get('errors')}")

    records = listing.get("result") or []
    payload = {
        "type": "A",
        "name": fqdn,
        "content": ip.strip(),
        "ttl": 60,
        "proxied": False,
    }
    if records:
        rec_id = records[0]["id"]
        res = _cf_request("PUT", f"/zones/{zid}/dns_records/{rec_id}", token, body=payload, timeout=timeout)
    else:
        res = _cf_request("POST", f"/zones/{zid}/dns_records", token, body=payload, timeout=timeout)

    if not res.get("success"):
        raise RuntimeError(f"Cloudflare update error: {res.get('errors')}")
    return {"ok": True, "provider": "cloudflare", "domain": fqdn, "ip": ip.strip()}


def update_ddns(
    provider: str,
    domain: str,
    token: str,
    ip: str,
    cf_zone_id: str = "",
    timeout: int = 15,
) -> dict[str, Any]:
    prov = (provider or "none").lower()
    if prov == "duckdns":
        return update_duckdns(domain, token, ip, timeout=timeout)
    if prov == "cloudflare":
        return update_cloudflare(domain, token, cf_zone_id, ip, timeout=timeout)
    raise ValueError(f"Неизвестный провайдер DDNS: {provider}")
