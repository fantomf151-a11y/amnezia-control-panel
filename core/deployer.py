"""VPS detector, backup/restore, 1-click deployer, and AgentClient."""

from __future__ import annotations

import ipaddress
import json
import shlex
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any, Callable

from core.ddns import update_ddns
from core.ssh_client import SSHManager
from core.storage import Store

AGENT_SCRIPT_PATH = Path(__file__).resolve().parent.parent / "server_agent" / "acp_agent.py"
SINGBOX_IMAGE = "ghcr.io/sagernet/sing-box:v1.10.7"
DEFAULT_NET_NAME = "amnezia-dns-net"
DEFAULT_NET_SUBNET = "172.29.172.0/24"
DEFAULT_BRIDGE_GW = "172.29.172.1"
DEFAULT_DNS_IP = "172.29.172.254"
DEFAULT_ROUTER_IP = "172.29.172.250"
DEFAULT_OVPN_IP = "172.29.172.251"
DEFAULT_AWG_SUBNET = "10.8.1.0/24"

LogFn = Callable[[str], None]


def _noop_log(_msg: str) -> None:
    pass


def make_progress_logger(label: str, log_fn: LogFn) -> Callable[[int, int], None]:
    """Return a throttled SFTP progress callback (>=2s or >=10% step, plus completion)."""
    state = {
        "start": time.monotonic(),
        "last_time": 0.0,
        "last_pct": -1,
        "done_logged": False,
    }

    def callback(transferred: int, total: int) -> None:
        if total <= 0:
            return
        now = time.monotonic()
        pct = min(100, int(transferred * 100 / total))
        is_done = transferred >= total
        if is_done and state["done_logged"]:
            return
        should_emit = (
            is_done
            or state["last_pct"] < 0
            or (now - state["last_time"] >= 2.0)
            or (pct - state["last_pct"] >= 10)
        )
        if not should_emit:
            return
        elapsed = max(0.001, now - state["start"])
        speed_mb = (transferred / (1024 * 1024)) / elapsed
        done_mb = transferred / (1024 * 1024)
        total_mb = total / (1024 * 1024)
        log_fn(f"{label}: {done_mb:.1f} / {total_mb:.1f} МБ ({pct}%) — {speed_mb:.2f} МБ/с")
        state["last_time"] = now
        state["last_pct"] = pct
        if is_done:
            state["done_logged"] = True

    return callback


def _read_tar_json(tar_path: Path, filename: str) -> dict[str, Any]:
    """Read a JSON file from a .tar.gz matching either 'name' or './name'."""
    target = filename.lstrip("./")
    with tarfile.open(tar_path, "r:gz") as tf:
        for member in tf.getmembers():
            norm = member.name.lstrip("./")
            if norm == target:
                fobj = tf.extractfile(member)
                if fobj is None:
                    break
                return json.loads(fobj.read().decode("utf-8"))
    raise FileNotFoundError(f"В архиве {tar_path.name} не найден файл {filename}")


def _derive_net_ips(subnet_cidr: str) -> dict[str, str]:
    net = ipaddress.ip_network(subnet_cidr, strict=False)
    hosts = list(net.hosts())
    if len(hosts) < 10:
        return {
            "gateway": DEFAULT_BRIDGE_GW,
            "dns_ip": DEFAULT_DNS_IP,
            "router_ip": DEFAULT_ROUTER_IP,
            "ovpn_ip": DEFAULT_OVPN_IP,
        }
    return {
        "gateway": str(hosts[0]),
        "dns_ip": str(hosts[-1]),
        "router_ip": str(hosts[-5]),
        "ovpn_ip": str(hosts[-4]),
    }


def _detect_awg_subnet_from_conf(wg0_conf: str) -> str:
    for line in wg0_conf.splitlines():
        s = line.strip()
        if s.lower().startswith("address") and "=" in s:
            val = s.split("=", 1)[1].split(",", 1)[0].strip()
            try:
                iface = ipaddress.ip_interface(val)
                return str(iface.network)
            except ValueError:
                pass
    return DEFAULT_AWG_SUBNET


def _detect_awg_port_from_inspect(info: dict[str, Any]) -> int:
    ports = ((info.get("NetworkSettings") or {}).get("Ports") or {})
    for key, bindings in ports.items():
        if key.endswith("/udp") and bindings:
            hp = bindings[0].get("HostPort")
            if hp and str(hp).isdigit():
                return int(hp)
        if key.endswith("/udp"):
            p = key.split("/", 1)[0]
            if p.isdigit():
                return int(p)
    host_ports = ((info.get("HostConfig") or {}).get("PortBindings") or {})
    for key, bindings in host_ports.items():
        if key.endswith("/udp") and bindings:
            hp = bindings[0].get("HostPort")
            if hp and str(hp).isdigit():
                return int(hp)
    return 51820


def _detect_docker_net_info(ssh: SSHManager, net_name: str) -> tuple[str, str]:
    rc, out, _ = ssh.exec(f"docker network inspect {shlex.quote(net_name)} 2>/dev/null", timeout=15)
    if rc == 0 and out.strip():
        try:
            data = json.loads(out)
            cfg = (data[0].get("IPAM") or {}).get("Config") or []
            if cfg:
                subnet = cfg[0].get("Subnet") or DEFAULT_NET_SUBNET
                gw = cfg[0].get("Gateway") or _derive_net_ips(subnet)["gateway"]
                return subnet, gw
        except Exception:
            pass
    return DEFAULT_NET_SUBNET, DEFAULT_BRIDGE_GW


class AgentClient:
    """Communicates with acp-agent directly (when on VPN) or via SSH direct-tcpip tunnel."""

    def __init__(self, server: dict[str, Any]):
        self.server = server
        self.host = str(server.get("bridge_gateway") or DEFAULT_BRIDGE_GW)
        self.port = int(server.get("agent_port") or 8788)
        self.token = str(server.get("agent_token") or "")

    def _request_direct(self, method: str, path: str, body: dict[str, Any] | None = None, timeout: float = 2.0) -> tuple[int, dict[str, Any]]:
        url = f"http://{self.host}:{self.port}{path}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Content-Type": "application/json",
        }
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, json.loads(raw) if raw.strip() else {}

    def _request_via_ssh(self, method: str, path: str, body: dict[str, Any] | None = None, timeout: int = 30) -> tuple[int, dict[str, Any]]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Content-Type": "application/json",
        }
        with SSHManager(self.server, timeout=20) as ssh:
            status, raw = ssh.http_over_tunnel(
                self.host,
                self.port,
                method,
                path,
                headers=headers,
                body=data,
                timeout=timeout,
            )
        parsed = json.loads(raw) if raw.strip() else {}
        return status, parsed

    def request(self, method: str, path: str, body: dict[str, Any] | None = None, timeout: int = 35) -> dict[str, Any]:
        # Fast direct attempt if connected to server's VPN
        try:
            code, res = self._request_direct(method, path, body=body, timeout=2.0)
            if code >= 400:
                raise RuntimeError(res.get("error") or f"HTTP {code}")
            return res
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                # Multiple AmneziaWG servers share 172.29.172.1:8788; when the PC is connected
                # to another server's VPN, a direct request hits the wrong agent (401/403).
                # Fall back transparently to the SSH tunnel for the target server.
                code, res = self._request_via_ssh(method, path, body=body, timeout=timeout)
                if code >= 400:
                    raise RuntimeError(res.get("error") or f"Ошибка агента (HTTP {code})")
                return res
            err_body = e.read().decode("utf-8", errors="replace")
            try:
                msg = json.loads(err_body).get("error", err_body)
            except Exception:
                msg = err_body
            raise RuntimeError(f"Ошибка агента (HTTP {e.code}): {msg}") from e
        except Exception:
            # Fallback transparently via SSH tunnel
            code, res = self._request_via_ssh(method, path, body=body, timeout=timeout)
            if code >= 400:
                raise RuntimeError(res.get("error") or f"Ошибка агента (HTTP {code})")
            return res

    def health(self) -> dict[str, Any]:
        return self.request("GET", "/health", timeout=10)

    def status(self) -> dict[str, Any]:
        return self.request("GET", "/status", timeout=25)

    def apply_routing(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self.request("POST", "/routing/apply", body=payload, timeout=120)

    def trigger_ddns(self) -> dict[str, Any]:
        return self.request("POST", "/ddns/update", body={}, timeout=25)

    def add_client(self, client_name: str, public_key: str) -> dict[str, Any]:
        return self.request(
            "POST",
            "/clients/add",
            body={"client_name": client_name, "public_key": public_key},
            timeout=30,
        )

    def list_clients(self) -> dict[str, Any]:
        return self.request("GET", "/clients", timeout=20)

    def rename_client(self, public_key: str, client_name: str) -> dict[str, Any]:
        return self.request(
            "POST",
            "/clients/rename",
            body={"public_key": public_key, "client_name": client_name},
            timeout=20,
        )

    def remove_client(self, public_key: str) -> dict[str, Any]:
        return self.request(
            "POST",
            "/clients/remove",
            body={"public_key": public_key},
            timeout=20,
        )


def _detect_on_ssh(ssh: SSHManager) -> dict[str, Any]:
    info: dict[str, Any] = {
        "os": "",
        "docker_installed": False,
        "awg_container": "",
        "awg_running": False,
        "awg_image": "",
        "awg_port": 0,
        "awg_subnet": DEFAULT_AWG_SUBNET,
        "dns_container": "",
        "dns_running": False,
        "dns_image": "",
        "docker_net": DEFAULT_NET_NAME,
        "dns_subnet": DEFAULT_NET_SUBNET,
        "bridge_gateway": DEFAULT_BRIDGE_GW,
        "public_ip": "",
        "agent_running": False,
    }
    rc, os_out, _ = ssh.exec(". /etc/os-release 2>/dev/null && echo \"$PRETTY_NAME\" || uname -sr", 10)
    if rc == 0:
        info["os"] = os_out.strip()

    rc, ip_out, _ = ssh.exec(
        "curl -4s --max-time 5 https://api.ipify.org || wget -qO- --timeout=5 https://api.ipify.org || true",
        12,
    )
    if rc == 0 and ip_out.strip():
        try:
            ipaddress.ip_address(ip_out.strip())
            info["public_ip"] = ip_out.strip()
        except ValueError:
            pass

    rc, d_out, _ = ssh.exec("command -v docker >/dev/null 2>&1 && echo OK || echo NO", 10)
    info["docker_installed"] = rc == 0 and "OK" in d_out
    if not info["docker_installed"]:
        return info

    rc, names_out, _ = ssh.exec("docker ps -a --format '{{.Names}}'", 15)
    names = [n.strip() for n in names_out.splitlines() if n.strip()] if rc == 0 else []

    for candidate in names:
        cl = candidate.lower()
        if not info["awg_container"] and ("amnezia-awg" in cl):
            info["awg_container"] = candidate
        if not info["dns_container"] and ("amnezia-dns" in cl):
            info["dns_container"] = candidate

    if info["awg_container"]:
        rc, insp_out, _ = ssh.exec(f"docker inspect {shlex.quote(info['awg_container'])}", 15)
        if rc == 0 and insp_out.strip():
            insp = json.loads(insp_out)[0]
            info["awg_running"] = bool((insp.get("State") or {}).get("Running"))
            info["awg_image"] = (insp.get("Config") or {}).get("Image", "")
            info["awg_port"] = _detect_awg_port_from_inspect(insp)
            nets = list(((insp.get("NetworkSettings") or {}).get("Networks") or {}).keys())
            if DEFAULT_NET_NAME in nets:
                info["docker_net"] = DEFAULT_NET_NAME
            elif nets:
                info["docker_net"] = nets[0]
        rc, wg_out, _ = ssh.exec(
            f"docker exec {shlex.quote(info['awg_container'])} sh -c "
            f"'cat /opt/amnezia/awg/awg0.conf 2>/dev/null || cat /opt/amnezia/awg/wg0.conf 2>/dev/null'",
            10,
        )
        if rc == 0 and wg_out.strip():
            info["awg_subnet"] = _detect_awg_subnet_from_conf(wg_out)

    if info["dns_container"]:
        rc, insp_out, _ = ssh.exec(f"docker inspect {shlex.quote(info['dns_container'])}", 15)
        if rc == 0 and insp_out.strip():
            insp = json.loads(insp_out)[0]
            info["dns_running"] = bool((insp.get("State") or {}).get("Running"))
            info["dns_image"] = (insp.get("Config") or {}).get("Image", "")

    subnet, gw = _detect_docker_net_info(ssh, info["docker_net"])
    info["dns_subnet"] = subnet
    info["bridge_gateway"] = gw

    rc, ag_out, _ = ssh.exec("systemctl is-active acp-agent 2>/dev/null || true", 10)
    info["agent_running"] = ag_out.strip() == "active"
    return info


def detect_server_state(server: dict[str, Any], log: LogFn = _noop_log) -> dict[str, Any]:
    log(f"Подключение по SSH к {server['host']}:{server.get('ssh_port', 22)}...")
    with SSHManager(server, timeout=20) as ssh:
        info = _detect_on_ssh(ssh)
    log(f"ОС: {info['os'] or 'неизвестно'} | Docker: {'да' if info['docker_installed'] else 'нет'} | IP: {info['public_ip'] or '?'}")
    if info["awg_container"]:
        log(f"Найден контейнер {info['awg_container']} (порт {info['awg_port']}/udp, подсеть {info['awg_subnet']})")
    else:
        log("Контейнер AmneziaWG не найден")
    return info


def backup_server(
    server: dict[str, Any],
    store: Store,
    include_images: bool = True,
    source: str = "manual",
    log: LogFn = _noop_log,
) -> dict[str, Any]:
    backup_id = uuid.uuid4().hex[:12]
    remote_dir = f"/tmp/acp_backup_{backup_id}"
    remote_archive = f"/tmp/acp_backup_{backup_id}.tar.gz"
    local_filename = f"backup_{server['id']}_{backup_id}.tar.gz"
    local_path = store.backups_dir / local_filename

    with SSHManager(server, timeout=30) as ssh:
        try:
            log("Очистка старых временных файлов на сервере...")
            ssh.exec("rm -rf /tmp/acp_backup_*", timeout=20)

            log("Анализ контейнеров Amnezia на сервере...")
            info = _detect_on_ssh(ssh)
            if not info["docker_installed"] or not info["awg_container"]:
                raise RuntimeError("На сервере не найден контейнер AmneziaWG для бэкапа")

            awg_name = info["awg_container"]
            awg_image = info["awg_image"]
            dns_name = info["dns_container"]
            dns_image = info["dns_image"]

            log(f"Копирование ключей и конфигов из {awg_name} (/opt/amnezia/awg)...")
            rc, _, err = ssh.exec(
                f"set -e; rm -rf {remote_dir}; mkdir -p {remote_dir}/awg; "
                f"docker cp {shlex.quote(awg_name)}:/opt/amnezia/awg/. {remote_dir}/awg/; "
                f"docker inspect {shlex.quote(awg_name)} > {remote_dir}/awg_inspect.json",
                timeout=60,
            )
            if rc != 0:
                raise RuntimeError(f"Ошибка копирования /opt/amnezia/awg: {err}")

            if dns_name:
                ssh.exec(f"docker inspect {shlex.quote(dns_name)} > {remote_dir}/dns_inspect.json 2>/dev/null || true", 20)

            has_images = False
            if include_images and awg_image:
                log(f"Сохранение Docker-образа {awg_image} (может занять 30-90 сек)...")
                rc, _, err = ssh.exec(
                    f"docker save {shlex.quote(awg_image)} | gzip > {remote_dir}/awg_image.tar.gz",
                    timeout=300,
                )
                if rc != 0:
                    raise RuntimeError(f"Не удалось сохранить образ {awg_image}: {err}")
                has_images = True
                if dns_image:
                    log(f"Сохранение Docker-образа {dns_image}...")
                    rc_d, _, _ = ssh.exec(
                        f"docker save {shlex.quote(dns_image)} | gzip > {remote_dir}/dns_image.tar.gz",
                        timeout=300,
                    )
                    if rc_d != 0:
                        log("Предупреждение: не удалось сохранить образ amnezia-dns, будет использован публичный образ при восстановлении.")

            metadata = {
                "backup_id": backup_id,
                "server_name": server.get("name", ""),
                "container_name": awg_name,
                "awg_image": awg_image,
                "awg_port": info["awg_port"],
                "awg_subnet": info["awg_subnet"],
                "dns_container": dns_name or "amnezia-dns",
                "dns_image": dns_image,
                "docker_net": info["docker_net"],
                "dns_subnet": info["dns_subnet"],
                "has_images": has_images,
            }
            ssh.upload_bytes(json.dumps(metadata, ensure_ascii=False, indent=2).encode("utf-8"), f"{remote_dir}/metadata.json")

            log("Упаковка архива бэкапа...")
            rc, _, err = ssh.exec(f"tar -czf {remote_archive} -C {remote_dir} .", timeout=180)
            if rc != 0:
                raise RuntimeError(f"Ошибка упаковки бэкапа: {err}")

            rc_sz, sz_out, _ = ssh.exec(f"stat -c%s {remote_archive} 2>/dev/null || ls -lh {remote_archive}", timeout=15)
            if rc_sz == 0 and sz_out.strip().isdigit():
                size_mb = int(sz_out.strip()) / (1024 * 1024)
                log(f"Размер архива на сервере: {size_mb:.1f} МБ")

            log(f"Скачивание бэкапа на ПК ({local_filename})...")
            dl_progress = make_progress_logger("Скачивание", log)
            ssh.download_file(remote_archive, local_path, progress_cb=dl_progress)
        finally:
            try:
                ssh.exec(f"rm -rf {remote_dir} {remote_archive}", timeout=20)
            except Exception:
                pass

    size_bytes = local_path.stat().st_size if local_path.exists() else 0
    log(f"Бэкап готов! Размер: {size_bytes / (1024 * 1024):.1f} МБ")

    return store.add_backup({
        "id": backup_id,
        "server_id": server["id"],
        "server_name": server.get("name", server["host"]),
        "filename": local_filename,
        "container_name": awg_name,
        "awg_port": info["awg_port"],
        "awg_subnet": info["awg_subnet"],
        "has_images": has_images,
        "size_bytes": size_bytes,
        "source": "auto" if source == "auto" else "manual",
    })


def change_server_ip(
    server: dict[str, Any],
    store: Store,
    new_host: str,
    new_password: str | None = None,
    migrate_backup_id: str | None = None,
    log: LogFn = _noop_log,
) -> dict[str, Any]:
    """Update a server's IP (same VPS or migration to a fresh VPS with backup) and sync DDNS."""
    host = (new_host or "").strip()
    if not host:
        raise ValueError("Укажите новый IP адрес сервера")

    updates: dict[str, Any] = {"host": host}
    if new_password is not None and new_password.strip():
        updates["ssh_password"] = new_password
    updated = store.update_server(server["id"], updates)
    if not updated:
        raise RuntimeError("Сервер не найден в хранилище")

    if migrate_backup_id:
        log(f"=== Переезд {updated['name']} на новый VPS ({host}) с бэкапом ===")
        res = deploy_server(updated, store, backup_id=migrate_backup_id, log=log)
        log("Готово! Новый сервер развёрнут, ключи перенесены, DDNS обновлён.")
        log("На телефонах сделай просто выкл → вкл VPN (перепривязка не нужна).")
        return {"ok": True, "mode": "migrate", "host": host, "deploy": res}

    log(f"=== Смена IP сервера {updated['name']} → {host} ===")
    info = detect_server_state(updated, log=log)
    public_ip = info.get("public_ip") or host
    store.update_server(updated["id"], {
        "last_ip": public_ip,
        "awg_container": info.get("awg_container") or updated.get("awg_container", "amnezia-awg2"),
        "bridge_gateway": info.get("bridge_gateway") or updated.get("bridge_gateway", DEFAULT_BRIDGE_GW),
    })

    if not info.get("agent_running"):
        log("Агент управления не активен — устанавливаю/перезапускаю acp-agent...")
        deploy_server(store.get_server(updated["id"]) or updated, store, backup_id=None, log=log)
    else:
        log("Агент управления уже работает на новом IP.")

    ddns_result = None
    srv_now = store.get_server(updated["id"]) or updated
    if srv_now.get("ddns_provider") in ("duckdns", "cloudflare") and srv_now.get("domain") and srv_now.get("ddns_token"):
        log(f"Обновление DDNS ({srv_now['ddns_provider']}): {srv_now['domain']} → {public_ip}...")
        ddns_result = update_ddns(
            srv_now["ddns_provider"],
            srv_now["domain"],
            srv_now["ddns_token"],
            public_ip,
            cf_zone_id=srv_now.get("cf_zone_id", ""),
        )
        log(f"DDNS обновлён: {ddns_result['domain']} = {ddns_result['ip']}")
    else:
        log("DDNS не настроен — пропустите или укажите домен в настройках сервера.")

    log("Проверка статуса агента...")
    st = AgentClient(store.get_server(updated["id"]) or srv_now).status()
    log(f"ОК! IP сервера: {st.get('direct_ip')}, клиентов онлайн: {st.get('clients_online', 0)} / {st.get('clients_total', 0)}")
    log("=== IP обновлён! На телефонах сделай выкл → вкл VPN. ===")
    return {"ok": True, "mode": "same_vps", "host": host, "public_ip": public_ip, "ddns": ddns_result, "status": st}


def deploy_server(
    server: dict[str, Any],
    store: Store,
    backup_id: str | None = None,
    log: LogFn = _noop_log,
) -> dict[str, Any]:
    backup_record = store.get_backup(backup_id) if backup_id else None
    backup_path = (store.backups_dir / backup_record["filename"]) if backup_record else None
    if backup_id and (not backup_path or not backup_path.exists()):
        raise FileNotFoundError("Выбранный файл бэкапа не найден на диске")

    log(f"=== Старт установки на {server.get('name')} ({server['host']}) ===")
    with SSHManager(server, timeout=30) as ssh:
        info = _detect_on_ssh(ssh)
        log(f"ОС: {info['os'] or 'Linux'}, внешний IP: {info['public_ip'] or 'не определён'}")

        # Step A: Install Docker & base packages
        if not info["docker_installed"]:
            log("Docker не найден. Устанавливаю базовые пакеты и Docker...")
            rc = ssh.exec_stream(
                "export DEBIAN_FRONTEND=noninteractive; "
                "if command -v apt-get >/dev/null 2>&1; then "
                "  apt-get update -qq && apt-get install -y -qq curl iproute2 ca-certificates python3 tar gzip >/dev/null; "
                "fi; "
                "curl -fsSL https://get.docker.com | sh",
                on_line=log,
                timeout=300,
            )
            if rc != 0:
                raise RuntimeError("Не удалось установить Docker на сервер")
            ssh.exec("systemctl enable --now docker || true", 20)
            log("Docker успешно установлен.")
        else:
            log("Docker уже установлен.")
            ssh.exec(
                "command -v python3 >/dev/null 2>&1 || (DEBIAN_FRONTEND=noninteractive apt-get update -qq && apt-get install -y -qq python3 curl iproute2 >/dev/null)",
                120,
            )

        # Step B: Restore backup if provided
        if backup_record and backup_path:
            log(f"Восстановление бэкапа {backup_record['filename']}...")
            remote_tmp = "/tmp/acp_restore"
            remote_tar = "/tmp/acp_restore.tar.gz"
            ssh.exec(f"rm -rf {remote_tmp} {remote_tar} && mkdir -p {remote_tmp}", 20)
            log("Загрузка архива бэкапа на сервер...")
            ul_progress = make_progress_logger("Загрузка", log)
            ssh.upload_file(backup_path, remote_tar, progress_cb=ul_progress)
            rc, _, err = ssh.exec(f"tar -xzf {remote_tar} -C {remote_tmp}", 120)
            if rc != 0:
                raise RuntimeError(f"Ошибка распаковки бэкапа: {err}")

            # Read metadata locally from archive (handles both metadata.json and ./metadata.json)
            meta = _read_tar_json(backup_path, "metadata.json")

            net_name = meta.get("docker_net") or DEFAULT_NET_NAME
            net_subnet = meta.get("dns_subnet") or DEFAULT_NET_SUBNET
            ips = _derive_net_ips(net_subnet)
            awg_name = meta.get("container_name") or "amnezia-awg"
            awg_image = meta.get("awg_image") or ""
            awg_port = int(meta.get("awg_port") or 51820)
            dns_name = meta.get("dns_container") or "amnezia-dns"
            dns_image = meta.get("dns_image") or "mvance/unbound:latest"

            # Ensure docker network
            rc_net, _, _ = ssh.exec(f"docker network inspect {shlex.quote(net_name)} >/dev/null 2>&1", 10)
            if rc_net != 0:
                log(f"Создание Docker-сети {net_name} ({net_subnet})...")
                rc_c, _, err_c = ssh.exec(
                    f"docker network create --driver bridge --subnet={shlex.quote(net_subnet)} --gateway={shlex.quote(ips['gateway'])} {shlex.quote(net_name)}",
                    20,
                )
                if rc_c != 0:
                    raise RuntimeError(f"Не удалось создать сеть {net_name}: {err_c}")

            # Load saved Docker images
            if meta.get("has_images"):
                log("Загрузка сохранённого образа AmneziaWG (docker load)...")
                rc_l = ssh.exec_stream(f"gunzip -c {remote_tmp}/awg_image.tar.gz | docker load", on_line=log, timeout=300)
                if rc_l != 0:
                    raise RuntimeError("Ошибка загрузки Docker-образа AmneziaWG")
                rc_dl, _, _ = ssh.exec(f"test -f {remote_tmp}/dns_image.tar.gz && gunzip -c {remote_tmp}/dns_image.tar.gz | docker load || true", timeout=240)
                _ = rc_dl

            # Recreate DNS container
            log(f"Запуск контейнера {dns_name} ({ips['dns_ip']})...")
            ssh.exec(f"docker rm -f {shlex.quote(dns_name)} 2>/dev/null || true", 20)
            ssh.exec(
                f"docker run -d --name {shlex.quote(dns_name)} --restart always "
                f"--network {shlex.quote(net_name)} --ip {shlex.quote(ips['dns_ip'])} "
                f"{shlex.quote(dns_image)}",
                timeout=120,
            )

            # Recreate AWG container with exact original port and restore /opt/amnezia/awg
            if not awg_image:
                raise RuntimeError("В бэкапе не указан образ AmneziaWG")
            log(f"Создание и восстановление контейнера {awg_name} (порт {awg_port}/udp)...")
            ssh.exec(f"docker rm -f {shlex.quote(awg_name)} 2>/dev/null || true", 20)
            rc_run, _, err_run = ssh.exec(
                f"docker run -d --name {shlex.quote(awg_name)} --restart always "
                f"--privileged --cap-add=NET_ADMIN --cap-add=SYS_MODULE "
                f"--device=/dev/net/tun "
                f"--sysctl net.ipv4.conf.all.src_valid_mark=1 "
                f"--sysctl net.ipv4.ip_forward=1 "
                f"--sysctl net.ipv4.conf.all.rp_filter=0 "
                f"--sysctl net.ipv4.conf.default.rp_filter=0 "
                f"-p {awg_port}:{awg_port}/udp "
                f"-v /lib/modules:/lib/modules "
                f"--network {shlex.quote(net_name)} "
                f"{shlex.quote(awg_image)}",
                timeout=120,
            )
            if rc_run != 0:
                raise RuntimeError(f"Ошибка запуска {awg_name}: {err_run}")

            ssh.exec(
                f"docker exec {shlex.quote(awg_name)} mkdir -p /opt/amnezia/awg && "
                f"docker cp {remote_tmp}/awg/. {shlex.quote(awg_name)}:/opt/amnezia/awg/ && "
                f"docker restart {shlex.quote(awg_name)}",
                timeout=60,
            )
            ssh.exec(f"rm -rf {remote_tmp} {remote_tar}", 20)
            log("Ключи и контейнеры AmneziaWG успешно восстановлены!")
            info = _detect_on_ssh(ssh)
        elif not info["awg_container"]:
            raise RuntimeError(
                "На этом сервере ещё нет AmneziaWG и не выбран бэкап. "
                "Сначала снимите бэкап с вашего рабочего сервера AmneziaWG и выберите его при установке."
            )
        else:
            log(f"Подключаюсь к уже установленному контейнеру {info['awg_container']} (без переустановки).")

        # Step C: Ensure docker network & pre-pull sing-box
        net_name = info["docker_net"] or DEFAULT_NET_NAME
        dns_subnet, gw_ip = _detect_docker_net_info(ssh, net_name)
        ips = _derive_net_ips(dns_subnet)
        ips["gateway"] = gw_ip

        log(f"Предзагрузка маршрутизатора {SINGBOX_IMAGE}...")
        rc_sb = ssh.exec_stream(f"docker pull {shlex.quote(SINGBOX_IMAGE)}", on_line=log, timeout=240)
        if rc_sb != 0:
            log("Предупреждение: не удалось заранее скачать sing-box; он скачается при первом включении.")

        # Step D: Upload and start acp-agent systemd service
        log("Установка агента управления (acp-agent)...")
        ssh.exec("mkdir -p /opt/acp/singbox /opt/acp/ovpn", 15)
        ssh.upload_file(AGENT_SCRIPT_PATH, "/opt/acp/acp_agent.py")
        ssh.exec("chmod 755 /opt/acp/acp_agent.py", 10)

        agent_port = int(server.get("agent_port") or 8788)
        agent_config = {
            "token": server["agent_token"],
            "bind_host": ips["gateway"],
            "port": agent_port,
            "awg_container": info["awg_container"],
            "dns_container": info["dns_container"] or "amnezia-dns",
            "docker_net": net_name,
            "dns_subnet": dns_subnet,
            "router_ip": ips["router_ip"],
            "ovpn_ip": ips["ovpn_ip"],
            "awg_subnet": info["awg_subnet"] or DEFAULT_AWG_SUBNET,
            "ddns": {
                "provider": server.get("ddns_provider", "none"),
                "domain": server.get("domain", ""),
                "token": server.get("ddns_token", ""),
                "cf_zone_id": server.get("cf_zone_id", ""),
            },
        }
        ssh.upload_bytes(json.dumps(agent_config, ensure_ascii=False, indent=2).encode("utf-8"), "/opt/acp/agent_config.json", mode=0o600)

        unit_content = (
            "[Unit]\n"
            "Description=Amnezia Control Panel Agent\n"
            "After=network-online.target docker.service\n"
            "Wants=docker.service\n"
            "\n"
            "[Service]\n"
            "Type=simple\n"
            "ExecStart=/usr/bin/python3 /opt/acp/acp_agent.py /opt/acp/agent_config.json\n"
            "Restart=always\n"
            "RestartSec=5\n"
            "\n"
            "[Install]\n"
            "WantedBy=multi-user.target\n"
        )
        ssh.upload_bytes(unit_content.encode("utf-8"), "/etc/systemd/system/acp-agent.service")
        rc_svc, _, err_svc = ssh.exec(
            "systemctl daemon-reload && systemctl enable acp-agent && systemctl restart acp-agent",
            timeout=30,
        )
        if rc_svc != 0:
            raise RuntimeError(f"Не удалось запустить службу acp-agent: {err_svc}")

        # Verify health
        rc_h, h_out, _ = ssh.exec(
            f"sleep 1 && curl -fsS http://{ips['gateway']}:{agent_port}/health",
            timeout=15,
        )
        if rc_h != 0:
            _, logs, _ = ssh.exec("journalctl -u acp-agent -n 20 --no-pager", 10)
            raise RuntimeError(f"Агент не отвечает на /health:\n{logs}")
        log(f"Агент запущен на {ips['gateway']}:{agent_port} (наружу в интернет не торчит).")

    # Update local server metadata
    updates: dict[str, Any] = {
        "awg_container": info["awg_container"],
        "bridge_gateway": ips["gateway"],
        "last_ip": info["public_ip"] or server.get("last_ip", ""),
    }
    store.update_server(server["id"], updates)

    # Step E: Trigger DDNS update if configured
    if server.get("ddns_provider") in ("duckdns", "cloudflare") and server.get("domain") and server.get("ddns_token") and info["public_ip"]:
        log(f"Обновление DDNS ({server['ddns_provider']}): {server['domain']} -> {info['public_ip']}...")
        try:
            ddns_res = update_ddns(
                server["ddns_provider"],
                server["domain"],
                server["ddns_token"],
                info["public_ip"],
                cf_zone_id=server.get("cf_zone_id", ""),
            )
            log(f"DDNS обновлён: {ddns_res['domain']} = {ddns_res['ip']}")
        except Exception as e:
            log(f"Предупреждение: ошибка обновления DDNS с ПК ({e}). Агент попробует сам с сервера.")

    log("=== Установка завершена успешно! ===")
    return {"ok": True, "info": info, "updates": updates}
