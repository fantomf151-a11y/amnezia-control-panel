"""Paramiko SSH wrapper with optional SOCKS5/HTTP proxy and direct-tcpip HTTP tunneling."""

from __future__ import annotations

import io
import socket
import time
from pathlib import Path
from typing import Callable
from urllib.parse import unquote, urlparse

import paramiko
import socks


def _make_proxy_socket(host: str, port: int, proxy_url: str, timeout: int = 20) -> socket.socket:
    parsed = urlparse(proxy_url.strip())
    scheme = parsed.scheme.lower()
    if scheme in ("socks5", "socks5h", "socks"):
        proxy_type = socks.SOCKS5
    elif scheme == "socks4":
        proxy_type = socks.SOCKS4
    elif scheme in ("http", "https"):
        proxy_type = socks.HTTP
    else:
        raise ValueError(f"Неподдерживаемый тип прокси: {scheme}")

    p_host = parsed.hostname
    p_port = parsed.port or (1080 if "socks" in scheme else 8080)
    if not p_host:
        raise ValueError("В адресе прокси не указан хост")

    sock = socks.socksocket()
    sock.settimeout(timeout)
    sock.set_proxy(
        proxy_type,
        addr=p_host,
        port=p_port,
        rdns=True,
        username=unquote(parsed.username) if parsed.username else None,
        password=unquote(parsed.password) if parsed.password else None,
    )
    sock.connect((host, port))
    return sock


def _load_private_key(key_path: str, passphrase: str | None = None) -> paramiko.PKey:
    path = Path(key_path).expanduser()
    if not path.exists():
        raise FileNotFoundError(f"Файл SSH-ключа не найден: {path}")
    errors: list[str] = []
    for cls in (paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey):
        try:
            return cls.from_private_key_file(str(path), password=passphrase)
        except Exception as e:
            errors.append(f"{cls.__name__}: {e}")
    raise ValueError(f"Не удалось прочитать SSH-ключ {path}: {'; '.join(errors)}")


class SSHManager:
    """Managed SSH connection supporting password/key auth, proxy, SFTP, and HTTP tunneling."""

    def __init__(self, server: dict, timeout: int = 20):
        self.server = server
        self.timeout = timeout
        self.client: paramiko.SSHClient | None = None

    def connect(self) -> "SSHManager":
        host = str(self.server.get("host") or "").strip()
        port = int(self.server.get("ssh_port") or 22)
        user = str(self.server.get("ssh_user") or "root").strip()
        auth_type = self.server.get("auth_type", "password")
        password = self.server.get("ssh_password") or None
        key_path = self.server.get("ssh_key_path") or ""
        proxy_url = str(self.server.get("proxy_url") or "").strip()

        if not host:
            raise ValueError("Не указан IP/хост сервера")

        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

        kwargs: dict = {
            "hostname": host,
            "port": port,
            "username": user,
            "timeout": self.timeout,
            "banner_timeout": self.timeout,
            "auth_timeout": self.timeout,
            "allow_agent": False,
            "look_for_keys": False,
        }
        if auth_type == "key" and key_path:
            kwargs["pkey"] = _load_private_key(key_path, passphrase=password)
        else:
            kwargs["password"] = password or ""

        if proxy_url:
            kwargs["sock"] = _make_proxy_socket(host, port, proxy_url, timeout=self.timeout)

        client.connect(**kwargs)
        transport = client.get_transport()
        if transport is not None:
            transport.set_keepalive(15)
            transport.default_window_size = 16 * 1024 * 1024
        self.client = client
        return self

    def close(self) -> None:
        if self.client is not None:
            try:
                self.client.close()
            except Exception:
                pass
            self.client = None

    def __enter__(self) -> "SSHManager":
        return self.connect()

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def _require_client(self) -> paramiko.SSHClient:
        if self.client is None:
            raise RuntimeError("SSH не подключён")
        return self.client

    def exec(self, command: str, timeout: int = 120) -> tuple[int, str, str]:
        client = self._require_client()
        stdin, stdout, stderr = client.exec_command(command, timeout=timeout)
        stdin.close()
        out = stdout.read().decode("utf-8", errors="replace")
        err = stderr.read().decode("utf-8", errors="replace")
        rc = stdout.channel.recv_exit_status()
        return rc, out, err

    def exec_stream(
        self,
        command: str,
        on_line: Callable[[str], None] | None = None,
        timeout: int = 600,
    ) -> int:
        client = self._require_client()
        transport = client.get_transport()
        if transport is None:
            raise RuntimeError("SSH transport недоступен")
        channel = transport.open_session()
        channel.set_combine_stderr(True)
        channel.settimeout(2.0)
        channel.exec_command(command)

        buf = ""
        start = time.monotonic()
        while True:
            if time.monotonic() - start > timeout:
                channel.close()
                raise TimeoutError(f"Превышен таймаут команды ({timeout}s)")
            try:
                chunk = channel.recv(4096)
                if not chunk:
                    if channel.exit_status_ready():
                        break
                    continue
                buf += chunk.decode("utf-8", errors="replace")
                while "\n" in buf:
                    line, buf = buf.split("\n", 1)
                    if on_line:
                        on_line(line.rstrip("\r"))
            except socket.timeout:
                if channel.exit_status_ready() and not channel.recv_ready():
                    break
        if buf.strip() and on_line:
            on_line(buf.rstrip("\r"))
        rc = channel.recv_exit_status()
        channel.close()
        return rc

    def upload_bytes(self, data: bytes, remote_path: str, mode: int | None = None) -> None:
        client = self._require_client()
        sftp = client.open_sftp()
        try:
            sftp.putfo(io.BytesIO(data), remote_path)
            if mode is not None:
                sftp.chmod(remote_path, mode)
        finally:
            sftp.close()

    def upload_file(
        self,
        local_path: str | Path,
        remote_path: str,
        progress_cb: Callable[[int, int], None] | None = None,
    ) -> None:
        client = self._require_client()
        sftp = client.open_sftp()
        try:
            chan = sftp.get_channel()
            if chan is not None:
                chan.settimeout(60)
            sftp.put(str(local_path), remote_path, callback=progress_cb)
        finally:
            sftp.close()

    def download_file(
        self,
        remote_path: str,
        local_path: str | Path,
        progress_cb: Callable[[int, int], None] | None = None,
    ) -> None:
        client = self._require_client()
        sftp = client.open_sftp()
        dest = Path(local_path)
        try:
            chan = sftp.get_channel()
            if chan is not None:
                chan.settimeout(60)
            try:
                sftp.get(
                    remote_path,
                    str(dest),
                    callback=progress_cb,
                    prefetch=True,
                    max_concurrent_prefetch_requests=64,
                )
            except TypeError:
                sftp.get(remote_path, str(dest), callback=progress_cb)
        except Exception:
            try:
                if dest.exists():
                    dest.unlink()
            except OSError:
                pass
            raise
        finally:
            sftp.close()

    def http_over_tunnel(
        self,
        target_host: str,
        target_port: int,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
        timeout: int = 20,
    ) -> tuple[int, str]:
        """Send an HTTP/1.1 request to target_host:target_port through SSH direct-tcpip."""
        client = self._require_client()
        transport = client.get_transport()
        if transport is None:
            raise RuntimeError("SSH transport недоступен")
        chan = transport.open_channel("direct-tcpip", (target_host, int(target_port)), ("127.0.0.1", 0))
        chan.settimeout(timeout)
        try:
            req_headers = {
                "Host": f"{target_host}:{target_port}",
                "Connection": "close",
            }
            if headers:
                req_headers.update(headers)
            payload = body or b""
            if payload:
                req_headers["Content-Length"] = str(len(payload))
            header_lines = [f"{method.upper()} {path} HTTP/1.1"]
            for k, v in req_headers.items():
                header_lines.append(f"{k}: {v}")
            raw_req = ("\r\n".join(header_lines) + "\r\n\r\n").encode("utf-8") + payload
            chan.sendall(raw_req)

            chunks: list[bytes] = []
            while True:
                data = chan.recv(8192)
                if not data:
                    break
                chunks.append(data)
            raw_resp = b"".join(chunks)
        finally:
            chan.close()

        sep = b"\r\n\r\n"
        if sep not in raw_resp:
            raise RuntimeError("Некорректный HTTP-ответ от агента через SSH-туннель")
        head, resp_body = raw_resp.split(sep, 1)
        head_lines = head.decode("iso-8859-1").split("\r\n")
        status_line = head_lines[0]
        parts = status_line.split(" ", 2)
        status_code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 500

        # Handle chunked transfer encoding if present
        headers_lower = {}
        for hl in head_lines[1:]:
            if ":" in hl:
                hk, hv = hl.split(":", 1)
                headers_lower[hk.strip().lower()] = hv.strip()
        if "chunked" in headers_lower.get("transfer-encoding", "").lower():
            resp_body = _decode_chunked(resp_body)

        return status_code, resp_body.decode("utf-8", errors="replace")


def _decode_chunked(data: bytes) -> bytes:
    out = bytearray()
    idx = 0
    while idx < len(data):
        rn = data.find(b"\r\n", idx)
        if rn == -1:
            break
        size_line = data[idx:rn].split(b";", 1)[0].strip()
        try:
            size = int(size_line, 16)
        except ValueError:
            break
        if size == 0:
            break
        idx = rn + 2
        out.extend(data[idx : idx + size])
        idx += size + 2
    return bytes(out)
