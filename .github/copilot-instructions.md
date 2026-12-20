Read and follow `AGENTS.md` at the repository root before making any changes.

Key rules:
- Architecture: Windows local panel (`app.py` on `127.0.0.1:8787`, launched windowless via `pythonw.exe`) + zero-dependency VPS agent (`server_agent/acp_agent.py` on `172.29.172.1:8788`, Bearer auth, SSH tunnel fallback).
- Never hardcode `eth0` inside `amnezia-awg2` (detect the DNS subnet interface dynamically), never alter the container's `main` default route, never use `configparser` on AmneziaWG `.conf` files, and keep `core/qr.py` compatible with official AmneziaVPN `qrMagicCode=1984` chunked QR codes.
- Keep UI text and error messages in Russian, avoid external CDNs in `static/`, and never commit `data/`.
- Verify edits with `.venv\Scripts\python.exe -m unittest discover -s tests -v`.
