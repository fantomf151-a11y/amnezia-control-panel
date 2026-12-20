# CLAUDE.md

Read and follow [AGENTS.md](AGENTS.md) before inspecting or modifying this repository. It is the single source of truth for architecture, repository layout, critical invariants (AmneziaWG 3.1, multi-NIC `eth1` routing, official `qrMagicCode=1984` QR protocol, `pythonw.exe` safety, security boundaries), and verification commands.

Quick check before finishing any change:
- Run `.venv\Scripts\python.exe -m unittest discover -s tests -v`
- Never commit or print anything from `data/`.
- Keep all UI text and user-facing messages in clear Russian.
