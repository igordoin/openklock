"""Sobe o OpenKlock sem Docker:  python -m backend

Escuta só na própria máquina (127.0.0.1) e abre o navegador. Lê o arquivo .env da pasta do
projeto, se existir, e guarda o histórico em openklock.sqlite nessa mesma pasta. Para outra
porta, defina PORT. Para expor na rede, use o uvicorn diretamente e configure
OPENKLOCK_AUTH_TOKEN e OPENKLOCK_ALLOWED_HOSTS.
"""

from __future__ import annotations

import os
import threading
import webbrowser
from pathlib import Path

import uvicorn

from . import envfile

RAIZ = Path(__file__).resolve().parents[1]


def preparar() -> int:
    """Carrega o .env, define os padrões de quem roda sem Docker e devolve a porta."""
    envfile.load()
    os.environ.setdefault("OPENKLOCK_DB", str(RAIZ / "openklock.sqlite"))
    try:
        return int(os.getenv("PORT", "8000"))
    except ValueError:
        return 8000


def main() -> None:
    porta = preparar()
    endereco = f"http://localhost:{porta}"
    print(f"OpenKlock em {endereco}  (Ctrl+C para encerrar)")
    if os.getenv("OPENKLOCK_NO_BROWSER") != "1":
        threading.Timer(1.2, lambda: webbrowser.open(endereco)).start()
    uvicorn.run("backend.main:app", host="127.0.0.1", port=porta, log_level="warning")


if __name__ == "__main__":
    main()
