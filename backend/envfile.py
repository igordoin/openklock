"""Leitura do arquivo .env para quem roda o OpenKlock sem Docker.

Com Docker, quem lê o .env é o docker compose. Sem Docker, "python -m backend" e a linha de
comando chamam load() ao iniciar, para que o mesmo arquivo sirva nos dois casos.

Só é lido o .env da pasta do próprio OpenKlock. O .env da pasta atual nunca é lido: ela
pode ser o projeto que está sendo auditado, e esse arquivo não é confiável.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

_CHAVE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def load(caminho: Path | None = None) -> list[str]:
    """Carrega os pares CHAVE=valor e devolve os nomes carregados.

    O que já está definido no ambiente tem prioridade. Linhas em branco, comentários e
    valores vazios são ignorados, de modo que um .env copiado do exemplo não muda nada
    até ser preenchido.
    """
    caminho = caminho or Path(__file__).resolve().parents[1] / ".env"
    carregadas: list[str] = []
    try:
        linhas = caminho.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return carregadas
    for linha in linhas:
        linha = linha.strip()
        if not linha or linha.startswith("#") or "=" not in linha:
            continue
        if linha.startswith("export "):
            linha = linha[7:].lstrip()
        chave, valor = linha.split("=", 1)
        chave, valor = chave.strip(), valor.strip()
        if len(valor) >= 2 and valor[0] == valor[-1] and valor[0] in "\"'":
            valor = valor[1:-1]
        if not valor or not _CHAVE.fullmatch(chave) or chave in os.environ:
            continue
        os.environ[chave] = valor
        carregadas.append(chave)
    return carregadas
