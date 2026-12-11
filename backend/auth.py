"""Autenticação opcional da interface do OpenKlock.

Por padrão, o OpenKlock roda local e aberto, que é o caso do iniciante na própria máquina.
Se o usuário expõe a porta na rede, deve definir OPENKLOCK_AUTH_TOKEN. Com o token definido,
toda a API e o WebSocket passam a exigir esse token (via header Authorization: Bearer, query
?token= ou cookie). Sem token definido, nada muda e a ferramenta segue aberta localmente.

É um esquema simples de propósito: o objetivo é impedir que um OpenKlock exposto vire um
"scanner como serviço" para qualquer um, não construir um sistema multiusuário completo.
"""

from __future__ import annotations

import hmac
import os

from fastapi import Request
from fastapi.responses import JSONResponse


def auth_token() -> str | None:
    return os.getenv("OPENKLOCK_AUTH_TOKEN") or None


def _extract(request: Request) -> str | None:
    h = request.headers.get("authorization", "")
    if h.lower().startswith("bearer "):
        return h[7:].strip()
    q = request.query_params.get("token")
    if q:
        return q
    return request.cookies.get("openklock_token")


def check(request: Request) -> bool:
    """True se a requisição está autorizada (ou se auth está desligada)."""
    token = auth_token()
    if not token:
        return True
    given = _extract(request)
    return bool(given) and hmac.compare_digest(given, token)


def ws_check(token: str | None) -> bool:
    expected = auth_token()
    if not expected:
        return True
    return bool(token) and hmac.compare_digest(token, expected)


async def guard(request: Request):
    """Dependência FastAPI: bloqueia se não autorizado."""
    if not check(request):
        return JSONResponse({"error": "não autorizado"}, status_code=401)
    return None
