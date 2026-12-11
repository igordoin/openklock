"""Regras de redação aplicadas a todo texto gerado pelo OpenKlock.

O padrão editorial dos relatórios não admite travessão (nem o longo nem o curto). Os
modelos de linguagem tendem a usá-los mesmo quando instruídos a evitar, então a regra é
garantida aqui, por código, em tudo que vem da IA antes de chegar à tela ou ao relatório.
"""

from __future__ import annotations

import re

_TRAVESSOES = chr(0x2014) + chr(0x2013)   # travessão longo e curto

_ENTRE_NUMEROS = re.compile(rf"(?<=\d)\s*[{_TRAVESSOES}]\s*(?=\d)")
_INICIO_DE_LINHA = re.compile(rf"^[ \t]*[{_TRAVESSOES}][ \t]*", re.M)
_APOS_PONTUACAO = re.compile(rf"(?<=[.!?:;,])[ \t]*[{_TRAVESSOES}][ \t]*")
_QUALQUER = re.compile(rf"[ \t]*[{_TRAVESSOES}][ \t]*")


def sem_travessao(texto: str) -> str:
    """Remove travessões de um texto, trocando por hífen (em intervalos) ou vírgula."""
    if not texto or not any(c in texto for c in _TRAVESSOES):
        return texto
    texto = _ENTRE_NUMEROS.sub("-", texto)      # intervalo numérico: vira hífen
    texto = _INICIO_DE_LINHA.sub("", texto)     # travessão de fala no começo da linha
    texto = _APOS_PONTUACAO.sub(" ", texto)     # depois de pontuação: só um espaço
    texto = _QUALQUER.sub(", ", texto)          # aposto no meio da frase: vira vírgula
    return re.sub(r",[ \t]*,", ",", texto)


def limpar(obj):
    """Aplica sem_travessao em strings dentro de listas e dicionários, recursivamente."""
    if isinstance(obj, str):
        return sem_travessao(obj)
    if isinstance(obj, list):
        return [limpar(x) for x in obj]
    if isinstance(obj, dict):
        return {k: limpar(v) for k, v in obj.items()}
    return obj


def tem_travessao(texto: str) -> bool:
    return any(c in (texto or "") for c in _TRAVESSOES)


def mascarar(segredo: str) -> str:
    """Mascara um segredo para exibição: mantém o começo e informa o tamanho."""
    s = segredo or ""
    if len(s) <= 8:
        return "****"
    return f"{s[:4]}****({len(s)} caracteres)"


def resumir(texto: str, limite: int = 160) -> str:
    t = " ".join((texto or "").split())
    return t if len(t) <= limite else t[: limite - 3].rstrip() + "..."
