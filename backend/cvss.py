"""Cálculo da pontuação base do CVSS 3.1 a partir do vetor.

A IA informa apenas o vetor (AV, AC, PR, UI, S, C, I, A). A nota é calculada aqui, pela
fórmula oficial, para que nunca dependa de um número inventado pelo modelo.
"""

from __future__ import annotations

import math
import re

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_PR_INALTERADO = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_ALTERADO = {"N": 0.85, "L": 0.68, "H": 0.5}

_VETOR = re.compile(
    r"AV:([NALP])/AC:([LH])/PR:([NLH])/UI:([NR])/S:([UC])/C:([HLN])/I:([HLN])/A:([HLN])")

# Vetor típico por severidade, usado quando o achado não traz um vetor próprio.
VETOR_PADRAO = {
    "critical": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "high": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
    "medium": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
    "low": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
    "info": "",
}


def _arredondar_para_cima(x: float) -> float:
    """Roundup da especificação: menor número com uma casa decimal maior ou igual a x."""
    i = round(x * 100000)
    if i % 10000 == 0:
        return i / 100000.0
    return (math.floor(i / 10000) + 1) / 10.0


def normalizar(vetor: str) -> str | None:
    """Devolve o vetor no formato canônico 'CVSS:3.1/AV:.../A:...' ou None se inválido."""
    m = _VETOR.search((vetor or "").upper())
    if not m:
        return None
    av, ac, pr, ui, s, c, i, a = m.groups()
    return f"CVSS:3.1/AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:{s}/C:{c}/I:{i}/A:{a}"


def pontuar(vetor: str) -> float | None:
    """Pontuação base (0.0 a 10.0) de um vetor CVSS 3.x, ou None se o vetor for inválido."""
    m = _VETOR.search((vetor or "").upper())
    if not m:
        return None
    av, ac, pr, ui, s, c, i, a = m.groups()
    alterado = s == "C"
    pr_peso = (_PR_ALTERADO if alterado else _PR_INALTERADO)[pr]
    iss = 1 - (1 - _CIA[c]) * (1 - _CIA[i]) * (1 - _CIA[a])
    if alterado:
        impacto = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impacto = 6.42 * iss
    if impacto <= 0:
        return 0.0
    exploracao = 8.22 * _AV[av] * _AC[ac] * pr_peso * _UI[ui]
    if alterado:
        return _arredondar_para_cima(min(1.08 * (impacto + exploracao), 10))
    return _arredondar_para_cima(min(impacto + exploracao, 10))


def severidade(nota: float | None) -> str:
    """Faixa de severidade (em inglês, como no modelo interno) para uma nota CVSS."""
    if nota is None:
        return "info"
    if nota >= 9.0:
        return "critical"
    if nota >= 7.0:
        return "high"
    if nota >= 4.0:
        return "medium"
    if nota > 0:
        return "low"
    return "info"


def formatar(vetor: str | None, nota: float | None = None) -> str:
    """Texto no padrão do relatório: 'CVSS:3.1/AV:N/... (9.8)'."""
    v = normalizar(vetor or "")
    if not v:
        return f"{nota:.1f}" if nota else "Não se aplica"
    n = pontuar(v) if nota is None else nota
    return f"{v} ({n:.1f})"
