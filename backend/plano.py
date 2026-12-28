"""Plano de correção: reúne os achados em poucas tarefas, na ordem de fazer.

Uma auditoria pode trazer dezenas de achados, mas o trabalho de quem corrige é bem menor:
bibliotecas são atualizadas de uma vez, chaves expostas são trocadas juntas e indícios
passam primeiro por uma revisão. O plano faz esse agrupamento a partir dos achados, sem IA,
e é usado na tela e no relatório.
"""

from __future__ import annotations

import re

from .models import SEVERITY_LABEL, SEVERITY_ORDER, Confidence, Finding

CAT_SEGREDOS, CAT_DEPS = 1, 10
MAX_TAREFAS_SOLTAS = 6

_HORAS = re.compile(r"(\d+(?:[.,]\d+)?)\s*(?:a\s*(\d+(?:[.,]\d+)?))?\s*(min|hora|h\b|dia)", re.I)
_BIB = re.compile(r"^Dependência (\S+) (\S+) com (?:(\d+) )?vulnerabilidade")
_FEMININO = {"Crítico": "crítica", "Alto": "alta", "Médio": "média", "Baixo": "baixa",
             "Informativo": "informativa"}


def horas(texto: str) -> tuple[float, float] | None:
    """Lê "2 a 4 horas", "1 hora", "30 minutos" ou "1 dia" como faixa em horas."""
    m = _HORAS.search(str(texto or ""))
    if not m:
        return None
    a = float(m.group(1).replace(",", "."))
    b = float(m.group(2).replace(",", ".")) if m.group(2) else a
    u = m.group(3).lower()
    mult = 1 / 60 if u.startswith("min") else (8 if u.startswith("dia") else 1)
    return a * mult, b * mult


def faixa(minimo: float, maximo: float) -> str:
    if not maximo:
        return "a estimar"
    a, b = round(minimo), round(maximo)
    if not b:
        return "menos de 1 hora"
    if a == b:
        return f"{a} hora" if a == 1 else f"{a} horas"
    return f"{a} a {b} horas"


def eh_biblioteca(categoria: int, titulo: str) -> bool:
    """Biblioteca com vulnerabilidade publicada. A categoria também tem achados do projeto,
    como a falta de lockfile, que não entram na atualização em bloco."""
    return categoria == CAT_DEPS and bool(_BIB.match(titulo or ""))


def _pior(fs: list[Finding]) -> Finding:
    return max(fs, key=lambda f: (SEVERITY_ORDER[f.severity], f.risk_score))


def _por_gravidade(fs: list[Finding]) -> str:
    """"7 críticas e 18 altas"."""
    partes = []
    for sev, rotulo in SEVERITY_LABEL.items():
        n = sum(1 for f in fs if f.severity == sev)
        if n:
            nome = _FEMININO[rotulo]
            partes.append(f"{n} {nome}" + ("s" if n > 1 else ""))
    return partes[0] if len(partes) == 1 else ", ".join(partes[:-1]) + " e " + partes[-1]


def _onde(f: Finding) -> str:
    nome = (f.file or f.host or "").rsplit("/", 1)[-1]
    outros = len(f.locations)
    if not nome:
        return ""
    return nome + (f" e mais {outros} " + ("local" if outros == 1 else "locais")
                   if outros else "")


def _tarefa(tipo: str, titulo: str, detalhe: str, fs: list[Finding]) -> dict:
    lo = hi = 0.0
    for f in fs:
        x = horas(f.fix_effort)
        if x:
            lo, hi = lo + x[0], hi + x[1]
    pior = _pior(fs)
    return {"kind": tipo, "title": titulo, "detail": detalhe,
            "severity": pior.severity.value, "effort": faixa(lo, hi),
            "hours": [round(lo, 2), round(hi, 2)], "findings": [f.id for f in fs],
            "vids": [f.vid for f in fs if f.vid], "_risco": pior.risk_score}


def montar(findings: list[Finding]) -> dict:
    """Tarefas em ordem de prioridade. Ignora o que já foi corrigido ou é alarme falso."""
    abertos = [f for f in findings if not f.triage]
    confirmados = [f for f in abertos if f.confidence == Confidence.CONFIRMED]
    indicios = [f for f in abertos if f.confidence != Confidence.CONFIRMED]
    segredos = [f for f in confirmados if f.category == CAT_SEGREDOS]
    deps = [f for f in confirmados if eh_biblioteca(f.category, f.title)]
    soltos = [f for f in confirmados if f.category != CAT_SEGREDOS and f not in deps]
    tarefas: list[dict] = []

    if len(segredos) == 1:
        f = segredos[0]
        tarefas.append(_tarefa("segredos", "Trocar a credencial exposta no código",
                               f"{f.title}, em {_onde(f)}." if _onde(f) else f"{f.title}.",
                               segredos))
    elif segredos:
        tarefas.append(_tarefa("segredos", f"Trocar {len(segredos)} credenciais expostas "
                               "no código", _por_gravidade(segredos).capitalize() + ".",
                               segredos))
    if deps:
        titulo = ("Atualizar uma biblioteca com falha publicada" if len(deps) == 1 else
                  f"Atualizar {len(deps)} bibliotecas com falha publicada")
        nome = re.sub(r"^Dependência (.+?) com .*$", r"\1", deps[0].title)
        tarefas.append(_tarefa("bibliotecas", titulo, f"{nome}." if len(deps) == 1 else
                               _por_gravidade(deps).capitalize() + ". Em geral são "
                               "resolvidas juntas, no gerenciador de pacotes.", deps))
    if len(soltos) > MAX_TAREFAS_SOLTAS:
        grupos: dict[str, list[Finding]] = {}
        for f in soltos:
            grupos.setdefault(f.category_name or "Outros", []).append(f)
        for nome, fs in grupos.items():
            if len(fs) == 1:
                tarefas.append(_solta(fs[0]))
            else:
                tarefas.append(_tarefa("falha", f"{nome}: corrigir {len(fs)} falhas",
                                       _por_gravidade(fs).capitalize() + ".", fs))
    else:
        tarefas += [_solta(f) for f in soltos]

    prioridade = {"segredos": 2, "falha": 1, "bibliotecas": 1}
    ordem = {s.value: n for s, n in SEVERITY_ORDER.items()}
    tarefas.sort(key=lambda t: (ordem[t["severity"]], prioridade[t["kind"]], t["_risco"]),
                 reverse=True)
    if indicios:
        n = len(indicios)
        tarefas.append(_tarefa(
            "indicios", "Revisar um indício no código" if n == 1
            else f"Revisar {n} indícios no código",
            "Trecho suspeito, ainda sem confirmação." if n == 1 else
            "Trechos suspeitos, ainda sem confirmação. O mais grave: "
            + _minuscula(_pior(indicios).title) + ".", indicios))
    for t in tarefas:
        t.pop("_risco")
    lo = sum(t["hours"][0] for t in tarefas)
    hi = sum(t["hours"][1] for t in tarefas)
    return {"tasks": tarefas, "open": len(abertos),
            "fixed": sum(1 for f in findings if f.triage == "corrigido"),
            "false_positives": sum(1 for f in findings if f.triage == "falso"),
            "effort": faixa(lo, hi), "hours": [round(lo, 2), round(hi, 2)]}


def _solta(f: Finding) -> dict:
    sev = _FEMININO[SEVERITY_LABEL[f.severity]].capitalize()
    onde = _onde(f)
    return _tarefa("falha", "Corrigir " + _minuscula(f.title), f"{sev}, em {onde}." if onde else f"{sev}.", [f])


def _minuscula(titulo: str) -> str:
    """Primeira letra minúscula no meio da frase, sem estragar siglas."""
    return titulo[:1].lower() + titulo[1:] if titulo[1:2].islower() else titulo


_DESTINO = re.compile(r"para a versão (\S+) ou superior")
_AVISO = re.compile(r"\((\d+)\) (.+?)(?= \(\d+\) | Há mais | A versão considerada|$)")


def biblioteca(titulo: str, descricao: str, recomendacoes: list[str]) -> dict:
    """Dados de um achado de biblioteca, para as tabelas do relatório."""
    m = _BIB.match(titulo or "")
    destino = _DESTINO.search(" ".join(recomendacoes or []))
    return {"nome": m.group(1) if m else titulo, "versao": m.group(2) if m else "",
            "avisos": int(m.group(3) or 1) if m else 0,
            "destino": destino.group(1) if destino else "",
            "principais": [x[1].rstrip(".") for x in _AVISO.findall(descricao or "")]}
