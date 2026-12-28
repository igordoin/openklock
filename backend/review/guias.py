"""Guias de revisão por tecnologia.

Cada guia, em `guias/<id>.md`, reúne o que costuma dar errado numa tecnologia específica
(Supabase, Firebase, Next.js, Django...) e como reconhecer isso no código. A detecção da
stack escolhe os guias que se aplicam ao projeto, e eles entram:

  - no contexto da IA, junto com o catálogo das 14 categorias, na leitura de cada arquivo
    e na segunda leitura que contesta os achados;
  - na tela e no relatório, para registrar o que foi levado em conta.

O cabeçalho de cada guia diz quando ele se aplica, em `aplica`:
  baas=Supabase              grupo da stack e rótulos aceitos (separados por vírgula)
  linguagem=PHP              linguagem entre as identificadas
  somente_front | ia | pagamentos   condição pelo nome do campo da stack
Várias condições separadas por ponto e vírgula: basta uma valer.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

PASTA = Path(__file__).resolve().parent / "guias"


@dataclass
class Guia:
    id: str
    titulo: str
    aplica: str
    introducao: str
    itens: list[tuple[str, str]] = field(default_factory=list)   # (título, texto)


def _ler(caminho: Path) -> Guia | None:
    texto = caminho.read_text(encoding="utf-8")
    m = re.match(r"^---\n(.*?)\n---\n(.*)$", texto, re.S)
    if not m:
        return None
    meta = dict(re.findall(r"^(\w+):\s*(.*)$", m.group(1), re.M))
    corpo = m.group(2).strip()
    partes = re.split(r"\n(?=- \*\*)", corpo)
    intro = " ".join(partes[0].split()) if not partes[0].startswith("- **") else ""
    itens = []
    for p in partes:
        im = re.match(r"- \*\*(.+?)\*\*\s*(.*)", p, re.S)
        if im:
            itens.append((im.group(1).rstrip("."), " ".join(im.group(2).split())))
    return Guia(id=meta.get("id", caminho.stem), titulo=meta.get("titulo", caminho.stem),
                aplica=meta.get("aplica", ""), introducao=intro, itens=itens)


@lru_cache(maxsize=1)
def todos() -> tuple[Guia, ...]:
    guias = [g for g in (_ler(p) for p in sorted(PASTA.glob("*.md"))) if g]
    return tuple(guias)


def _vale(condicao: str, stack: dict) -> bool:
    condicao = condicao.strip()
    if not condicao:
        return False
    if "=" not in condicao:
        valor = stack.get(condicao)
        return bool(valor)
    chave, rotulos = condicao.split("=", 1)
    aceitos = {r.strip().lower() for r in rotulos.split(",") if r.strip()}
    if chave == "linguagem":
        presentes = {l["nome"].lower() for l in stack.get("linguagens") or []}
    else:
        presentes = {str(v).lower() for v in stack.get(chave) or []}
    return bool(aceitos & presentes)


def selecionar(stack: dict) -> list[Guia]:
    """Guias que se aplicam à stack detectada, na ordem do arquivo."""
    return [g for g in todos() if any(_vale(c, stack) for c in g.aplica.split(";"))]


def para_ia(guias: list[Guia], limite: int = 9000) -> str:
    """Texto compacto dos guias, para o contexto da IA."""
    blocos, total = [], 0
    for g in guias:
        linhas = [f"Guia: {g.titulo}"] + [f"- {t}. {x}" for t, x in g.itens]
        bloco = "\n".join(linhas)
        if total + len(bloco) > limite:
            break
        blocos.append(bloco)
        total += len(bloco)
    return "\n\n".join(blocos)


def resumo(guias: list[Guia]) -> list[dict]:
    """Lista exibida na tela e no relatório."""
    return [{"id": g.id, "titulo": g.titulo, "itens": len(g.itens),
             "pontos": [t for t, _x in g.itens]} for g in guias]
