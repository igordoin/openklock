"""Conferência automática dos achados, sem IA (camada de validação).

Antes de qualquer achado chegar ao relatório, o OpenKlock confere o que ele afirma contra
o código real, com regras simples e determinísticas:

  arquivo  o arquivo citado existe entre os arquivos auditados;
  linha    a linha citada existe no arquivo e não está em branco;
  trecho   o trecho exibido corresponde ao arquivo a partir da linha indicada, e a linha
           principal tem código (não é só comentário, salvo nas categorias em que o
           comentário é a própria falha: segredos e instruções plantadas para a IA).

Para dependências, confere também que o pacote citado aparece no manifesto ou lockfile.

Achado cujo arquivo ou linha não existe sai da lista e fica registrado como descartado.
Achado com trecho que não confere continua, mas volta a ser indício a revisar, com o
motivo registrado. Nada disso depende da IA: vale para todas as auditorias.
"""

from __future__ import annotations

import re

from ..models import Confidence, Finding
from .workspace import SourceFile, read_text

# Categorias em que um comentário pode ser a própria evidência.
_COMENTARIO_VALE = {1, 11}
_COMENTARIO = re.compile(r"^\s*(?://|#|/\*|\*|<!--|--|;|')")
_PACOTE = re.compile(r"O projeto usa (\S+) na versão")


def _normal(texto: str) -> str:
    return " ".join(texto.split())


def _trecho_confere(evidencia: str, linhas: list[str], inicio: int | None) -> bool:
    """O trecho exibido saiu do arquivo real? Compara linha a linha, ignorando espaços.

    Segredos aparecem censurados no trecho; essas linhas são aceitas se o começo bate."""
    if not evidencia or not inicio:
        return False
    exibidas = [l for l in evidencia.split("\n")]
    conferidas = 0
    for i, exibida in enumerate(exibidas):
        n = inicio + i
        if not exibida.strip():
            continue
        if n < 1 or n > len(linhas):
            return False
        real = _normal(linhas[n - 1])
        mostrada = _normal(exibida.replace(" [...]", ""))
        if "****" in mostrada or "…" in mostrada:
            prefixo = re.split(r"\*{4}|…", mostrada)[0]
            if prefixo and not real.startswith(prefixo[:40]):
                return False
        elif mostrada not in real and real not in mostrada:
            return False
        conferidas += 1
    return conferidas > 0


def conferir(achados: list[Finding], arquivos: dict[str, SourceFile]
             ) -> tuple[list[Finding], list[dict]]:
    """Confere cada achado. Devolve (achados mantidos, descartados com o motivo)."""
    mantidos: list[Finding] = []
    descartados: list[dict] = []
    cache: dict[str, list[str] | None] = {}

    def linhas_de(caminho: str) -> list[str] | None:
        if caminho not in cache:
            sf = arquivos.get(caminho)
            texto = read_text(sf) if sf else None
            cache[caminho] = texto.split("\n") if texto is not None else None
        return cache[caminho]

    for f in achados:
        if not f.file:              # achado do projeto como um todo, sem arquivo
            f.checks = {"arquivo": None, "linha": None, "trecho": None}
            mantidos.append(f)
            continue
        linhas = linhas_de(f.file)
        if linhas is None:
            descartados.append(_descarte(f, "O arquivo citado não está entre os arquivos "
                                            "auditados."))
            continue
        linha_ok = bool(f.line) and 1 <= f.line <= len(linhas) \
            and bool(linhas[f.line - 1].strip())
        if not linha_ok:
            descartados.append(_descarte(f, "A linha citada não existe no arquivo ou está "
                                            "em branco."))
            continue
        trecho_ok = _trecho_confere(f.evidence, linhas, f.evidence_line)
        motivo = ""
        if trecho_ok and f.category not in _COMENTARIO_VALE \
                and _COMENTARIO.match(linhas[f.line - 1]):
            trecho_ok, motivo = False, "a linha indicada é um comentário, não código"
        if trecho_ok and f.category == 10:
            m = _PACOTE.search(f.description or "")
            # No Maven o nome é "grupo:artefato", e o pom.xml traz as partes separadas.
            texto = "\n".join(linhas).lower()
            if m and m.group(1).lower() not in texto and not (
                    ":" in m.group(1) and all(p in texto for p in m.group(1).lower().split(":"))):
                trecho_ok, motivo = False, "o pacote citado não aparece no arquivo"
        if not trecho_ok and not motivo:
            motivo = "o trecho exibido não corresponde ao arquivo"
        f.checks = {"arquivo": True, "linha": True, "trecho": trecho_ok}
        if not trecho_ok:
            f.confidence = Confidence.REVIEW
            f.validation = {"verdict": "precisa_validar",
                            "reason": "Conferência automática: " + motivo + ".",
                            "pending": "Conferir manualmente o trecho no arquivo indicado.",
                            "by": "conferência automática"}
        mantidos.append(f)
    return mantidos, descartados


def _descarte(f: Finding, motivo: str) -> dict:
    regra = next((t for t in reversed(f.tags or []) if t and t != "dev"), "conferencia")
    return {"regra": regra, "titulo": f.title, "arquivo": f.file,
            "linha": f.line or 0, "motivo": "Conferência automática: " + motivo}
