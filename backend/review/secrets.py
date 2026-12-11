"""Varredura de segredos com ferramentas externas (Fase 3 da metodologia).

A busca interna (regras da categoria 1 do catálogo) roda sempre. Este módulo acrescenta,
quando instalados, o gitleaks ou o trufflehog, que conhecem centenas de formatos de
credencial e, no caso do gitleaks, também percorrem o histórico do git.

Cuidados:
  - os valores encontrados nunca são exibidos: o relatório das ferramentas é pedido já
    censurado e, quando o valor bruto vem junto, ele é usado só para censurar o código;
  - o trufflehog roda sem verificação, para que nenhuma credencial encontrada seja
    enviada ao provedor correspondente;
  - o histórico só é percorrido em repositório clonado pelo próprio OpenKlock.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import tempfile
from pathlib import Path

from . import catalog
from .patterns import Hit
from .workspace import Checkout, IGNORED_DIRS


def available() -> str | None:
    """Nome da ferramenta externa disponível, se houver."""
    for nome in ("gitleaks", "trufflehog"):
        if shutil.which(nome):
            return nome
    return None


def _env() -> dict:
    return {k: v for k, v in os.environ.items()
            if k in ("PATH", "LANG", "TMPDIR", "SYSTEMROOT")} | {
        "HOME": tempfile.gettempdir(), "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1"}


async def _exec(args: list[str], cwd: Path, timeout: int) -> tuple[int, bytes, bytes]:
    proc = await asyncio.create_subprocess_exec(
        *args, cwd=str(cwd), env=_env(), stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        return 124, b"", b"tempo limite"
    except asyncio.CancelledError:
        proc.kill()
        raise
    return proc.returncode or 0, out, err


def _relativo(root: Path, caminho: str) -> str | None:
    if not caminho:
        return None
    p = Path(caminho)
    try:
        rel = (p if p.is_absolute() else root / p).resolve().relative_to(root.resolve())
    except (ValueError, OSError):
        return None
    if any(parte in IGNORED_DIRS for parte in rel.parts):
        return None
    return rel.as_posix()


def _hit(arquivo: str, linha: int, regra: str, fonte: str, nota: str = "",
         bruto: str = "", linha_fim: int = 0) -> Hit:
    cat, r = catalog.ALL_RULES["seg-ferramenta"]
    regra = "".join(c for c in (regra or "") if c.isalnum() or c in "-_ .")[:60]
    return Hit(rule_id="seg-ferramenta", category=cat.number,
               title=f"Segredo em código ({regra})" if regra else r.title,
               severity=r.severity, file=arquivo, line=max(1, linha),
               line_end=max(linha, linha_fim), match="****", confirmed=True,
               detail=r.detail, fix=r.fix, cwe=cat.cwe, owasp=cat.owasp, vector=r.vector,
               secret=bruto, source=fonte, note=nota)


async def _gitleaks(co: Checkout, history: bool, timeout: int) -> list[Hit] | None:
    tmp = Path(tempfile.mkdtemp(prefix="openklock-gl-"))
    saida = tmp / "gitleaks.json"
    comum = ["--report-format", "json", "--report-path", str(saida), "--redact",
             "--no-banner", "--exit-code", "0"]
    no_git = not (history and co.kind == "git" and (co.root / ".git").exists())
    tentativas = [
        ["gitleaks", "dir" if no_git else "git", str(co.root)] + comum,
        ["gitleaks", "detect", "--source", str(co.root)] + (["--no-git"] if no_git else [])
        + comum,
    ]
    try:
        for args in tentativas:
            code, _out, _err = await _exec(args, co.root, timeout)
            if code == 0 and saida.exists():
                break
        else:
            return None
        try:
            itens = json.loads(saida.read_text(errors="replace") or "[]")
        except ValueError:
            return None
        hits = []
        for it in itens if isinstance(itens, list) else []:
            rel = _relativo(co.root, str(it.get("File") or ""))
            commit = str(it.get("Commit") or "")
            if not rel:
                continue
            nota = ""
            if commit and not (co.root / rel).exists():
                nota = (f"O segredo não está mais na versão atual do arquivo, mas permanece "
                        f"no histórico do git (commit {commit[:10]}).")
            hits.append(_hit(rel, int(it.get("StartLine") or 1),
                             str(it.get("RuleID") or it.get("Description") or ""),
                             "gitleaks", nota, linha_fim=int(it.get("EndLine") or 0)))
        return hits
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


async def _trufflehog(co: Checkout, timeout: int) -> list[Hit] | None:
    code, out, _err = await _exec(
        ["trufflehog", "filesystem", str(co.root), "--json", "--no-update",
         "--no-verification"], co.root, timeout)
    if code not in (0, 183):
        return None
    hits = []
    for linha in out.decode(errors="replace").splitlines():
        try:
            it = json.loads(linha)
        except ValueError:
            continue
        fs = (((it.get("SourceMetadata") or {}).get("Data") or {}).get("Filesystem") or {})
        rel = _relativo(co.root, str(fs.get("file") or ""))
        if not rel:
            continue
        hits.append(_hit(rel, int(fs.get("line") or 1), str(it.get("DetectorName") or ""),
                         "trufflehog", bruto=str(it.get("Raw") or "")))
    return hits


async def scan(co: Checkout, history: bool = False) -> tuple[list[Hit], str | None]:
    """Roda a ferramenta externa disponível. Devolve (indícios, nome da ferramenta)."""
    ferramenta = available()
    if not ferramenta:
        return [], None
    try:
        limite = int(os.getenv("OPENKLOCK_SECRETS_TIMEOUT", "180"))
    except ValueError:
        limite = 180
    try:
        if ferramenta == "gitleaks":
            hits = await _gitleaks(co, history, limite)
        else:
            hits = await _trufflehog(co, limite)
    except OSError:
        hits = None
    if hits is None:
        return [], None
    # Uma ocorrência por arquivo e linha.
    unicos: dict[tuple, Hit] = {}
    for h in hits:
        unicos.setdefault((h.file, h.line), h)
    return list(unicos.values())[:200], ferramenta
