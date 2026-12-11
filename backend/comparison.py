"""Comparação de uma auditoria com a anterior do mesmo projeto.

Responde à pergunta de quem voltou a auditar depois de corrigir: o que foi corrigido, o
que apareceu de novo e o que continua. A identidade de um achado entre execuções é a mesma
usada na lista de falsos positivos (título ou CVE, mais o arquivo), porque a linha muda a
cada edição do código.

Só compara execuções completas e concluídas. Uma revisão restrita às mudanças em relação a
uma branch não cobre o projeto inteiro e daria a falsa impressão de que o resto foi
corrigido.
"""

from __future__ import annotations

import re
from typing import Optional

from . import baseline, storage
from .models import SEVERITY_ORDER, Finding, Scan, ScanStatus


def _completa(scan: Scan) -> bool:
    return not scan.diff_base


def anterior(scan: Scan) -> Optional[Scan]:
    """A auditoria completa e concluída mais recente do mesmo projeto, antes desta."""
    for candidato in storage.previous(scan.target, scan.created_at, scan.id):
        if (candidato.mode == "review" and candidato.status == ScanStatus.DONE
                and _completa(candidato)):
            return candidato
    return None


_LOCAL = re.compile(r"^(.*?):\d+(?:\s.*)?$")


def _chaves(f: Finding) -> set[str]:
    """Identidades do achado: uma por arquivo onde ele aparece.

    Um achado pode reunir várias ocorrências da mesma falha. Se só a primeira for
    corrigida, as demais continuam e o achado não pode aparecer como novo.
    """
    chaves = {baseline.fingerprint(f)}
    base = baseline.fingerprint(f).split("|", 1)[0]
    for loc in f.locations:
        m = _LOCAL.match(loc)
        if m:
            chaves.add(f"{base}|{m.group(1)}")
    return chaves


def compare(scan: Scan) -> dict:
    """Resumo da comparação, gravado junto da execução. Vazio se não houver anterior."""
    if scan.mode != "review" or not _completa(scan):
        return {}
    prev = anterior(scan)
    if prev is None:
        return {}
    chaves_antes = set().union(*(_chaves(f) for f in prev.findings)) if prev.findings else set()
    chaves_agora = set().union(*(_chaves(f) for f in scan.findings)) if scan.findings else set()
    novas = [f.id for f in scan.findings if not (_chaves(f) & chaves_antes)]
    corrigidas = sorted((f for f in prev.findings if not (_chaves(f) & chaves_agora)),
                        key=lambda f: -SEVERITY_ORDER[f.severity])
    return {
        "previous_id": prev.id,
        "previous_at": prev.finished_at or prev.created_at,
        "previous_total": len(prev.findings),
        "new": novas,
        "fixed": [{"vid": f.vid, "title": f.title, "file": f.file,
                   "severity": f.severity.value} for f in corrigidas],
        "kept": sum(1 for f in scan.findings if _chaves(f) & chaves_antes),
    }
