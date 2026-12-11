"""Lista de falsos positivos por projeto.

Quando o usuário marca um achado como falso positivo, ele entra na lista daquele projeto e
não volta a aparecer nas próximas auditorias. Isso corta o ruído repetido, que é o que mais
cansa o iniciante. A lista é gravada junto do histórico (SQLite), quando há banco.

A identidade de um achado, para casar entre execuções, é o título e o arquivo.
"""

from __future__ import annotations

import json
import os
import sqlite3
from typing import Optional

from .models import Finding

_mem: dict[str, set[str]] = {}  # target -> conjunto de fingerprints suprimidos


def fingerprint(f: Finding) -> str:
    base = f.cve.upper() if f.cve else f.title.lower()
    if f.kind == "review":
        # Em código a linha muda a cada edição: a identidade é o título e o arquivo.
        return f"{base}|{f.file}"
    return f"{base}|{f.host}|{f.url}"


def _con() -> Optional[sqlite3.Connection]:
    db = os.getenv("OPENKLOCK_DB")
    if not db:
        return None
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE IF NOT EXISTS baseline "
                "(target TEXT, fp TEXT, PRIMARY KEY (target, fp))")
    return con


def suppressed(target: str) -> set[str]:
    con = _con()
    if con:
        rows = con.execute("SELECT fp FROM baseline WHERE target=?", (target,)).fetchall()
        con.close()
        return {r[0] for r in rows}
    return _mem.get(target, set())


def add(target: str, f: Finding) -> None:
    fp = fingerprint(f)
    con = _con()
    if con:
        con.execute("INSERT OR IGNORE INTO baseline VALUES (?,?)", (target, fp))
        con.commit()
        con.close()
    else:
        _mem.setdefault(target, set()).add(fp)


def remove(target: str, fp: str) -> None:
    con = _con()
    if con:
        con.execute("DELETE FROM baseline WHERE target=? AND fp=?", (target, fp))
        con.commit()
        con.close()
    else:
        _mem.get(target, set()).discard(fp)


def apply(target: str, findings: list[Finding]) -> list[Finding]:
    """Remove da lista os achados que estão no baseline do alvo."""
    supp = suppressed(target)
    if not supp:
        return findings
    return [f for f in findings if fingerprint(f) not in supp]
