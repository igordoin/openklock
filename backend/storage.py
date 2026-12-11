"""Armazenamento das execuções (scans de alvo e auditorias de código).

As execuções ficam em memória enquanto o processo roda. Se OPENKLOCK_DB estiver definido,
cada execução concluída também é gravada em SQLite, o que mantém o histórico entre
reinícios e permite comparar com a execução anterior do mesmo alvo.

Junto com a execução fica o registro dos eventos (etapas e mensagens), para que a linha do
tempo possa ser reaberta depois.

Nunca são gravados: a chave de API da IA, tokens de acesso a repositório e cabeçalhos de
autenticação informados para o scan.
"""

from __future__ import annotations

import json
import os
import sqlite3
from typing import Optional

from .models import Scan, ScanStatus

_scans: dict[str, Scan] = {}
# Colunas acrescentadas depois da primeira versão, com o comando que cria cada uma.
_COLUNAS = {
    "mode": "ALTER TABLE scans ADD COLUMN mode TEXT",
    "finished_at": "ALTER TABLE scans ADD COLUMN finished_at REAL",
    "counts_json": "ALTER TABLE scans ADD COLUMN counts_json TEXT",
    "data_json": "ALTER TABLE scans ADD COLUMN data_json TEXT",
    "events_json": "ALTER TABLE scans ADD COLUMN events_json TEXT",
}


def _db_path() -> Optional[str]:
    return os.getenv("OPENKLOCK_DB") or None


def _con() -> Optional[sqlite3.Connection]:
    db = _db_path()
    if not db:
        return None
    pasta = os.path.dirname(os.path.abspath(db))
    try:
        os.makedirs(pasta, exist_ok=True)
        con = sqlite3.connect(db)
    except (OSError, sqlite3.Error):
        return None
    con.execute(
        "CREATE TABLE IF NOT EXISTS scans "
        "(id TEXT PRIMARY KEY, target TEXT, created_at REAL, status TEXT, "
        " summary TEXT, findings_json TEXT)")
    # Bancos criados por versões anteriores ganham as colunas novas.
    existentes = {r[1] for r in con.execute("PRAGMA table_info(scans)")}
    for nome, comando in _COLUNAS.items():
        if nome not in existentes:
            con.execute(comando)
    return con


def _counts(scan: Scan) -> dict:
    c = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in scan.findings:
        c[f.severity.value] += 1
    return c


def summary_of(scan: Scan) -> dict:
    """Linha da lista de execuções."""
    return {"id": scan.id, "mode": scan.mode, "target": scan.target,
            "status": scan.status.value, "created_at": scan.created_at,
            "finished_at": scan.finished_at, "findings": len(scan.findings),
            "counts": _counts(scan), "profile": scan.profile}


def put(scan: Scan) -> None:
    _scans[scan.id] = scan


def get(scan_id: str) -> Optional[Scan]:
    s = _scans.get(scan_id)
    if s:
        return s
    con = _con()
    if not con:
        return None
    try:
        row = con.execute(
            "SELECT id,target,created_at,status,summary,findings_json,data_json "
            "FROM scans WHERE id=?", (scan_id,)).fetchone()
    finally:
        con.close()
    return _row_to_scan(row) if row else None


def previous(target: str, before: float, excluir: str = "") -> list[Scan]:
    """Execuções do mesmo alvo criadas antes de `before`, da mais recente para a mais
    antiga, somando as da memória e as do histórico."""
    vistas: dict[str, Scan] = {s.id: s for s in _scans.values()
                               if s.target == target and s.created_at < before
                               and s.id != excluir}
    con = _con()
    if con:
        try:
            rows = con.execute(
                "SELECT id FROM scans WHERE target=? AND created_at<? AND id<>? "
                "ORDER BY created_at DESC LIMIT 20", (target, before, excluir)).fetchall()
        except sqlite3.Error:
            rows = []
        finally:
            con.close()
        for (sid,) in rows:
            if sid not in vistas:
                s = get(sid)
                if s:
                    vistas[sid] = s
    return sorted(vistas.values(), key=lambda s: s.created_at, reverse=True)


def all_scans() -> list[Scan]:
    """Execuções em memória (as mais recentes primeiro)."""
    return sorted(_scans.values(), key=lambda s: s.created_at, reverse=True)


def list_summaries(limit: int = 100) -> list[dict]:
    """Resumo das execuções, somando as da memória e as do histórico."""
    itens = {s.id: summary_of(s) for s in _scans.values()}
    con = _con()
    if con:
        try:
            rows = con.execute(
                "SELECT id,target,created_at,status,mode,finished_at,counts_json "
                "FROM scans ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        finally:
            con.close()
        for r in rows:
            if r[0] in itens:
                continue
            try:
                counts = json.loads(r[6] or "{}")
            except ValueError:
                counts = {}
            itens[r[0]] = {"id": r[0], "target": r[1], "created_at": r[2], "status": r[3],
                           "mode": r[4] or "scan", "finished_at": r[5],
                           "findings": sum(counts.values()) if counts else 0,
                           "counts": counts, "profile": ""}
    return sorted(itens.values(), key=lambda x: x["created_at"] or 0, reverse=True)[:limit]


def persist(scan: Scan, events: list[dict] | None = None) -> None:
    con = _con()
    if not con:
        return
    try:
        con.execute(
            "INSERT OR REPLACE INTO scans (id,target,created_at,status,summary,"
            "findings_json,mode,finished_at,counts_json,data_json,events_json) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (scan.id, scan.target, scan.created_at, scan.status.value, scan.summary,
             json.dumps([f.model_dump() for f in scan.findings]), scan.mode,
             scan.finished_at, json.dumps(_counts(scan)), scan.model_dump_json(),
             json.dumps(events) if events is not None else None))
        con.commit()
    except (sqlite3.Error, ValueError):
        pass
    finally:
        con.close()


def save_events(scan_id: str, events: list[dict]) -> None:
    con = _con()
    if not con:
        return
    try:
        con.execute("UPDATE scans SET events_json=? WHERE id=?",
                    (json.dumps(events), scan_id))
        con.commit()
    except (sqlite3.Error, ValueError):
        pass
    finally:
        con.close()


def load_events(scan_id: str) -> list[dict]:
    con = _con()
    if not con:
        return []
    try:
        row = con.execute("SELECT events_json FROM scans WHERE id=?",
                          (scan_id,)).fetchone()
    except sqlite3.Error:
        return []
    finally:
        con.close()
    try:
        dados = json.loads(row[0]) if row and row[0] else []
    except ValueError:
        return []
    return dados if isinstance(dados, list) else []


def delete(scan_id: str) -> bool:
    achou = _scans.pop(scan_id, None) is not None
    con = _con()
    if con:
        try:
            cur = con.execute("DELETE FROM scans WHERE id=?", (scan_id,))
            con.commit()
            achou = achou or cur.rowcount > 0
        except sqlite3.Error:
            pass
        finally:
            con.close()
    return achou


def _row_to_scan(row) -> Scan:
    if len(row) > 6 and row[6]:
        try:
            return Scan.model_validate_json(row[6])
        except ValueError:
            pass
    from .models import Finding
    findings = [Finding(**f) for f in json.loads(row[5] or "[]")]
    return Scan(id=row[0], target=row[1], created_at=row[2],
                status=ScanStatus(row[3]), summary=row[4] or "", findings=findings)
