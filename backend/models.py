"""Esquemas de dados do OpenKlock.

Tudo o que trafega entre o backend e a interface passa por aqui. Um achado (Finding) tem
sempre o mesmo formato, venha ele do scan de um alvo ou da auditoria de código: assim a
mesma tela, o mesmo relatório e a mesma priorização servem aos dois modos.
"""

from __future__ import annotations

import time
import uuid
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


# Rótulos de severidade usados no relatório.
SEVERITY_LABEL = {
    Severity.CRITICAL: "Crítico",
    Severity.HIGH: "Alto",
    Severity.MEDIUM: "Médio",
    Severity.LOW: "Baixo",
    Severity.INFO: "Informativo",
}
SEVERITY_ORDER = {Severity.CRITICAL: 5, Severity.HIGH: 4, Severity.MEDIUM: 3,
                  Severity.LOW: 2, Severity.INFO: 1}

# Peso de cada severidade no cálculo de risco. Serve de base; EPSS e KEV ajustam.
SEVERITY_WEIGHT = {
    Severity.CRITICAL: 90,
    Severity.HIGH: 70,
    Severity.MEDIUM: 45,
    Severity.LOW: 25,
    Severity.INFO: 5,
}


def severity_from_label(texto: str) -> Severity:
    """Converte 'Crítico', 'alta', 'high', 'moderate' etc. para o enum interno."""
    t = (texto or "").strip().lower()
    t = (t.replace("í", "i").replace("é", "e").replace("á", "a"))
    if t.startswith(("crit",)):
        return Severity.CRITICAL
    if t.startswith(("alt", "high", "error")):
        return Severity.HIGH
    if t.startswith(("med", "moder", "warn")):
        return Severity.MEDIUM
    if t.startswith(("baix", "low", "note")):
        return Severity.LOW
    return Severity.INFO


class Confidence(str, Enum):
    CONFIRMED = "confirmed"   # confirmado no código, reproduzido ou visto por 2+ fontes
    REVIEW = "review"         # indício de uma fonte, revisar manualmente


class Finding(BaseModel):
    """Um achado normalizado, pronto para a tela e para o relatório."""

    id: str = Field(default_factory=lambda: uuid.uuid4().hex[:12])
    kind: str = "scan"            # "scan" (alvo em execução) ou "review" (código)
    vid: str = ""                 # identificador no relatório: VUL-01, VUL-02, ...
    title: str
    severity: Severity
    url: str = ""                 # URL do alvo ou "arquivo:linha" na auditoria de código
    host: str = ""                # host do alvo ou caminho do arquivo

    cvss: Optional[float] = None
    cvss_vector: str = ""
    cve: Optional[str] = None
    cwe: str = ""                 # ex.: "CWE-89: SQL Injection"
    owasp: str = ""               # ex.: "A03:2021 - Injection"
    tags: list[str] = Field(default_factory=list)

    description: str = ""         # mecanismo técnico da falha
    evidence: str = ""            # saída de ferramenta ou trecho de código vulnerável
    remediation: str = ""         # correção resumida
    beginner_note: str = ""       # explicação em linguagem simples

    # Campos da auditoria de código (ficam vazios no scan de alvo).
    file: str = ""
    line: Optional[int] = None
    line_end: Optional[int] = None
    category: int = 0             # número da categoria no catálogo (1 a 14); 0 = fora dele
    category_name: str = ""
    evidence_label: str = ""      # rótulo do trecho: "Trecho vulnerável (arquivo:linha)"
    evidence_line: Optional[int] = None   # número da primeira linha do trecho exibido
    locations: list[str] = Field(default_factory=list)   # demais ocorrências (arquivo:linha)
    explanation: str = ""         # por que o trecho é explorável
    impact: str = ""              # impacto ao negócio
    recommendations: list[str] = Field(default_factory=list)
    fix_priority: str = ""        # Alta | Média | Baixa
    fix_effort: str = ""          # tempo estimado

    # Testes ativos mexem no alvo (escrita, payloads). Passivos só observam.
    active_test: bool = False

    confidence: Confidence = Confidence.REVIEW
    sources: list[str] = Field(default_factory=list)  # ferramentas/camadas que apontaram
    # Camadas de validação (auditoria de código):
    #   checks: conferência automática, sem IA {"arquivo": bool, "linha": bool, "trecho": bool}
    #   validation: segunda leitura que tenta derrubar o achado
    #     {"verdict": "confirmado" | "precisa_validar" | "nao_contestado",
    #      "reason": "...", "pending": "fato que falta verificar"}
    checks: dict = Field(default_factory=dict)
    validation: dict = Field(default_factory=dict)

    # Situação informada por quem usa a ferramenta: "" (em aberto), "corrigido" ou "falso".
    triage: str = ""

    # Enriquecimento (preenchido depois, em enrichment.py).
    epss: Optional[float] = None       # 0..1, probabilidade de exploração
    kev: bool = False                  # está na lista de exploração ativa da CISA
    exploit_public: bool = False       # existe PoC público
    risk_score: float = 0.0            # score final de priorização (0..100)

    # Prova visual (screenshot do host), nome do arquivo servido pelo backend.
    screenshot: Optional[str] = None


class ScanStatus(str, Enum):
    QUEUED = "queued"
    RUNNING = "running"
    DONE = "done"
    ERROR = "error"
    CANCELLED = "cancelled"


class Scan(BaseModel):
    """Uma execução da auditoria de código."""

    id: str = Field(default_factory=lambda: uuid.uuid4().hex[:12])
    mode: str = "scan"             # "scan" ou "review"
    target: str                    # domínio do alvo ou rótulo do repositório
    status: ScanStatus = ScanStatus.QUEUED
    created_at: float = Field(default_factory=time.time)
    finished_at: Optional[float] = None
    progress: float = 0.0
    findings: list[Finding] = Field(default_factory=list)
    surface: dict[str, int] = Field(default_factory=dict)   # subdomínios, portas, etc.
    stages: list[str] = Field(default_factory=list)         # etapas do pipeline, em ordem
    active_tests: bool = False
    summary: str = ""              # resumo executivo (gerado ao final)
    conclusion: str = ""           # conclusão do relatório
    ai_provider: str = "rules"     # qual camada de IA foi usada
    ai_model: str = ""
    ai_usage: dict = Field(default_factory=dict)   # chamadas e tokens consumidos
    profile: str = "completo"      # perfil de scan (rapido/completo/fundo)
    authenticated: bool = False    # se o scan usou credenciais
    error: str = ""

    # Campos da auditoria de código.
    source: str = ""               # de onde veio o código (URL, pasta, arquivo enviado)
    ref: str = ""                  # branch, tag ou commit revisado
    diff_base: str = ""            # base do diff, quando a revisão é só das mudanças
    owner: str = ""                # responsável pelo código (de quem é)
    authorization: str = ""        # registro da autorização informada
    stack: dict = Field(default_factory=dict)       # linguagens, frameworks, BaaS, plataforma
    files_total: int = 0
    files_reviewed: int = 0
    files: list[dict] = Field(default_factory=list)       # arquivos com achado ou lidos pela IA
    not_found: list[dict] = Field(default_factory=list)   # verificações sem achado confirmado
    discarded: list[dict] = Field(default_factory=list)   # indícios descartados na triagem

    # Comuns aos dois modos, usados no relatório.
    attack_chain: list[dict] = Field(default_factory=list)   # [{passo, descricao}]
    limitations: list[str] = Field(default_factory=list)     # o que não pôde ser verificado
    tools_used: list[str] = Field(default_factory=list)      # camadas e ferramentas que rodaram
    # Comparação com a auditoria anterior do mesmo projeto (ver comparison.py).
    comparison: dict = Field(default_factory=dict)
    # Mapa do projeto e cobertura (ver review/mapa.py), guias por tecnologia aplicados
    # (review/guias.py) e rascunho do modelo de ameaças (review/ameacas.py).
    project_map: dict = Field(default_factory=dict)
    coverage: dict = Field(default_factory=dict)
    guides: list[dict] = Field(default_factory=list)
    threat_model: dict = Field(default_factory=dict)


# ---- Eventos enviados pelo WebSocket ----
# A interface reage a cada um deles. Mantidos simples (dict), não validados no envio.

def ev_meta(scan: Scan, groups: Optional[list] = None) -> dict:
    """Primeiro evento: diz à interface o modo e as etapas que vão aparecer.

    groups marca onde cada grupo de etapas começa: [[índice, título], ...].
    """
    return {"type": "meta", "mode": scan.mode, "target": scan.target,
            "stages": scan.stages, "scan_id": scan.id, "profile": scan.profile,
            "source": scan.source, "groups": groups or []}


def ev_log(tool: str, message: str, kind: str = "info") -> dict:
    return {"type": "log", "tool": tool, "message": message, "kind": kind}


def ev_stage(name: str, state: str, count: Optional[int] = None,
             unit: str = "") -> dict:
    # state: "start" | "done" | "skipped"
    return {"type": "stage", "name": name, "state": state, "count": count, "unit": unit}


def ev_progress(value: float) -> dict:
    return {"type": "progress", "value": round(value, 1)}


def ev_surface(surface: dict) -> dict:
    return {"type": "surface", "surface": surface}


def ev_stack(stack: dict) -> dict:
    return {"type": "stack", "stack": stack}


def ev_files(files: list[dict]) -> dict:
    """Arquivos analisados na auditoria de código (aba Arquivos)."""
    return {"type": "files", "files": files}


def ev_finding(finding: Finding) -> dict:
    return {"type": "finding", "finding": finding.model_dump()}


def ev_replace(findings: list[Finding]) -> dict:
    """Substitui a lista de achados pela versão final (deduplicada e numerada)."""
    return {"type": "replace", "findings": [f.model_dump() for f in findings]}


def ev_extra(chave: str, valor) -> dict:
    """Dado complementar da auditoria (mapa do projeto, guias, cobertura, ameaças)."""
    return {"type": "extra", "key": chave, "value": valor}


def ev_usage(usage: dict) -> dict:
    return {"type": "usage", "usage": usage}


def ev_summary(text: str, provider: str) -> dict:
    return {"type": "summary", "text": text, "provider": provider}


def ev_done(scan: Scan) -> dict:
    return {"type": "done", "scan_id": scan.id, "total": len(scan.findings),
            "status": scan.status.value, "error": scan.error}
