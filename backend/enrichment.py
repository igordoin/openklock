"""Enriquecimento e priorização de achados.

Cada CVE recebe três sinais externos:
  - EPSS: probabilidade estimada de exploração nos próximos 30 dias (FIRST.org)
  - KEV:  está na lista de vulnerabilidades exploradas ativamente (CISA)
  - exploit_public: existe PoC público conhecido

A partir disso, calcula-se um risk_score (0..100) que ordena os achados por risco real,
não só pela nota CVSS. É esse score que a tela usa na aba "Prioridade de correção".

As consultas de rede são best-effort: se a internet falhar ou a API mudar, o enriquecimento
é pulado e o scan segue com a priorização baseada em severidade e CVSS.
"""

from __future__ import annotations

import httpx

from .models import Finding, SEVERITY_WEIGHT, Severity

EPSS_API = "https://api.first.org/data/v1/epss"
KEV_FEED = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

_kev_cache: set[str] | None = None


async def _load_kev() -> set[str]:
    """Baixa e memoriza o conjunto de CVEs da lista KEV da CISA."""
    global _kev_cache
    if _kev_cache is not None:
        return _kev_cache
    try:
        async with httpx.AsyncClient(timeout=20) as client:
            r = await client.get(KEV_FEED)
            data = r.json()
        _kev_cache = {v["cveID"].upper() for v in data.get("vulnerabilities", [])}
    except Exception:
        _kev_cache = set()
    return _kev_cache


async def _epss_for(cves: list[str]) -> dict[str, float]:
    """Consulta o EPSS de uma lista de CVEs numa chamada só."""
    if not cves:
        return {}
    try:
        async with httpx.AsyncClient(timeout=20) as client:
            r = await client.get(EPSS_API, params={"cve": ",".join(cves)})
            data = r.json()
        return {row["cve"].upper(): float(row["epss"]) for row in data.get("data", [])}
    except Exception:
        return {}


def compute_risk(f: Finding) -> float:
    """Combina severidade, CVSS, EPSS, KEV e exploit público num score 0..100.

    A ideia: começar da gravidade, e deixar os sinais de exploração real empurrarem
    para cima. Uma falha "só" alta mas explorada ativamente deve passar na frente de
    uma crítica teórica sem exploit.
    """
    base = SEVERITY_WEIGHT.get(f.severity, 20)
    if f.cvss:
        base = max(base, f.cvss * 10)  # CVSS 9.8 -> 98

    # EPSS entra como multiplicador suave: até +25% quando a chance é alta.
    if f.epss is not None:
        base *= (1 + 0.25 * f.epss)

    # Sinais binários de exploração real: bônus fixos.
    if f.exploit_public:
        base += 8
    if f.kev:
        base += 15  # explorado agora: sobe forte

    # Indício de código ainda não confirmado pesa um pouco menos que o confirmado.
    if f.kind == "review" and f.confidence.value == "review":
        base *= 0.85

    return round(min(base, 100.0), 1)


async def enrich(findings: list[Finding]) -> list[Finding]:
    """Enriquece a lista inteira e recalcula o risco de cada achado."""
    cves = [f.cve.upper() for f in findings if f.cve]
    kev_set = await _load_kev()
    epss_map = await _epss_for(cves)

    for f in findings:
        if f.cve:
            cve = f.cve.upper()
            f.kev = cve in kev_set
            if cve in epss_map:
                f.epss = epss_map[cve]
        f.risk_score = compute_risk(f)

    findings.sort(key=lambda x: x.risk_score, reverse=True)
    return findings


def summarize(findings: list[Finding]) -> dict[str, int]:
    """Contagem por severidade, para os tiles da tela."""
    counts = {s.value: 0 for s in Severity}
    for f in findings:
        counts[f.severity.value] += 1
    return counts
