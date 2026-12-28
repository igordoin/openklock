"""Triagem e consolidação dos achados (Fase 4 da metodologia).

Junta o que veio de cada camada (busca por padrões, varredura de segredos, dependências,
motor e leitura pela IA), remove duplicatas, aplica o veredito da IA aos indícios, calcula
o CVSS, extrai o trecho de código do arquivo real e numera os achados (VUL-01, VUL-02...).

Regra de confiança:
  - "confirmado": a IA confirmou lendo o arquivo, ou a regra é de precisão alta;
  - "revisar": indício que ninguém confirmou (auditoria sem IA, ou arquivo que a IA não leu).
Indício que a IA leu e não confirmou sai da lista e fica registrado como descartado.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .. import cvss
from ..enrichment import compute_risk
from ..models import SEVERITY_ORDER, Confidence, Finding, Severity
from ..textutil import mascarar, sem_travessao
from . import catalog
from .llm_review import FileReview
from .patterns import Hit, dotenv_secrets, is_dotenv, redact, _JWT, jwt_role
from .workspace import SourceFile, read_text

ESFORCO = {1: "1 a 2 horas", 2: "2 a 4 horas", 3: "4 a 8 horas", 4: "2 a 4 horas",
           5: "1 a 2 horas", 6: "1 a 2 horas", 7: "2 a 4 horas", 8: "2 a 4 horas",
           9: "1 a 2 horas", 10: "1 a 4 horas", 11: "2 a 4 horas", 12: "2 a 4 horas",
           13: "4 a 8 horas", 14: "1 hora", 0: "2 a 4 horas"}
_NAO_AGRUPA = {"dep-vulneravel", "seg-ferramenta", "motor", "ia"}
_NIVEIS = ["info", "low", "medium", "high", "critical"]


@dataclass
class Outcome:
    findings: list[Finding] = field(default_factory=list)
    discarded: list[dict] = field(default_factory=list)
    not_found: list[dict] = field(default_factory=list)


# ------------------------------------------------------------------ evidência

def _mascarar_jwts(texto: str) -> str:
    def troca(m: re.Match) -> str:
        return m.group(0) if jwt_role(m.group(0)) == "anon" else mascarar(m.group(0))
    return _JWT.sub(troca, texto)


def snippet(sf: SourceFile | None, line: int, line_end: int, secrets: list[str],
            antes: int = 2, depois: int = 3, maximo: int = 16,
            todas_as_variaveis: bool = False) -> tuple[str, int]:
    """Trecho do arquivo real ao redor da linha, com segredos censurados."""
    if sf is None:
        return "", 0
    texto = read_text(sf)
    if texto is None:
        return "", 0
    linhas = texto.split("\n")
    if is_dotenv(sf.path):
        # Em arquivo .env só aparecem as linhas das variáveis, com o valor censurado.
        vars_ = dotenv_secrets(texto)
        if not todas_as_variaveis:
            vars_ = [v for v in vars_ if v[0] == line] or vars_[:1]
        saida = [linhas[l - 1].strip().replace(valor, mascarar(valor))
                 for l, _nome, valor in vars_[:12] if l <= len(linhas)]
        return _mascarar_jwts("\n".join(saida)), (vars_[0][0] if vars_ else 1)
    line = max(1, min(line, len(linhas)))
    line_end = max(line, min(line_end or line, len(linhas)))
    ini = max(1, line - antes)
    fim = min(len(linhas), max(line_end + depois, line + 1))
    if fim - ini + 1 > maximo:
        fim = ini + maximo - 1
    corpo = [l if len(l) <= 240 else l[:240] + " [...]" for l in linhas[ini - 1:fim]]
    # tira a indentação comum para o trecho caber na página
    recuo = min((len(l) - len(l.lstrip()) for l in corpo if l.strip()), default=0)
    corpo = [l[recuo:] if l.strip() else "" for l in corpo]
    while corpo and not corpo[-1].strip():
        corpo.pop()
    while corpo and not corpo[0].strip():
        corpo.pop(0)
        ini += 1
    return _mascarar_jwts(redact("\n".join(corpo), secrets)), ini


# --------------------------------------------------------------- classificação

def _conciliar(sev: str, vetor: str, da_ia: bool) -> tuple[Severity, str, float | None]:
    """Deixa severidade e CVSS coerentes entre si."""
    vetor = cvss.normalizar(vetor) or ""
    if sev == "info":
        return Severity.INFO, "", None
    if not vetor:
        vetor = cvss.VETOR_PADRAO.get(sev, "")
    nota = cvss.pontuar(vetor) if vetor else None
    if nota is None:
        return Severity(sev), "", None
    faixa = cvss.severidade(nota)
    if faixa == "info":
        faixa = "low"
    if da_ia and abs(_NIVEIS.index(faixa) - _NIVEIS.index(sev)) > 1:
        # vetor e rótulo muito distantes: vale o rótulo, com o vetor típico dele
        vetor = cvss.VETOR_PADRAO.get(sev, vetor)
        nota = cvss.pontuar(vetor)
        return Severity(sev), vetor, nota
    return Severity(faixa), vetor, nota


def _prioridade(sev: Severity) -> str:
    return {Severity.CRITICAL: "Alta", Severity.HIGH: "Alta", Severity.MEDIUM: "Média"
            }.get(sev, "Baixa")


def _fonte(source: str) -> str:
    return {"padroes": "busca por padrões", "ia": "leitura pela IA",
            "motor": "motor open-code-review", "dependencias": "análise de dependências",
            "gitleaks": "gitleaks", "trufflehog": "trufflehog", "opengrep": "Opengrep",
            "trivy": "Trivy"}.get(source, source)


def _finding(h: Hit, files: dict[str, SourceFile], secrets: dict[str, list[str]],
             confianca: Confidence, fontes: list[str]) -> Finding:
    cat = catalog.category(h.category)
    sev, vetor, nota = _conciliar(h.severity, h.vector, h.ai)
    trecho, ini = snippet(files.get(h.file), h.line, h.line_end, secrets.get(h.file, []),
                          todas_as_variaveis=h.rule_id == "seg-env-versionado")
    locais = [f"{a}:{l}" + (f" ({n})" if n else "") for a, l, n in h.occurrences
              if not (a == h.file and l == h.line)]

    if h.ai:
        descricao = h.detail
        explicacao = h.explanation or ("A leitura do arquivo confirmou o comportamento "
                                       "descrito no trecho indicado.")
        impacto = h.impact or (cat.impact if cat else "")
        recs = h.recommendations or ([h.fix] if h.fix else [])
        nota_iniciante = h.beginner or (cat.beginner if cat else "")
    else:
        descricao = h.detail
        if h.note:
            descricao = f"{descricao} {h.note}".strip()
        if confianca == Confidence.CONFIRMED:
            explicacao = ("O padrão identificado no trecho caracteriza a falha por si só, "
                          "sem depender do restante do arquivo.")
        else:
            explicacao = ("O trecho corresponde ao padrão descrito. A exploração depende do "
                          "contexto de uso e requer confirmação pela leitura do código.")
        if h.source == "trivy":
            explicacao = ("A configuração foi verificada pelo Trivy no arquivo indicado e não "
                          "segue a prática recomendada.")
        if h.source == "motor":
            explicacao = ("Apontamento do motor de revisão automatizada, ainda não "
                          "confirmado pela leitura do código.")
        impacto = cat.impact if cat else ("O impacto depende do dado e da função "
                                          "alcançados pelo trecho.")
        recs = [h.fix] if h.fix else []
        nota_iniciante = cat.beginner if cat else ""

    f = Finding(
        kind="review", title=sem_travessao(h.title), severity=sev,
        url=f"{h.file}:{h.line}", host=h.file, cvss=nota, cvss_vector=vetor,
        cve=h.cve or None, cwe=h.cwe or (cat.cwe if cat else ""),
        owasp=h.owasp or (cat.owasp if cat else ""),
        tags=[t for t in (cat.key if cat else "", h.rule_id if h.rule_id != "ia" else "",
                          "dev" if "desenvolvimento" in h.note else "") if t],
        description=sem_travessao(descricao), evidence=trecho,
        remediation=sem_travessao(recs[0]) if recs else "",
        beginner_note=sem_travessao(nota_iniciante),
        file=h.file, line=h.line, line_end=h.line_end or h.line,
        category=cat.number if cat else 0,
        category_name=cat.name if cat else "Outros",
        evidence_label=(f"Trecho vulnerável ({h.file}:{h.line})" if trecho else ""),
        evidence_line=ini or None, locations=locais[:200],
        explanation=sem_travessao(explicacao), impact=sem_travessao(impacto),
        recommendations=[sem_travessao(r) for r in recs],
        fix_priority=h.priority or _prioridade(sev),
        fix_effort=sem_travessao(h.effort) or ESFORCO.get(h.category, "2 a 4 horas"),
        confidence=confianca, sources=fontes)
    f.risk_score = compute_risk(f)
    return f


# -------------------------------------------------------------------- triagem

def consolidate(hits: list[Hit], reviews: list[FileReview], files: dict[str, SourceFile],
                secrets: dict[str, list[str]], project_verdicts: list[dict] | None = None,
                ai_ran: bool = False) -> Outcome:
    out = Outcome()
    lidos = {r.path for r in reviews if r.ok}
    da_ia: dict[str, list[Hit]] = {}
    descartes: dict[str, list[dict]] = {}
    for r in reviews:
        if r.ok:
            da_ia[r.path] = list(r.hits)
            descartes[r.path] = list(r.discarded)
    veredito = {v["regra"]: v for v in (project_verdicts or []) if v.get("regra")}
    absorvidos: dict[int, set[str]] = {}      # id do achado da IA -> fontes que ele cobre
    titulos = {h.rule_id: h.title for h in hits}

    def coberto_pela_ia(h: Hit, arquivo: str, linha: int) -> Hit | None:
        candidatos = da_ia.get(arquivo, [])
        for a in candidatos:        # a IA citou a regra
            if a.confirms == h.rule_id and (abs(a.line - linha) <= 8 or sum(
                    1 for x in candidatos if x.confirms == h.rule_id) == 1):
                return a
        for a in candidatos:        # mesma categoria, praticamente a mesma linha
            if a.category == h.category and h.category and abs(a.line - linha) <= 3:
                return a
        return None

    def descartado(h: Hit, arquivo: str, linha: int) -> str | None:
        for d in descartes.get(arquivo, []):
            if d["regra"] == h.rule_id and (not d["linha"] or abs(d["linha"] - linha) <= 8):
                return d["motivo"] or "Descartado na leitura do arquivo."
        return None

    restantes: list[Hit] = []
    for h in hits:
        if h.project:
            v = veredito.get(h.rule_id)
            if v is not None and not v["confirmado"]:
                out.discarded.append({"regra": h.rule_id, "titulo": h.title,
                                      "arquivo": h.file, "linha": h.line,
                                      "motivo": v["motivo"] or "Não confirmado na análise "
                                                               "do projeto."})
                continue
            if v is not None and v["confirmado"]:
                h.confirmed = True
                h.source = h.source if h.source != "padroes" else "padroes+ia"
            restantes.append(h)
            continue
        ocorrencias = h.occurrences or [(h.file, h.line, "")]
        manter = []
        for arq, linha, nota in ocorrencias:
            if arq not in lidos:
                manter.append((arq, linha, nota))
                continue
            dono = coberto_pela_ia(h, arq, linha)
            if dono is not None:
                absorvidos.setdefault(id(dono), set()).add(h.source)
                continue
            motivo = descartado(h, arq, linha)
            if motivo is None and h.confirmed:
                manter.append((arq, linha, nota))      # regra de precisão alta permanece
                continue
            out.discarded.append({
                "regra": h.rule_id, "titulo": h.title, "arquivo": arq, "linha": linha,
                "motivo": motivo or "Não confirmado na leitura do arquivo pela IA."})
        if not manter:
            continue
        h.file, h.line = manter[0][0], manter[0][1]
        if h.occurrences:
            h.occurrences = manter
            h.line_end = h.line
        restantes.append(h)

    # Indícios da mesma regra viram um achado só, com a lista de ocorrências.
    grupos: dict[tuple, list[Hit]] = {}
    for h in restantes:
        chave = (h.rule_id, h.title if h.rule_id in _NAO_AGRUPA else "",
                 f"{h.file}:{h.line}" if h.rule_id in _NAO_AGRUPA else "")
        grupos.setdefault(chave, []).append(h)
    for grupo in grupos.values():
        grupo.sort(key=lambda h: (not h.confirmed, -SEVERITY_ORDER[Severity(h.severity)],
                                  is_dotenv(h.file), h.file, h.line))
        principal = grupo[0]
        todas: list[tuple[str, int, str]] = []
        for h in grupo:
            for o in (h.occurrences or [(h.file, h.line, "")]):
                if (o[0], o[1]) not in {(t[0], t[1]) for t in todas}:
                    todas.append(o)
        if len(todas) > 1:
            principal.occurrences = todas
        fontes = sorted({_fonte(s) for h in grupo for s in h.source.split("+")})
        confianca = Confidence.CONFIRMED if principal.confirmed else Confidence.REVIEW
        out.findings.append(_finding(principal, files, secrets, confianca, fontes))

    # Achados da leitura pela IA. Dois achados no mesmo ponto do arquivo viram um só
    # (acontece quando o motor e a busca por padrões apontam a mesma linha).
    for path, lista in da_ia.items():
        vistos: list[Hit] = []
        for a in sorted(lista, key=lambda x: (x.confirms == "motor", x.line)):
            igual = next((v for v in vistos if abs(v.line - a.line) <= 2 and (
                v.category == a.category or a.confirms == "motor")), None)
            if igual is not None:
                absorvidos.setdefault(id(igual), set()).update(absorvidos.get(id(a), ()))
                if a.confirms == "motor":
                    absorvidos[id(igual)].add("motor")
                continue
            vistos.append(a)
        for a in vistos:
            fontes = sorted({_fonte("ia")} | {_fonte(s) for s in absorvidos.get(id(a), ())})
            out.findings.append(_finding(a, files, secrets, Confidence.CONFIRMED, fontes))

    out.findings.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], -f.risk_score, f.url))
    for d in out.discarded:
        d["titulo"] = d.get("titulo") or titulos.get(d["regra"], d["regra"])

    # Categorias verificadas sem achado.
    com_achado = {f.category for f in out.findings}
    for cat in catalog.CATALOG:
        if cat.number in com_achado:
            continue
        verificado = re.split(r"(?<=[.])\s", cat.description, maxsplit=1)[0]
        descartados_cat = [d for d in out.discarded
                           if catalog.ALL_RULES.get(d["regra"], (None,))[0] is cat]
        if descartados_cat:
            motivo = (f"{len(descartados_cat)} indício(s) descartado(s) na leitura do "
                      f"código. {descartados_cat[0]['motivo']}")
        elif ai_ran:
            motivo = ("Nenhuma ocorrência confirmada nos arquivos analisados (busca por "
                      "padrões e leitura pela IA).")
        else:
            motivo = ("A busca por padrões não apontou ocorrências. A leitura do código "
                      "pela IA não foi realizada nesta execução.")
        out.not_found.append({"vetor": cat.name, "testado": verificado, "motivo": motivo,
                              "categoria": cat.number})
    return out


def number(findings: list[Finding]) -> list[Finding]:
    """Ordena por severidade e risco e atribui os identificadores VUL-01, VUL-02..."""
    findings.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], -f.risk_score, f.url))
    for i, f in enumerate(findings, 1):
        f.vid = f"VUL-{i:02d}"
    return findings
