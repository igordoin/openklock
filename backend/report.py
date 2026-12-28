"""Relatórios de uma execução.

Todos os formatos saem do mesmo findings.json (ver findings_json.py), na ordem de seções
de um relatório profissional de teste de intrusão:

  Capa; Informações do Relatório; 1 Sumário Executivo; 2 Escopo e Metodologia;
  3 Superfície de Ataque Mapeada; 4 Resumo das Vulnerabilidades; 5 Cadeia de Ataque;
  6 Evidências e Recomendações; 7 Testes Realizados Sem Exploração Confirmada;
  8 Plano de Remediação Priorizado; 9 Conclusão.

Formatos:
  - HTML: documento único, sem dependência externa, legível no celular e pronto para
    impressão.
  - PDF: o mesmo HTML impresso pelo Chromium em modo headless.
  - DOCX: editável no Word e no Google Docs.
  - Markdown: mesma estrutura, para colar em issue, wiki ou pull request.
  - findings.json, SARIF 2.1.0 (GitHub code scanning e CI) e CSV.

Blocos de código e de saída de ferramenta aparecem em fundo claro, com rótulo em prosa e
a interpretação logo abaixo.

Segurança: o relatório exibe conteúdo que veio do código ou do alvo analisado. Tudo é
escapado, o HTML não tem script e carrega uma política de conteúdo que bloqueia script e
qualquer requisição externa.
"""

from __future__ import annotations

import asyncio
import base64
import csv
import glob
import html
import re
import io
import json
import os
import shutil
import tempfile
from pathlib import Path

from . import REPO_URL, __version__, findings_json
from .models import Scan

ROOT = Path(__file__).resolve().parent.parent
ORDEM = ["Crítico", "Alto", "Médio", "Baixo", "Informativo"]
COR = {"Crítico": "#a3261d", "Alto": "#c4561a", "Médio": "#9a7410", "Baixo": "#2f6aa3",
       "Informativo": "#6b6a63"}
TITULO_7 = "Testes Realizados Sem Exploração Confirmada"


# ------------------------------------------------------------------ utilidades

def chromium_candidates() -> list[str]:
    """Navegadores capazes de imprimir o relatório, do mais ao menos indicado.

    O "headless shell" vem primeiro: é o binário feito para rodar sem interface e o que
    se comporta de forma mais previsível em contêiner.
    """
    achados: list[str] = []

    def incluir(caminho: str | None) -> None:
        if caminho and Path(caminho).exists() and caminho not in achados:
            achados.append(caminho)

    incluir(os.getenv("OPENKLOCK_CHROMIUM"))
    bases = [os.getenv("PLAYWRIGHT_BROWSERS_PATH") or "",
             str(Path.home() / ".cache" / "ms-playwright"), "/opt/pw-browsers"]
    for nome in ("chrome-headless-shell", "chromium-headless-shell", "headless_shell"):
        incluir(shutil.which(nome))
    for base in bases:
        if base:
            for padrao in ("chromium_headless_shell-*/chrome-*/chrome-headless-shell",
                           "chromium_headless_shell-*/chrome-*/headless_shell"):
                for c in sorted(glob.glob(str(Path(base) / padrao)), reverse=True)[:1]:
                    incluir(c)
    for nome in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable",
                 "chrome"):
        incluir(shutil.which(nome))
    for base in bases:
        if base:
            for padrao in ("chromium-*/chrome-linux*/chrome",
                           "chromium-*/chrome-mac*/Chromium.app/Contents/MacOS/Chromium"):
                for c in sorted(glob.glob(str(Path(base) / padrao)), reverse=True)[:1]:
                    incluir(c)
    incluir("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
    return achados


def find_chromium() -> str | None:
    """Localiza um Chromium para gerar o PDF e as capturas de tela."""
    candidatos = chromium_candidates()
    return candidatos[0] if candidatos else None


def sem_sandbox() -> bool:
    """O sandbox do Chromium não sobe como root nem, em geral, dentro de contêiner (onde o
    próprio contêiner é o isolamento). Fora desses casos ele fica ligado."""
    return (hasattr(os, "geteuid") and os.geteuid() == 0) or Path("/.dockerenv").exists() \
        or os.getenv("OPENKLOCK_CHROMIUM_NO_SANDBOX") == "1"


def chromium_args(binario: str, sandbox: bool | None = None) -> list[str]:
    """Opções comuns para rodar o Chromium sem interface, em contêiner e sem rede."""
    if sandbox is None:
        sandbox = not sem_sandbox()
    args = [binario, "--disable-gpu", "--disable-dev-shm-usage",
            "--disable-extensions", "--disable-background-networking", "--no-first-run",
            "--disable-component-update", "--disable-sync", "--hide-scrollbars"]
    if not sandbox:
        args.insert(1, "--no-sandbox")
    if "headless" not in Path(binario).name.replace("_", "-"):
        args.insert(1, "--headless=new")
    return args


def docx_available() -> bool:
    try:
        import docx  # noqa: F401
        return True
    except Exception:
        return False


def formats_available() -> list[str]:
    formatos = ["HTML", "Markdown", "findings.json", "SARIF", "CSV"]
    if docx_available():
        formatos.insert(1, "DOCX")
    if find_chromium():
        formatos.insert(1, "PDF")
    return formatos


def _contagem(vulns: list[dict]) -> dict[str, list[dict]]:
    por = {s: [] for s in ORDEM}
    for v in vulns:
        por.setdefault(v["severidade"], []).append(v)
    return por


def _titulo_documento(d: dict) -> str:
    return ("Relatório de Revisão de Código" if d["openklock"]["modo"] == "review"
            else "Relatório de Teste de Segurança")


def _linhas_capa(d: dict) -> list[tuple[str, str]]:
    """Campos da capa, iguais em todos os formatos."""
    m, ok = d["meta"], d["openklock"]
    linhas = [("Tipo de teste", m["tipo_teste"])]
    if ok.get("proprietario"):
        linhas.append(("Proprietário do código", ok["proprietario"]))
    linhas.append(("Realizado por", ok.get("realizado_por") or "OpenKlock"))
    linhas += [("Data de execução", m["data_execucao"]), ("Ambiente", m["ambiente"])]
    return linhas


def _linhas_ficha(v: dict, review: bool) -> list[tuple[str, str]]:
    """Ficha de cada vulnerabilidade. Na auditoria de código, o local é um arquivo e
    não há autenticação a informar."""
    linhas = [("Status", v["status"]), ("CVSS v3.1", v["cvss"]), ("CWE", v["cwe"]),
              ("OWASP", v["owasp"])]
    if review:
        linhas += [("Arquivo", v["endpoint"]), ("Projeto", v["escopo"])]
        if v.get("validacao"):
            linhas.append(("Validação", v["validacao"]))
        return linhas
    return linhas + [("Endpoint", v["endpoint"]), ("Autenticação", v["autenticacao"]),
                     ("Escopo", v["escopo"])]


def _emissor(d: dict) -> str:
    return d["openklock"].get("emissor") or "OpenKlock"


def _plano(vulns: list[dict]) -> list[dict]:
    ordem = {"Alta": 0, "Média": 1, "Baixa": 2}
    return sorted(vulns, key=lambda v: (ordem.get(v["remediacao"]["prioridade"], 3), v["id"]))


def to_json(scan: Scan) -> str:
    return json.dumps(findings_json.build(scan), ensure_ascii=False, indent=2)


# ------------------------------------------------------------------- CSV / SARIF

def to_csv(scan: Scan) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "severidade", "titulo", "local", "cvss", "cwe", "owasp", "categoria",
                "confianca", "risco", "cve", "kev", "prioridade", "tempo_estimado"])
    for f in scan.findings:
        w.writerow([f.vid, f.severity.value, _csv_seguro(f.title), _csv_seguro(f.url or f.host),
                    f.cvss if f.cvss is not None else "", f.cwe, f.owasp, f.category_name,
                    f.confidence.value, f.risk_score, f.cve or "", f.kev, f.fix_priority,
                    f.fix_effort])
    return buf.getvalue()


def _csv_seguro(valor: str) -> str:
    """Evita que uma célula seja interpretada como fórmula ao abrir em planilha."""
    v = str(valor or "")
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v


def to_sarif(scan: Scan) -> str:
    """Relatório SARIF 2.1.0, aceito pelo GitHub code scanning e por pipelines de CI."""
    regras, resultados, vistas = [], [], set()
    for f in scan.findings:
        regra = next((t for t in f.tags if "-" in t and t != "possivel-fp"), None) \
            or f.cve or f.vid or f.title[:60]
        if regra not in vistas:
            vistas.add(regra)
            regras.append({
                "id": regra, "name": f.title[:120],
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.description or f.title},
                "help": {"text": "; ".join(f.recommendations) or f.remediation or f.title},
                "helpUri": REPO_URL,
                "properties": {"security-severity": f"{f.cvss or 0:.1f}",
                               "tags": ["security"] + [t for t in (f.cwe.split(":")[0],
                                                                   f.category_name) if t]},
            })
        nivel = {"critical": "error", "high": "error", "medium": "warning",
                 "low": "note", "info": "note"}[f.severity.value]
        if f.kind == "review" and f.file:
            local = {"physicalLocation": {
                "artifactLocation": {"uri": f.file},
                "region": {"startLine": max(1, f.line or 1),
                           "endLine": max(f.line or 1, f.line_end or f.line or 1)}}}
        else:
            local = {"physicalLocation": {
                "artifactLocation": {"uri": f.url or f"https://{f.host}"}}}
        resultados.append({
            "ruleId": regra, "level": nivel,
            "message": {"text": f"{f.title}. {f.description}".strip()[:1000]},
            "locations": [local],
            "properties": {"id": f.vid, "risk_score": f.risk_score, "kev": f.kev,
                           "confidence": f.confidence.value},
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "OpenKlock", "version": __version__,
                                      "informationUri": REPO_URL, "rules": regras}},
                  "results": resultados}],
    }
    return json.dumps(sarif, ensure_ascii=False, indent=2)


# --------------------------------------------------------------------- Markdown

def _md(texto) -> str:
    """Texto para célula ou parágrafo Markdown (sem quebrar tabelas nem abrir HTML)."""
    t = " ".join(str(texto or "").split())
    return t.replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;")


def _cerca(codigo: str) -> str:
    cerca = "```"
    while cerca in codigo:
        cerca += "`"
    return f"{cerca}\n{codigo}\n{cerca}"


def _extras(d: dict) -> dict:
    """Mapa, cobertura, guias e modelo de ameaças, prontos para qualquer formato."""
    ok = d["openklock"]
    mapa = ok.get("mapa") or {}
    cob = ok.get("cobertura") or {}
    mod = ok.get("modelo_ameacas") or {}
    entradas = [[f"{e['metodo']} {e['caminho']}", f"{e['arquivo']}:{e['linha']}",
                 e["protecao"]] for e in (mapa.get("entradas") or [])[:40]]
    camadas = [[c["camada"], "executada" if c["rodou"] else "não executada",
                "" if c.get("arquivos") is None else str(c["arquivos"])]
               for c in cob.get("camadas") or []]
    ameacas = [[a["tipo"], a["ameaca"], a["onde"],
                a["situacao"] + (f" ({', '.join(a['achados'])})" if a["achados"] else ""),
                a["verificar"]] for a in mod.get("ameacas") or []]
    fronteiras = [[fr["de"], fr["para"], fr["por"]] for fr in mod.get("fronteiras") or []]
    return {"entradas": entradas, "total_entradas": len(mapa.get("entradas") or []),
            "componentes": [[c["nome"], str(c["total"])] for c in mapa.get("componentes")
                            or []],
            "camadas": camadas, "lacunas": list(cob.get("lacunas") or []),
            "cobertura_texto": (
                f"Foram analisados {cob.get('analisados', 0)} arquivos, dos quais "
                f"{cob.get('arquivos_codigo', 0)} de código e {cob.get('lidos_ia', 0)} lidos "
                f"por inteiro pela IA; {cob.get('fora', 0)} ficaram fora por serem binários, "
                "grandes ou ignorados pelo projeto.") if cob else "",
            "guias": [g["titulo"] for g in ok.get("guias") or []],
            "ativos": list(mod.get("ativos") or []), "atores": list(mod.get("atores") or []),
            "fronteiras": fronteiras, "ameacas": ameacas}


TITULO_APENDICE = "Apêndice A. Modelo de Ameaças (Rascunho)"
TEXTO_APENDICE = ("Rascunho no formato STRIDE, montado a partir do mapa do projeto e dos "
                  "achados desta auditoria. Serve de ponto de partida para a equipe revisar "
                  "e completar; não substitui a análise de arquitetura.")


def to_markdown(scan: Scan) -> str:
    d = findings_json.build(scan)
    m, vulns, ok = d["meta"], d["vulnerabilidades"], d["openklock"]
    review = ok["modo"] == "review"
    L: list[str] = []
    a = L.append
    a(f"# {_titulo_documento(d)}: {_md(m['empresa'])}\n")
    a("| | |\n| --- | --- |")
    for rotulo, valor in _linhas_capa(d):
        a(f"| {rotulo} | {_md(valor)} |")
    a("\n## Informações do Relatório\n\n| | |\n| --- | --- |")
    for rotulo, chave in (("Data de elaboração", "data_elaboracao"),
                          ("Tipo de relatório", "tipo_relatorio"), ("Versão", "versao"),
                          ("Classificação", "classificacao_detalhe")):
        a(f"| {rotulo} | {_md(m[chave])} |")

    a("\n## 1. Sumário Executivo\n")
    a(d["sumario_executivo"] or "Sumário não disponível.")
    a("\n### 1.1 Resumo de Vulnerabilidades Encontradas\n")
    a("| Severidade | Quantidade | IDs | Status |\n| --- | --- | --- | --- |")
    for sev, itens in _contagem(vulns).items():
        if itens:
            status = ", ".join(sorted({v["status"] for v in itens}))
            a(f"| {sev} | {len(itens)} | {', '.join(v['id'] for v in itens)} | {status} |")
    if not vulns:
        a("| Nenhuma | 0 | | |")

    e = d["escopo"]
    a("\n## 2. Escopo e Metodologia\n\n### 2.1 Escopo do Teste\n")
    a(_md(e["texto"]) + "\n\n| | |\n| --- | --- |")
    if review:
        a(f"| Repositório | {_md(e.get('repositorio'))} |")
        a(f"| Referência | {_md(e.get('referencia'))} |")
        a(f"| Stack | {_md(e['infraestrutura'])} |")
        a(f"| Arquivos | {_md(e['subdominios_testados'])} |")
        if e.get("autorizacao"):
            a(f"| Autorização | {_md(e['autorizacao'])} |")
    else:
        a(f"| Domínios | {_md(', '.join(e['dominios']))} |")
        a(f"| Subdomínios | {_md(e['subdominios_testados'])} |")
    a(f"| Tipo de teste | {_md(e['tipo_teste'])} |")
    a(f"| Período | {_md(e['periodo'])} |")
    a(f"| Fora do escopo | {_md('; '.join(e['fora_escopo']))} |")
    if ok["limitacoes"]:
        a("\nLimitações desta execução:\n")
        L.extend(f"- {_md(x)}" for x in ok["limitacoes"])
    met = d["metodologia"]
    a("\n### 2.2 Metodologia Utilizada\n")
    a(_md(met["descricao"]) + "\n\n| Fase | Nome | Descrição |\n| --- | --- | --- |")
    for f in met["fases"]:
        a(f"| {f['fase']} | {_md(f['nome'])} | {_md(f['descricao'])} |")
    if met["ferramentas"]:
        a("\nCamadas e ferramentas executadas: " + _md("; ".join(met["ferramentas"])) + ".")
    x = _extras(d)
    if x["guias"]:
        a("\nGuias de revisão aplicados à stack: " + _md(", ".join(x["guias"])) + ".")

    s = d["superficie"]
    a("\n## 3. Superfície de Ataque Mapeada\n")
    a(_md(s["texto"]))
    if s["fingerprinting"]:
        a("\n### 3.2 Fingerprinting de Tecnologias\n\n| Categoria | Detalhe |\n| --- | --- |")
        for f in s["fingerprinting"]:
            a(f"| {_md(f['categoria'])} | {_md(f['detalhe'])} |")
    if review and s.get("arquivos"):
        a("\n### 3.3 Arquivos com Achados\n\n| Arquivo | Lado | Achados |\n| --- | --- | --- |")
        for f in s["arquivos"]:
            a(f"| `{_md(f['arquivo'])}` | {_md(f['lado'])} | {f['achados']} |")
    elif s["subdominios"]:
        a("\n### 3.3 Enumeração de Subdomínios\n\n| Subdomínio | Situação |\n| --- | --- |")
        for f in s["subdominios"]:
            a(f"| {_md(f['subdominio'])} | {_md(f['tecnologia'])} |")
    if review and x["entradas"]:
        a(f"\n### 3.4 Pontos de Entrada\n\n{x['total_entradas']} ponto(s) de entrada "
          "identificados no código. A coluna de proteção é um indício de leitura.\n")
        a("| Entrada | Local | Proteção |\n| --- | --- | --- |")
        for e1, e2, e3 in x["entradas"]:
            a(f"| `{_md(e1)}` | `{_md(e2)}` | {_md(e3)} |")
    if review and x["camadas"]:
        a(f"\n### 3.5 Cobertura da Auditoria\n\n{_md(x['cobertura_texto'])}\n")
        a("| Camada | Situação | Arquivos |\n| --- | --- | --- |")
        for c1, c2, c3 in x["camadas"]:
            a(f"| {_md(c1)} | {c2} | {c3} |")
        if x["lacunas"]:
            a("\nO que ficou de fora ou merece atenção:\n")
            L.extend(f"- {_md(l)}" for l in x["lacunas"])

    a("\n## 4. Resumo das Vulnerabilidades\n")
    a("| Vulnerabilidade | Criticidade | Impacto ao Negócio |\n| --- | --- | --- |")
    for v in vulns:
        a(f"| {v['id']}: {_md(v['nome'])} | {v['severidade']} | {_md(v['impacto_resumo'])} |")
    if not vulns:
        a("| Nenhuma vulnerabilidade registrada | | |")

    a("\n## 5. Cadeia de Ataque\n")
    if d["cadeia_ataque"]:
        for i, c in enumerate(d["cadeia_ataque"], 1):
            a(f"**Passo {i}: {_md(c['passo'])}**\n\n{_md(c['descricao'])}\n")
    else:
        a("Nesta execução não foi registrada cadeia de ataque combinando os achados.")

    a("\n## 6. Evidências e Recomendações\n")
    for v in vulns:
        a(f"### {v['id']}: {_md(v['nome'])} ({v['severidade']})\n")
        a("| | |\n| --- | --- |")
        for rotulo, valor in ([("ID", v["id"]), ("Severidade", v["severidade"])]
                              + _linhas_ficha(v, review)):
            a(f"| {rotulo} | {_md(valor)} |")
        a(f"\n**DESCRIÇÃO DA VULNERABILIDADE**\n\n{_md(v['descricao'])}\n")
        a("**PROVA DE CONCEITO**\n")
        for p in v["prova_conceito"]:
            a(f"{_md(p['passo'])}\n\n{_md(p.get('descricao'))}\n")
            if p.get("codigo"):
                a(f"{_md(p.get('codigo_rotulo') or 'Trecho de código')}:\n\n"
                  + _cerca(p["codigo"]) + "\n")
            if p.get("comando"):
                a("Comando utilizado:\n\n" + _cerca(p["comando"]) + "\n")
            if p.get("output"):
                a("Resposta obtida:\n\n" + _cerca(p["output"]) + "\n")
            if p.get("explicacao"):
                a(f"O que isso significa: {_md(p['explicacao'])}\n")
        a(f"**IMPACTO AO NEGÓCIO**\n\n{_md(v['impacto_negocio'])}\n")
        a("**RECOMENDAÇÃO PARA CORREÇÃO**\n")
        L.extend(f"{i}. {_md(r)}" for i, r in enumerate(v["recomendacoes"], 1))
        a("")
    if not vulns:
        a("Nenhuma vulnerabilidade registrada nesta execução.")

    a(f"\n## 7. {TITULO_7}\n")
    if d["testes_sem_exploracao"]:
        a("| Vetor de Ataque | O que foi testado | Por que não explorável |\n"
          "| --- | --- | --- |")
        for t in d["testes_sem_exploracao"]:
            a(f"| {_md(t['vetor'])} | {_md(t['testado'])} | {_md(t['motivo'])} |")
    else:
        a("Todas as categorias verificadas resultaram em ao menos um achado.")

    a("\n## 8. Plano de Remediação Priorizado\n")
    a("| Prioridade | ID | Vulnerabilidade | Ação | Tempo Estimado |\n"
      "| --- | --- | --- | --- | --- |")
    for v in _plano(vulns):
        r = v["remediacao"]
        a(f"| {r['prioridade']} | {v['id']} | {_md(v['nome'])} | {_md(r['acao'])} | "
          f"{_md(r['tempo_estimado'])} |")

    a("\n## 9. Conclusão\n")
    a(_md(d["conclusao"]) or "Conclusão não disponível.")
    if review and x["ameacas"]:
        a(f"\n## {TITULO_APENDICE}\n\n{TEXTO_APENDICE}\n")
        a("**Ativos:** " + _md("; ".join(x["ativos"])) + "\n")
        a("**Atores:** " + _md("; ".join(x["atores"])) + "\n")
        if x["fronteiras"]:
            a("| De | Para | Por onde |\n| --- | --- | --- |")
            for f1, f2, f3 in x["fronteiras"]:
                a(f"| {_md(f1)} | {_md(f2)} | {_md(f3)} |")
        a("\n| Tipo | Ameaça | Onde | Situação | O que conferir |\n"
          "| --- | --- | --- | --- | --- |")
        for linha in x["ameacas"]:
            a("| " + " | ".join(_md(c) for c in linha) + " |")
    a(f"\n---\n\nRelatório gerado pelo OpenKlock {__version__}. A versão com acabamento "
      "visual está disponível em HTML, PDF e DOCX.")
    return "\n".join(L) + "\n"


# ------------------------------------------------------------------------- HTML

_fontes_cache: str | None = None


def _fontes_css() -> str:
    """Archivo embutida no documento (o relatório não busca nada na rede)."""
    global _fontes_cache
    if _fontes_cache is None:
        partes = []
        for peso in (400, 600, 800):
            arq = ROOT / "frontend" / "fonts" / f"archivo-latin-{peso}-normal.woff2"
            try:
                dados = base64.b64encode(arq.read_bytes()).decode()
            except OSError:
                continue
            partes.append(f"@font-face{{font-family:Archivo;font-style:normal;"
                          f"font-weight:{peso};font-display:swap;"
                          f"src:url(data:font/woff2;base64,{dados}) format('woff2')}}")
        _fontes_cache = "".join(partes)
    return _fontes_cache


def _css_str(texto: str) -> str:
    """Texto seguro para uma string de CSS (rodapé das páginas do PDF)."""
    t = " ".join(str(texto or "").split())[:90]
    return (t.replace("\\", "\\\\").replace('"', '\\"').replace("<", "\\3C ")
            .replace(">", "\\3E "))


_CSS = """
:root{--tinta:#1a1815;--cinza:#6b6a63;--linha:#e4e3de;--acento:#bf4f3a;--suave:#f5f4f1}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:#eceae4;color:var(--tinta);
  font:16px/1.68 Archivo,"Segoe UI",system-ui,-apple-system,Arial,sans-serif;
  -webkit-print-color-adjust:exact;print-color-adjust:exact}
.folha{max-width:880px;margin:0 auto;background:#fff;padding:64px 72px 72px}
.capa{min-height:88vh;display:flex;flex-direction:column;justify-content:space-between;
  padding-bottom:36px;margin-bottom:64px;border-bottom:1px solid var(--linha)}
.marca{font-weight:800;font-size:22px;letter-spacing:-.01em}
.kicker{font-size:13px;font-weight:600;letter-spacing:.2em;text-transform:uppercase;
  color:var(--acento);margin:0 0 20px}
.capa h1{font-size:48px;line-height:1.04;font-weight:800;letter-spacing:-.025em;
  margin:0 0 28px;overflow-wrap:anywhere}
.regua{width:64px;height:4px;background:var(--acento);margin:0 0 36px}
table.meta{border-collapse:collapse}
table.meta td{padding:7px 32px 7px 0;vertical-align:top;font-size:15.5px}
table.meta td:first-child{color:var(--cinza);font-weight:600;white-space:nowrap}
.pe-capa{display:flex;justify-content:space-between;align-items:flex-end;gap:16px;
  font-size:12px;color:var(--cinza)}
.confidencial{font-weight:800;letter-spacing:.22em;color:var(--tinta)}
.aviso{border-left:4px solid var(--acento);padding:4px 0 4px 14px;margin:0 0 28px;
  font-weight:600}
h2{font-size:26px;line-height:1.2;font-weight:800;letter-spacing:-.015em;margin:68px 0 20px}
h3{font-size:18.5px;line-height:1.3;font-weight:700;margin:36px 0 12px}
p{margin:0 0 15px}
ul,ol{margin:0 0 16px;padding-left:22px}
li{margin:0 0 7px}
table.dados{width:100%;border-collapse:collapse;margin:8px 0 24px;font-size:14.5px;
  line-height:1.5}
table.dados th{text-align:left;font-weight:700;border-bottom:2px solid var(--tinta);
  padding:9px 14px 9px 0;font-size:12px;letter-spacing:.08em;text-transform:uppercase}
table.dados td{border-bottom:1px solid var(--linha);padding:10px 14px 10px 0;
  vertical-align:top;overflow-wrap:anywhere}
table.dados td:last-child,table.dados th:last-child{padding-right:0}
table.ficha td:first-child{width:150px;color:var(--cinza);font-weight:600}
table.fases td:first-child{white-space:nowrap}
.sev{font-weight:700;white-space:nowrap}
.mono{font-family:"SFMono-Regular",Consolas,"Liberation Mono",Menlo,monospace;
  font-size:13px}
.barra{display:flex;height:12px;margin:14px 0 8px;background:var(--suave)}
.barra span{display:block;height:100%}
.legenda{display:flex;flex-wrap:wrap;gap:6px 22px;font-size:13.5px;color:var(--cinza);
  margin:0 0 22px}
.legenda b{color:var(--tinta)}
.indicadores{display:grid;grid-template-columns:repeat(4,1fr);border-top:2px solid var(--tinta);
  border-bottom:1px solid var(--linha);margin:12px 0 26px}
.indicadores div{padding:14px 14px 14px 0}
.indicadores div+div{padding-left:14px;border-left:1px solid var(--linha)}
.indicadores b{display:block;font-size:26px;font-weight:800;letter-spacing:-.02em;line-height:1.1}
.indicadores span{display:block;font-size:12.5px;color:var(--cinza);line-height:1.4;margin-top:6px}
.grafico{margin:8px 0 28px;page-break-inside:avoid}
.gb-titulo{font-size:12px;font-weight:700;letter-spacing:.12em;text-transform:uppercase;
  color:var(--cinza);margin:0 0 10px}
.gb-linha{display:grid;grid-template-columns:minmax(0,42%) minmax(0,1fr) 34px;gap:12px;
  align-items:center;padding:4px 0;font-size:13.5px}
.gb-rot{overflow-wrap:anywhere}
.gb-trilho{display:block;height:14px;background:var(--suave)}
.gb-trilho i{display:block;height:100%}
.gb-n{text-align:right}
.vuln{margin:52px 0 0;padding-top:24px;border-top:3px solid var(--tinta)}
.vuln h3{font-size:21px;margin:0 0 4px;letter-spacing:-.01em}
.vuln .sub{font-size:14px;margin:0 0 18px;font-weight:700}
.rotulo{font-size:12px;font-weight:700;letter-spacing:.14em;text-transform:uppercase;
  color:var(--cinza);margin:28px 0 9px}
.passo{font-weight:700;margin:14px 0 6px}
.bloco-rotulo{font-size:14px;color:var(--cinza);margin:10px 0 0}
pre.codigo{background:var(--suave);border:1px solid var(--linha);border-radius:4px;
  padding:12px 14px;margin:6px 0 12px;color:var(--tinta);white-space:pre-wrap;
  overflow-wrap:anywhere;font:13px/1.58 "SFMono-Regular",Consolas,"Liberation Mono",
  Menlo,monospace}
.significa{border-left:3px solid var(--linha);padding-left:14px;margin:8px 0 16px}
.rodape{margin-top:72px;padding-top:18px;border-top:1px solid var(--linha);font-size:13px;
  color:var(--cinza)}
@media (max-width:720px){
  body{font-size:15.5px}.folha{padding:30px 20px 44px}
  .capa{min-height:80vh;margin-bottom:44px}.capa h1{font-size:34px}
  h2{font-size:22px;margin-top:52px}.vuln h3{font-size:19px}
  table.meta td{display:block;padding:0 0 2px}table.meta td+td{padding-bottom:12px}
  table.dados{font-size:13.5px}table.ficha td:first-child{width:104px}
  table.largo{display:block;overflow-x:auto}
  .indicadores{grid-template-columns:1fr 1fr}
  .indicadores div:nth-child(3){padding-left:0;border-left:0}
  .indicadores div:nth-child(n+3){border-top:1px solid var(--linha)}
  .gb-linha{grid-template-columns:minmax(0,46%) minmax(0,1fr) 28px;font-size:12.5px}
}
@media print{
  body{background:#fff;font-size:10.5pt;line-height:1.6}
  .folha{max-width:none;padding:0}
  .capa{min-height:0;height:244mm;margin:0;border:0;page-break-after:always}
  h2{margin-top:34pt;page-break-after:avoid}
  h3,.rotulo,.passo,.bloco-rotulo{page-break-after:avoid}
  .vuln{margin-top:30pt}
  table.dados tr,pre.codigo,.significa,.cabeca{page-break-inside:avoid}
  table.dados{font-size:9.5pt}pre.codigo{font-size:8.6pt}
  a{color:inherit;text-decoration:none}
}
"""


def _e(texto) -> str:
    return html.escape(str(texto or ""), quote=True)


def _paragrafos(texto: str) -> str:
    partes = [p.strip() for p in str(texto or "").split("\n\n") if p.strip()]
    return "".join(f"<p>{_e(' '.join(p.split()))}</p>" for p in partes)


def _tabela(cabecalho: list[str], linhas: list[list[str]], classe: str = "") -> str:
    th = "".join(f"<th>{_e(c)}</th>" for c in cabecalho)
    corpo = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in linha) + "</tr>"
                    for linha in linhas)
    cab = f"<thead><tr>{th}</tr></thead>" if cabecalho else ""
    return f'<table class="dados {classe}">{cab}<tbody>{corpo}</tbody></table>'


def _sev(sev: str) -> str:
    return f'<span class="sev" style="color:{COR.get(sev, COR["Informativo"])}">{_e(sev)}</span>'


def _horas(txt: str) -> tuple[float, float] | None:
    m = re.search(r"(\d+(?:[.,]\d+)?)\s*(?:a\s*(\d+(?:[.,]\d+)?))?\s*(min|hora|h\b|dia)",
                  str(txt or ""), re.I)
    if not m:
        return None
    a = float(m.group(1).replace(",", "."))
    b = float(m.group(2).replace(",", ".")) if m.group(2) else a
    mult = 1 / 60 if m.group(3).lower().startswith("min") else (
        8 if m.group(3).lower().startswith("dia") else 1)
    return a * mult, b * mult


def _esforco_total(vulns: list[dict]) -> str:
    """Soma das estimativas de correção, para o painel do sumário."""
    lo = hi = 0.0
    sem = 0
    for v in vulns:
        x = _horas((v.get("remediacao") or {}).get("tempo_estimado"))
        if x is None:
            sem += 1
            continue
        lo += x[0]
        hi += x[1]
    if not hi:
        return "a estimar"
    a, b = round(lo), round(hi)
    txt = f"{a} h" if a == b else f"{a} a {b} h"
    return txt + (f" (mais {sem} sem estimativa)" if sem else "")


def _grafico_barras(linhas: list[tuple[str, int, str]], titulo: str) -> str:
    """Barras horizontais em HTML puro: (rótulo, quantidade, cor)."""
    if not linhas:
        return ""
    maior = max(n for _r, n, _c in linhas) or 1
    corpo = "".join(
        f'<div class="gb-linha"><span class="gb-rot">{_e(r)}</span>'
        f'<span class="gb-trilho"><i style="width:{n / maior * 100:.1f}%;background:{c}"></i>'
        f'</span><b class="gb-n">{n}</b></div>' for r, n, c in linhas)
    return f'<div class="grafico"><p class="gb-titulo">{_e(titulo)}</p>{corpo}</div>'


_OWASP_PT = {
    "A01": "Controle de acesso quebrado", "A02": "Falhas de criptografia",
    "A03": "Injeção", "A04": "Design inseguro", "A05": "Configuração incorreta",
    "A06": "Componentes vulneráveis", "A07": "Identificação e autenticação",
    "A08": "Integridade de software e dados", "A09": "Registro e monitoramento",
    "A10": "SSRF"}


def to_html(scan: Scan) -> str:
    """Relatório completo em um único arquivo HTML."""
    d = findings_json.build(scan)
    m, vulns, ok = d["meta"], d["vulnerabilidades"], d["openklock"]
    review = ok["modo"] == "review"
    titulo = _titulo_documento(d)
    P: list[str] = []
    a = P.append

    # Capa
    a('<section class="capa"><div>')
    a(f'<div class="marca">{_e(_emissor(d))}</div></div><div>')
    a(f'<p class="kicker">{_e(titulo)}</p><h1>{_e(m["empresa"])}</h1>'
      '<div class="regua"></div>')
    a('<table class="meta">')
    for rotulo, valor in _linhas_capa(d):
        a(f"<tr><td>{rotulo}</td><td>{_e(valor)}</td></tr>")
    a("</table></div>")
    a('<div class="pe-capa"><span class="confidencial">CONFIDENCIAL</span>'
      f"<span>Gerado pelo OpenKlock {_e(__version__)}</span></div></section>")

    a("<h2>Informações do Relatório</h2>")
    a(_tabela([], [[_e(r), _e(m[c])] for r, c in (
        ("Data de elaboração", "data_elaboracao"), ("Tipo de relatório", "tipo_relatorio"),
        ("Versão", "versao"), ("Classificação", "classificacao_detalhe"))], "ficha"))

    # 1
    a("<h2>1. Sumário Executivo</h2>")
    a(_paragrafos(d["sumario_executivo"]) or "<p>Sumário não disponível.</p>")
    a("<h3>1.1 Resumo de Vulnerabilidades Encontradas</h3>")
    por = _contagem(vulns)
    if vulns:
        graves = len(por["Crítico"]) + len(por["Alto"])
        confirmadas = sum(1 for v in vulns if "confirm" in str(v.get("confianca", "")).lower())
        a('<div class="indicadores">'
          f'<div><b>{len(vulns)}</b><span>vulnerabilidades registradas</span></div>'
          f'<div><b>{graves}</b><span>de severidade crítica ou alta</span></div>'
          f'<div><b>{confirmadas}</b><span>confirmadas no código ou por mais de uma fonte</span></div>'
          f'<div><b>{_e(_esforco_total(vulns))}</b><span>esforço estimado de correção</span></div>'
          "</div>")
        a(_grafico_barras([(s, len(por[s]), COR[s]) for s in ORDEM if s != "Informativo"
                           or por[s]], "Vulnerabilidades por severidade"))
        a(_tabela(["Severidade", "Quantidade", "IDs", "Status"], [
            [_sev(s), str(len(por[s])), _e(", ".join(v["id"] for v in por[s])),
             _e(", ".join(sorted({v["status"] for v in por[s]})))]
            for s in ORDEM if por[s]]))
    else:
        a("<p>Nenhuma vulnerabilidade foi registrada nesta execução.</p>")

    # 2
    e = d["escopo"]
    a("<h2>2. Escopo e Metodologia</h2><h3>2.1 Escopo do Teste</h3>")
    a(f"<p>{_e(e['texto'])}</p>")
    linhas = []
    if review:
        linhas += [["Repositório", f'<span class="mono">{_e(e.get("repositorio"))}</span>'],
                   ["Referência", _e(e.get("referencia"))],
                   ["Stack", _e(e["infraestrutura"])],
                   ["Arquivos", _e(e["subdominios_testados"])]]
        if e.get("autorizacao"):
            linhas.append(["Autorização", _e(e["autorizacao"])])
    else:
        linhas += [["Domínios", _e(", ".join(e["dominios"]))],
                   ["Subdomínios", _e(e["subdominios_testados"])]]
    linhas += [["Tipo de teste", _e(e["tipo_teste"])], ["Período", _e(e["periodo"])],
               ["Fora do escopo", _e("; ".join(e["fora_escopo"]))]]
    a(_tabela([], linhas, "ficha"))
    if ok["limitacoes"]:
        a("<p>Limitações desta execução:</p><ul>"
          + "".join(f"<li>{_e(x)}</li>" for x in ok["limitacoes"]) + "</ul>")
    met = d["metodologia"]
    a(f"<h3>2.2 Metodologia Utilizada</h3><p>{_e(met['descricao'])}</p>")
    a(_tabela(["Fase", "Nome", "Descrição"],
              [[_e(f["fase"]), _e(f["nome"]), _e(f["descricao"])] for f in met["fases"]],
              "fases"))
    if met["ferramentas"]:
        a("<p>Camadas e ferramentas executadas: " + _e("; ".join(met["ferramentas"]))
          + ".</p>")
    x = _extras(d)
    if x["guias"]:
        a("<p>Guias de revisão aplicados à stack: " + _e(", ".join(x["guias"])) + ".</p>")

    # 3
    s = d["superficie"]
    a(f"<h2>3. Superfície de Ataque Mapeada</h2><p>{_e(s['texto'])}</p>")
    if s["fingerprinting"]:
        a("<h3>3.2 Fingerprinting de Tecnologias</h3>")
        a(_tabela(["Categoria", "Detalhe"],
                  [[_e(f["categoria"]), _e(f["detalhe"])] for f in s["fingerprinting"]],
                  "ficha"))
    if review and s.get("arquivos"):
        a("<h3>3.3 Arquivos com Achados</h3>")
        a(_tabela(["Arquivo", "Lado", "Achados"], [
            [f'<span class="mono">{_e(f["arquivo"])}</span>', _e(f["lado"]),
             str(f["achados"])] for f in s["arquivos"]]))
    elif s["subdominios"]:
        a("<h3>3.3 Enumeração de Subdomínios</h3>")
        a(_tabela(["Subdomínio", "Situação"], [
            [f'<span class="mono">{_e(f["subdominio"])}</span>', _e(f["tecnologia"])]
            for f in s["subdominios"]]))
    if review and x["entradas"]:
        a(f"<h3>3.4 Pontos de Entrada</h3><p>{x['total_entradas']} ponto(s) de entrada "
          "identificados no código. A coluna de proteção é um indício de leitura.</p>")
        a(_tabela(["Entrada", "Local", "Proteção"], [
            [f'<span class="mono">{_e(e1)}</span>', f'<span class="mono">{_e(e2)}</span>',
             _e(e3)] for e1, e2, e3 in x["entradas"]]))
    if review and x["camadas"]:
        a(f"<h3>3.5 Cobertura da Auditoria</h3><p>{_e(x['cobertura_texto'])}</p>")
        a(_tabela(["Camada", "Situação", "Arquivos"],
                  [[_e(c1), _e(c2), _e(c3)] for c1, c2, c3 in x["camadas"]]))
        if x["lacunas"]:
            a("<p>O que ficou de fora ou merece atenção:</p><ul>"
              + "".join(f"<li>{_e(l)}</li>" for l in x["lacunas"]) + "</ul>")

    # 4
    a("<h2>4. Resumo das Vulnerabilidades</h2>")
    if vulns:
        def cor_dominante(lista: list[dict]) -> str:
            for s in ORDEM:
                if any(v["severidade"] == s for v in lista):
                    return COR[s]
            return COR["Informativo"]
        graficos = []
        if review:
            por_cat: dict[str, list[dict]] = {}
            for v in vulns:
                por_cat.setdefault(v.get("categoria") or "Outros", []).append(v)
            graficos.append(_grafico_barras(
                sorted(((k, len(x), cor_dominante(x)) for k, x in por_cat.items()),
                       key=lambda t: -t[1]),
                "Vulnerabilidades por categoria (cor da severidade mais alta)"))
        por_owasp: dict[str, list[dict]] = {}
        for v in vulns:
            mo = re.match(r"(A\d{2}):20\d\d", str(v.get("owasp") or ""))
            if mo:
                por_owasp.setdefault(mo.group(1), []).append(v)
        if por_owasp:
            graficos.append(_grafico_barras(
                [(f"{k} {_OWASP_PT[k]}", len(por_owasp[k]), cor_dominante(por_owasp[k]))
                 for k in sorted(por_owasp) if k in _OWASP_PT],
                "Vulnerabilidades por categoria do OWASP Top 10 (2021)"))
        a("".join(graficos))
        a(_tabela(["Vulnerabilidade", "Criticidade", "Impacto ao Negócio"], [
            [f"<b>{_e(v['id'])}</b> {_e(v['nome'])}", _sev(v["severidade"]),
             _e(v["impacto_resumo"])] for v in vulns]))
    else:
        a("<p>Nenhuma vulnerabilidade registrada.</p>")

    # 5
    a("<h2>5. Cadeia de Ataque</h2>")
    if d["cadeia_ataque"]:
        for i, c in enumerate(d["cadeia_ataque"], 1):
            a(f'<p class="passo">Passo {i}: {_e(c["passo"])}</p><p>{_e(c["descricao"])}</p>')
    else:
        a("<p>Nesta execução não foi registrada cadeia de ataque combinando os achados.</p>")

    # 6
    a("<h2>6. Evidências e Recomendações</h2>")
    if not vulns:
        a("<p>Nenhuma vulnerabilidade registrada nesta execução.</p>")
    for v in vulns:
        a('<section class="vuln"><div class="cabeca">')
        a(f"<h3>{_e(v['id'])}: {_e(v['nome'])}</h3>")
        a(f'<p class="sub">{_sev(v["severidade"])}</p>')
        a(_tabela([], [
            [rot, f'<span class="mono">{_e(val)}</span>' if rot in ("Arquivo", "Endpoint")
             else _e(val)] for rot, val in _linhas_ficha(v, review)], "ficha"))
        a("</div>")
        a(f'<p class="rotulo">Descrição da vulnerabilidade</p><p>{_e(v["descricao"])}</p>')
        a('<p class="rotulo">Prova de conceito</p>')
        for p in v["prova_conceito"]:
            a(f'<p class="passo">{_e(p["passo"])}</p>')
            if p.get("descricao"):
                a(f"<p>{_e(p['descricao'])}</p>")
            for chave, rotulo in (("codigo", p.get("codigo_rotulo") or "Trecho de código"),
                                  ("comando", "Comando utilizado"),
                                  ("payload", "Payload utilizado"),
                                  ("output", "Resposta obtida")):
                if p.get(chave):
                    a(f'<p class="bloco-rotulo">{_e(rotulo)}:</p>'
                      f'<pre class="codigo">{_e(p[chave])}</pre>')
            if p.get("explicacao"):
                a(f'<p class="significa"><b>O que isso significa:</b> '
                  f'{_e(p["explicacao"])}</p>')
        a(f'<p class="rotulo">Impacto ao negócio</p><p>{_e(v["impacto_negocio"])}</p>')
        a('<p class="rotulo">Recomendação para correção</p><ol>'
          + "".join(f"<li>{_e(r)}</li>" for r in v["recomendacoes"]) + "</ol>")
        a("</section>")

    # 7
    a(f"<h2>7. {TITULO_7}</h2>")
    if d["testes_sem_exploracao"]:
        a(_tabela(["Vetor de Ataque", "O que foi testado", "Por que não explorável"], [
            [_e(t["vetor"]), _e(t["testado"]), _e(t["motivo"])]
            for t in d["testes_sem_exploracao"]], "largo"))
    else:
        a("<p>Todas as categorias verificadas resultaram em ao menos um achado.</p>")

    # 8
    a("<h2>8. Plano de Remediação Priorizado</h2>")
    if vulns:
        a(_tabela(["Prioridade", "ID", "Vulnerabilidade", "Ação", "Tempo Estimado"], [
            [_e(v["remediacao"]["prioridade"]), _e(v["id"]), _e(v["nome"]),
             _e(v["remediacao"]["acao"]), _e(v["remediacao"]["tempo_estimado"])]
            for v in _plano(vulns)], "largo"))
    else:
        a("<p>Sem ações de remediação a planejar.</p>")

    # 9
    a("<h2>9. Conclusão</h2>")
    a(_paragrafos(d["conclusao"]) or "<p>Conclusão não disponível.</p>")
    if review and x["ameacas"]:
        a(f"<h2>{_e(TITULO_APENDICE)}</h2><p>{_e(TEXTO_APENDICE)}</p>")
        a(_tabela([], [["Ativos", _e("; ".join(x["ativos"]))],
                       ["Atores", _e("; ".join(x["atores"]))]], "ficha"))
        if x["fronteiras"]:
            a("<h3>Fronteiras de confiança</h3>")
            a(_tabela(["De", "Para", "Por onde"],
                      [[_e(c) for c in f] for f in x["fronteiras"]]))
        a("<h3>Ameaças</h3>")
        a(_tabela(["Tipo", "Ameaça", "Onde", "Situação", "O que conferir"],
                  [[_e(c) for c in l] for l in x["ameacas"]], "ameacas"))
    a(f'<p class="rodape">Relatório gerado pelo OpenKlock {_e(__version__)}. O conteúdo '
      "reflete o material analisado na data de execução.</p>")

    rodape = _css_str(f"{titulo} - {m['empresa']}")
    pagina = ('@page{size:A4;margin:24mm 18mm 21mm;'
              '@top-left{content:"' + _css_str(_emissor(d).upper()) + '";font:700 7.5pt '
              'Archivo,Arial,sans-serif;letter-spacing:.16em;color:#bf4f3a}'
              '@top-right{content:"CONFIDENCIAL";font:700 7.5pt Archivo,Arial,sans-serif;'
              'letter-spacing:.16em;color:#6b6a63}'
              '@bottom-left{content:"' + rodape + '";font:400 7.5pt Archivo,Arial,'
              'sans-serif;color:#6b6a63}'
              '@bottom-right{content:"Página " counter(page);font:400 7.5pt Archivo,Arial,'
              'sans-serif;color:#6b6a63}}'
              '@page :first{margin:24mm 18mm 21mm;@top-left{content:none}'
              '@top-right{content:none}@bottom-left{content:none}'
              '@bottom-right{content:none}}')
    return ('<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
            "style-src 'unsafe-inline'; img-src data:; font-src data:\">"
            '<meta name="robots" content="noindex">'
            f"<title>{_e(titulo)} - {_e(m['empresa'])}</title>"
            f"<style>{_fontes_css()}{_CSS}{pagina}</style></head><body>"
            f'<main class="folha">{"".join(P)}</main></body></html>')


# -------------------------------------------------------------------------- PDF

_pdf_cache: dict[tuple, bytes] = {}


async def to_pdf(scan: Scan) -> bytes:
    """Imprime o relatório HTML em PDF com o Chromium. Levanta RuntimeError se faltar."""
    chave = (scan.id, scan.finished_at, len(scan.findings))
    if chave in _pdf_cache:
        return _pdf_cache[chave]
    candidatos = chromium_candidates()
    if not candidatos:
        raise RuntimeError("O PDF exige um Chromium instalado (já incluído na imagem "
                           "Docker). O relatório em HTML pode ser impresso em PDF pelo "
                           "navegador.")
    tmp = Path(tempfile.mkdtemp(prefix="openklock-pdf-"))
    dados = b""
    try:
        origem, destino = tmp / "relatorio.html", tmp / "relatorio.pdf"
        origem.write_text(to_html(scan), encoding="utf-8")
        env = {"PATH": os.environ.get("PATH", ""), "HOME": str(tmp),
               "LANG": os.environ.get("LANG", "C.UTF-8"),
               "XDG_CONFIG_HOME": str(tmp), "XDG_CACHE_HOME": str(tmp)}
        # O documento impresso é gerado aqui mesmo, sem script e sem rede. Por isso, se o
        # sandbox do sistema não estiver disponível, vale repetir a tentativa sem ele.
        tentativas: list[tuple[str, bool]] = []
        for binario in candidatos[:2]:
            tentativas.append((binario, not sem_sandbox()))
            if not sem_sandbox():
                tentativas.append((binario, False))
        for i, (binario, sandbox) in enumerate(tentativas[:3]):
            args = chromium_args(binario, sandbox) + [
                # O documento é local e não precisa de rede: nenhum nome é resolvido.
                "--host-resolver-rules=MAP * ~NOTFOUND",
                f"--user-data-dir={tmp / f'perfil{i}'}", "--no-pdf-header-footer",
                f"--print-to-pdf={destino}", origem.as_uri()]
            try:
                proc = await asyncio.create_subprocess_exec(
                    *args, env=env, stdin=asyncio.subprocess.DEVNULL,
                    stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
            except OSError:
                continue
            try:
                await asyncio.wait_for(proc.wait(), timeout=45)
            except asyncio.TimeoutError:
                proc.kill()
                await proc.wait()
            if destino.exists() and destino.stat().st_size > 1000:
                dados = destino.read_bytes()
                break
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if not dados:
        raise RuntimeError("Não foi possível gerar o PDF neste ambiente. Abra o relatório "
                           "em HTML e use a impressão do navegador para salvar em PDF.")
    if len(_pdf_cache) >= 6:
        _pdf_cache.pop(next(iter(_pdf_cache)))
    _pdf_cache[chave] = dados
    return dados


# ------------------------------------------------------------------------- DOCX

def to_docx(scan: Scan) -> bytes:
    """Relatório em DOCX, editável no Word e no Google Docs."""
    try:
        from docx import Document
        from docx.enum.text import WD_BREAK
        from docx.oxml import OxmlElement
        from docx.oxml.ns import qn
        from docx.shared import Cm, Pt, RGBColor
    except Exception as e:      # dependência opcional
        raise RuntimeError("O DOCX exige a biblioteca python-docx "
                           "(pip install python-docx).") from e

    d = findings_json.build(scan)
    m, vulns, ok = d["meta"], d["vulnerabilidades"], d["openklock"]
    review = ok["modo"] == "review"
    tinta, cinza, acento = RGBColor(0x1a, 0x18, 0x15), RGBColor(0x6b, 0x6a, 0x63), \
        RGBColor(0xbf, 0x4f, 0x3a)

    doc = Document()
    for sec in doc.sections:
        sec.left_margin = sec.right_margin = Cm(2.3)
        sec.top_margin = sec.bottom_margin = Cm(2.4)
    base = doc.styles["Normal"]
    base.font.name = "Arial"
    base.font.size = Pt(10.5)
    base.font.color.rgb = tinta
    base.paragraph_format.space_after = Pt(7)
    base.paragraph_format.line_spacing = 1.25
    for nome, tamanho in (("Heading 1", 18), ("Heading 2", 13), ("Heading 3", 11.5)):
        st = doc.styles[nome]
        st.font.name = "Arial"
        st.font.size = Pt(tamanho)
        st.font.bold = True
        st.font.color.rgb = tinta
        st.paragraph_format.space_before = Pt(20 if nome == "Heading 1" else 14)
        st.paragraph_format.space_after = Pt(8)
        st.paragraph_format.keep_with_next = True

    def sombra(elemento, cor: str) -> None:
        shd = OxmlElement("w:shd")
        shd.set(qn("w:val"), "clear")
        shd.set(qn("w:color"), "auto")
        shd.set(qn("w:fill"), cor)
        elemento.append(shd)

    def par(texto: str = "", negrito: bool = False, cor=None, tamanho: float | None = None,
            depois: float | None = None):
        p = doc.add_paragraph()
        r = p.add_run(str(texto or ""))
        r.bold = negrito
        if cor is not None:
            r.font.color.rgb = cor
        if tamanho:
            r.font.size = Pt(tamanho)
        if depois is not None:
            p.paragraph_format.space_after = Pt(depois)
        return p

    def rotulo(texto: str) -> None:
        p = par(texto.upper(), negrito=True, cor=cinza, tamanho=8.5, depois=3)
        p.paragraph_format.space_before = Pt(12)
        p.paragraph_format.keep_with_next = True

    def codigo(texto: str) -> None:
        p = doc.add_paragraph()
        p.paragraph_format.space_after = Pt(8)
        p.paragraph_format.line_spacing = 1.1
        sombra(p._p.get_or_add_pPr(), "F5F4F1")
        linhas = str(texto or "").split("\n")
        for i, linha in enumerate(linhas):
            r = p.add_run(linha)
            r.font.name = "Consolas"
            r.font.size = Pt(8.5)
            if i < len(linhas) - 1:
                r.add_break()

    def tabela(cabecalho: list[str], linhas: list[list[str]], larguras=None) -> None:
        if not linhas:
            return
        t = doc.add_table(rows=1 if cabecalho else 0, cols=len(linhas[0]))
        t.style = "Table Grid"

        def marcar(linha, marca: str) -> None:
            # cantSplit: a linha não é partida entre duas páginas.
            # tblHeader: o cabeçalho se repete quando a tabela continua na página seguinte.
            linha._tr.get_or_add_trPr().append(OxmlElement(marca))

        if cabecalho:
            marcar(t.rows[0], "w:cantSplit")
            marcar(t.rows[0], "w:tblHeader")
            for c, texto in zip(t.rows[0].cells, cabecalho):
                c.text = ""
                r = c.paragraphs[0].add_run(texto)
                r.bold = True
                r.font.size = Pt(9)
                sombra(c._tc.get_or_add_tcPr(), "EFEEE9")
        for linha in linhas:
            nova = t.add_row()
            marcar(nova, "w:cantSplit")
            celulas = nova.cells
            for i, (c, texto) in enumerate(zip(celulas, linha)):
                c.text = ""
                r = c.paragraphs[0].add_run(str(texto or ""))
                r.font.size = Pt(9.5)
                if not cabecalho and i == 0:
                    r.bold = True
                    r.font.color.rgb = cinza
        if larguras:
            for linha in t.rows:
                for c, largura in zip(linha.cells, larguras):
                    c.width = Cm(largura)
        doc.add_paragraph().paragraph_format.space_after = Pt(2)

    # Capa
    par(_emissor(d), negrito=True, tamanho=15, depois=150)
    par(_titulo_documento(d).upper(), negrito=True, cor=acento, tamanho=10, depois=6)
    par(m["empresa"], negrito=True, tamanho=30, depois=18)
    for nome, valor in _linhas_capa(d):
        p = doc.add_paragraph()
        p.paragraph_format.space_after = Pt(3)
        r = p.add_run(f"{nome}: ")
        r.bold = True
        r.font.color.rgb = cinza
        p.add_run(str(valor))
    p = par("CONFIDENCIAL", negrito=True, tamanho=9)
    p.paragraph_format.space_before = Pt(120)
    p.add_run().add_break(WD_BREAK.PAGE)

    doc.add_heading("Informações do Relatório", 1)
    tabela([], [["Data de elaboração", m["data_elaboracao"]],
                ["Tipo de relatório", m["tipo_relatorio"]], ["Versão", m["versao"]],
                ["Classificação", m["classificacao_detalhe"]]], [4.2, 12])

    doc.add_heading("1. Sumário Executivo", 1)
    for bloco in str(d["sumario_executivo"] or "Sumário não disponível.").split("\n\n"):
        par(" ".join(bloco.split()))
    doc.add_heading("1.1 Resumo de Vulnerabilidades Encontradas", 2)
    por = _contagem(vulns)
    tabela(["Severidade", "Quantidade", "IDs", "Status"], [
        [s, str(len(por[s])), ", ".join(v["id"] for v in por[s]),
         ", ".join(sorted({v["status"] for v in por[s]}))] for s in ORDEM if por[s]]
        or [["Nenhuma", "0", "", ""]], [3, 2.6, 6.8, 3.8])

    e = d["escopo"]
    doc.add_heading("2. Escopo e Metodologia", 1)
    doc.add_heading("2.1 Escopo do Teste", 2)
    par(e["texto"])
    linhas = ([["Repositório", e.get("repositorio")], ["Referência", e.get("referencia")],
               ["Stack", e["infraestrutura"]], ["Arquivos", e["subdominios_testados"]]]
              + ([["Autorização", e["autorizacao"]]] if e.get("autorizacao") else [])
              if review else
              [["Domínios", ", ".join(e["dominios"])],
               ["Subdomínios", e["subdominios_testados"]]])
    linhas += [["Tipo de teste", e["tipo_teste"]], ["Período", e["periodo"]],
               ["Fora do escopo", "; ".join(e["fora_escopo"])]]
    tabela([], linhas, [4.2, 12])
    if ok["limitacoes"]:
        par("Limitações desta execução:", negrito=True, depois=3)
        for x in ok["limitacoes"]:
            doc.add_paragraph(str(x), style="List Bullet")
    met = d["metodologia"]
    doc.add_heading("2.2 Metodologia Utilizada", 2)
    par(met["descricao"])
    tabela(["Fase", "Nome", "Descrição"],
           [[f["fase"], f["nome"], f["descricao"]] for f in met["fases"]], [2, 4.6, 9.6])
    if met["ferramentas"]:
        par("Camadas e ferramentas executadas: " + "; ".join(met["ferramentas"]) + ".")
    x = _extras(d)
    if x["guias"]:
        par("Guias de revisão aplicados à stack: " + ", ".join(x["guias"]) + ".")

    s = d["superficie"]
    doc.add_heading("3. Superfície de Ataque Mapeada", 1)
    par(s["texto"])
    if s["fingerprinting"]:
        doc.add_heading("3.2 Fingerprinting de Tecnologias", 2)
        tabela(["Categoria", "Detalhe"],
               [[f["categoria"], f["detalhe"]] for f in s["fingerprinting"]], [5, 11.2])
    if review and s.get("arquivos"):
        doc.add_heading("3.3 Arquivos com Achados", 2)
        tabela(["Arquivo", "Lado", "Achados"],
               [[f["arquivo"], f["lado"], str(f["achados"])] for f in s["arquivos"]],
               [10.2, 3.6, 2.4])
    elif s["subdominios"]:
        doc.add_heading("3.3 Enumeração de Subdomínios", 2)
        tabela(["Subdomínio", "Situação"],
               [[f["subdominio"], f["tecnologia"]] for f in s["subdominios"]], [7, 9.2])
    if review and x["entradas"]:
        doc.add_heading("3.4 Pontos de Entrada", 2)
        par(f"{x['total_entradas']} ponto(s) de entrada identificados no código. A coluna de "
            "proteção é um indício de leitura.")
        tabela(["Entrada", "Local", "Proteção"], x["entradas"], [6.2, 6.4, 3.6])
    if review and x["camadas"]:
        doc.add_heading("3.5 Cobertura da Auditoria", 2)
        par(x["cobertura_texto"])
        tabela(["Camada", "Situação", "Arquivos"], x["camadas"], [9.2, 4, 3])
        if x["lacunas"]:
            par("O que ficou de fora ou merece atenção:", negrito=True, depois=3)
            for l in x["lacunas"]:
                doc.add_paragraph(str(l), style="List Bullet")

    doc.add_heading("4. Resumo das Vulnerabilidades", 1)
    tabela(["Vulnerabilidade", "Criticidade", "Impacto ao Negócio"],
           [[f"{v['id']}: {v['nome']}", v["severidade"], v["impacto_resumo"]]
            for v in vulns] or [["Nenhuma vulnerabilidade registrada", "", ""]],
           [6.4, 2.6, 7.2])

    doc.add_heading("5. Cadeia de Ataque", 1)
    if d["cadeia_ataque"]:
        for i, c in enumerate(d["cadeia_ataque"], 1):
            par(f"Passo {i}: {c['passo']}", negrito=True, depois=2)
            par(c["descricao"])
    else:
        par("Nesta execução não foi registrada cadeia de ataque combinando os achados.")

    doc.add_heading("6. Evidências e Recomendações", 1)
    if not vulns:
        par("Nenhuma vulnerabilidade registrada nesta execução.")
    for v in vulns:
        doc.add_heading(f"{v['id']}: {v['nome']} ({v['severidade']})", 2)
        tabela([], [[rot, val] for rot, val in _linhas_ficha(v, review)], [3.4, 12.8])
        rotulo("Descrição da vulnerabilidade")
        par(v["descricao"])
        rotulo("Prova de conceito")
        for p_ in v["prova_conceito"]:
            par(p_["passo"], negrito=True, depois=2)
            if p_.get("descricao"):
                par(p_["descricao"], depois=3)
            for chave, nome in (("codigo", p_.get("codigo_rotulo") or "Trecho de código"),
                                ("comando", "Comando utilizado"),
                                ("payload", "Payload utilizado"),
                                ("output", "Resposta obtida")):
                if p_.get(chave):
                    par(f"{nome}:", cor=cinza, tamanho=9.5, depois=2)
                    codigo(p_[chave])
            if p_.get("explicacao"):
                p = doc.add_paragraph()
                r = p.add_run("O que isso significa: ")
                r.bold = True
                p.add_run(str(p_["explicacao"]))
        rotulo("Impacto ao negócio")
        par(v["impacto_negocio"])
        rotulo("Recomendação para correção")
        for r_ in v["recomendacoes"]:
            doc.add_paragraph(str(r_), style="List Number")

    doc.add_heading(f"7. {TITULO_7}", 1)
    if d["testes_sem_exploracao"]:
        tabela(["Vetor de Ataque", "O que foi testado", "Por que não explorável"],
               [[t["vetor"], t["testado"], t["motivo"]] for t in d["testes_sem_exploracao"]],
               [4.2, 6, 6])
    else:
        par("Todas as categorias verificadas resultaram em ao menos um achado.")

    doc.add_heading("8. Plano de Remediação Priorizado", 1)
    tabela(["Prioridade", "ID", "Vulnerabilidade", "Ação", "Tempo Estimado"],
           [[v["remediacao"]["prioridade"], v["id"], v["nome"], v["remediacao"]["acao"],
             v["remediacao"]["tempo_estimado"]] for v in _plano(vulns)]
           or [["", "", "Sem ações a planejar", "", ""]], [2.1, 1.8, 4.3, 5.6, 2.4])

    doc.add_heading("9. Conclusão", 1)
    for bloco in str(d["conclusao"] or "Conclusão não disponível.").split("\n\n"):
        par(" ".join(bloco.split()))
    if review and x["ameacas"]:
        doc.add_heading(TITULO_APENDICE, 1)
        par(TEXTO_APENDICE)
        tabela([], [["Ativos", "; ".join(x["ativos"])], ["Atores", "; ".join(x["atores"])]],
               [3.4, 12.8])
        if x["fronteiras"]:
            doc.add_heading("Fronteiras de confiança", 2)
            tabela(["De", "Para", "Por onde"], x["fronteiras"], [4.4, 4.4, 7.4])
        doc.add_heading("Ameaças", 2)
        tabela(["Tipo", "Ameaça", "Onde", "Situação", "O que conferir"], x["ameacas"],
               [2.6, 3.8, 3.6, 2.6, 3.6])
    par(f"Relatório gerado pelo OpenKlock {__version__}.", cor=cinza, tamanho=8.5)

    # Numeração de lista reinicia por vulnerabilidade apenas no Word; mantido simples.
    doc.core_properties.title = f"{_titulo_documento(d)} - {m['empresa']}"
    doc.core_properties.author = _emissor(d)
    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()
