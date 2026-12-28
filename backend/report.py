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
  - PDF: o mesmo HTML impresso pelo Chromium em modo headless. Também há um resumo
    executivo, de uma ou duas páginas. O HTML é montado em report_html.py.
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
import csv
import glob
import re
import io
import json
import os
import shutil
import tempfile
from pathlib import Path

from . import REPO_URL, __version__, findings_json, plano
from .models import SEVERITY_LABEL, Scan
from .report_html import (  # noqa: F401
    COR, ORDEM, _eh_biblioteca, _esforco_total, _frase_plano, to_html, to_html_resumo)

ROOT = Path(__file__).resolve().parent.parent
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


def _linhas_plano(p: dict) -> list[list[str]]:
    """Plano de correção em linhas: tarefa, gravidade e esforço."""
    rotulo = {s.value: r for s, r in SEVERITY_LABEL.items()}
    return [[f"{t['title']}. {t['detail']}",
             "A confirmar" if t["kind"] == "indicios" else rotulo[t["severity"]],
             t["effort"]] for t in p["tasks"]]


def _linhas_bibliotecas(deps: list[dict]) -> list[list[str]]:
    linhas = []
    for v in deps:
        b = plano.biblioteca(v["nome"], v["descricao"], v["recomendacoes"])
        mais = b["avisos"] - 1
        linhas.append([v["id"], b["nome"], b["versao"],
                       f"{b['destino']} ou superior" if b["destino"] else "mais recente",
                       v["severidade"], (b["principais"][0] if b["principais"] else "")
                       + (f" (e mais {mais})" if mais > 0 else "")])
    return linhas


def to_json(scan: Scan) -> str:
    return json.dumps(findings_json.build(scan), ensure_ascii=False, indent=2)


# ------------------------------------------------------------------- CSV / SARIF

def to_csv(scan: Scan) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "severidade", "titulo", "local", "cvss", "cwe", "owasp", "categoria",
                "confianca", "risco", "cve", "kev", "prioridade", "tempo_estimado", "situacao"])
    for f in scan.findings:
        if f.triage == "falso":
            continue
        w.writerow([f.vid, f.severity.value, _csv_seguro(f.title), _csv_seguro(f.url or f.host),
                    f.cvss if f.cvss is not None else "", f.cwe, f.owasp, f.category_name,
                    f.confidence.value, f.risk_score, f.cve or "", f.kev, f.fix_priority,
                    f.fix_effort, "corrigido" if f.triage else "em aberto"])
    return buf.getvalue()


def _csv_seguro(valor: str) -> str:
    """Evita que uma célula seja interpretada como fórmula ao abrir em planilha."""
    v = str(valor or "")
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v


def to_sarif(scan: Scan) -> str:
    """Relatório SARIF 2.1.0, aceito pelo GitHub code scanning e por pipelines de CI."""
    regras, resultados, vistas = [], [], set()
    for f in scan.findings:
        if f.triage == "falso":
            continue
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
    entradas_todas = [[f"{e['metodo']} {e['caminho']}", f"{e['arquivo']}:{e['linha']}",
                 e["protecao"]] for e in (mapa.get("entradas") or [])]
    abertas = [e for e in entradas_todas if e[2] == "nenhum sinal de login"]
    n = len(entradas_todas)
    frase = (f"{n} " + ("ponto de entrada identificado" if n == 1 else
                        "pontos de entrada identificados") + " no código. "
             + (f"{len(abertas)} sem sinal de login na leitura: "
                + ("pode ser público" if len(abertas) == 1 else "podem ser públicos")
                + " de propósito, e vale conferir." if abertas else
                "Todos têm algum sinal de login na leitura do código.")) if n else ""
    camadas = [[c["camada"], "executada" if c["rodou"] else "não executada",
                "" if c.get("arquivos") is None else findings_json._n(c["arquivos"])]
               for c in cob.get("camadas") or []]
    ameacas = [[a["tipo"], a["ameaca"], a["onde"],
                a["situacao"] + (f" ({', '.join(a['achados'])})" if a["achados"] else ""),
                a["verificar"]] for a in mod.get("ameacas") or []]
    fronteiras = [[fr["de"], fr["para"], fr["por"]] for fr in mod.get("fronteiras") or []]
    return {"entradas": entradas_todas[:40], "total_entradas": n,
            "entradas_abertas": abertas[:20], "entradas_texto": frase,
            "componentes": [[c["nome"], str(c["total"])] for c in mapa.get("componentes")
                            or []],
            "camadas": camadas, "lacunas": list(cob.get("lacunas") or []),
            "cobertura_texto": (
                f"Foram analisados {findings_json._n(cob.get('analisados'))} arquivos, dos quais "
                f"{findings_json._n(cob.get('arquivos_codigo'))} de código e {findings_json._n(cob.get('lidos_ia'))} lidos "
                f"por inteiro pela IA; {findings_json._n(cob.get('fora'))} ficaram fora por serem binários, "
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
    if ok["plano"]["tasks"]:
        a("\n### 1.2 Plano de Correção\n\n" + _frase_plano(ok["plano"]) + "\n")
        a("| Ordem | O que fazer | Gravidade | Esforço |\n| --- | --- | --- | --- |")
        for i, linha in enumerate(_linhas_plano(ok["plano"]), 1):
            a(f"| {i} | " + " | ".join(_md(c) for c in linha) + " |")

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
        a(f"\n### 3.4 Pontos de Entrada\n\n{x['entradas_texto']}\n")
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
    deps = [v for v in vulns if _eh_biblioteca(v)]
    if deps:
        a("### Bibliotecas com Vulnerabilidade Publicada\n")
        a("| ID | Biblioteca | Versão | Atualizar para | Gravidade | Principal aviso |\n"
          "| --- | --- | --- | --- | --- | --- |")
        for linha in _linhas_bibliotecas(deps):
            a("| " + " | ".join(_md(c) for c in linha) + " |")
        a("")
    for v in vulns:
        if _eh_biblioteca(v):
            continue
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


# -------------------------------------------------------------------------- PDF

_pdf_cache: dict[tuple, bytes] = {}


async def to_pdf(scan: Scan, resumo: bool = False) -> bytes:
    """Imprime o relatório (ou o resumo executivo) em PDF com o Chromium.

    Levanta RuntimeError se não houver navegador ou se a impressão falhar."""
    chave = (scan.id, scan.finished_at, resumo, tuple(f.triage for f in scan.findings))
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
        origem.write_text((to_html_resumo if resumo else to_html)(scan), encoding="utf-8")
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
    tinta, cinza = RGBColor(0x1a, 0x1d, 0x24), RGBColor(0x5c, 0x62, 0x6e)
    branco, claro = RGBColor(0xff, 0xff, 0xff), RGBColor(0xb4, 0xb9, 0xc4)
    ESCURO, SUAVE = "1A1D24", "F3F4F7"

    doc = Document()
    for sec in doc.sections:
        sec.page_width, sec.page_height = Cm(21), Cm(29.7)
        sec.left_margin = sec.right_margin = Cm(2.3)
        sec.top_margin = sec.bottom_margin = Cm(2.4)
    base = doc.styles["Normal"]
    base.font.name = "Arial"
    base.font.size = Pt(10.5)
    base.font.color.rgb = tinta
    base.paragraph_format.space_after = Pt(7)
    base.paragraph_format.line_spacing = 1.25
    for nome, tamanho in (("Heading 1", 20), ("Heading 2", 14), ("Heading 3", 12)):
        st = doc.styles[nome]
        st.font.name = "Arial"
        # O modelo padrão aponta os títulos para a fonte do tema, que venceria a Arial.
        fontes = st.element.get_or_add_rPr().get_or_add_rFonts()
        for tema in ("asciiTheme", "hAnsiTheme", "eastAsiaTheme", "cstheme"):
            fontes.attrib.pop(qn(f"w:{tema}"), None)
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
        p = par(texto, negrito=True, tamanho=10.5, depois=2)
        p.paragraph_format.space_before = Pt(9)
        p.paragraph_format.keep_with_next = True

    def codigo(texto: str) -> None:
        p = doc.add_paragraph()
        p.paragraph_format.space_after = Pt(8)
        p.paragraph_format.line_spacing = 1.1
        sombra(p._p.get_or_add_pPr(), SUAVE)
        linhas = str(texto or "").split("\n")
        for i, linha in enumerate(linhas):
            r = p.add_run(linha)
            r.font.name = "Consolas"
            r.font.size = Pt(8.5)
            if i < len(linhas) - 1:
                r.add_break()

    def bordas(t, cor: str = "DDE1E7", internas: bool = True) -> None:
        """Só linhas horizontais finas: a tabela lê como texto, não como formulário."""
        el = OxmlElement("w:tblBorders")
        for lado in ("top", "left", "bottom", "right", "insideH", "insideV"):
            b = OxmlElement(f"w:{lado}")
            visivel = lado == "bottom" or (lado == "insideH" and internas)
            b.set(qn("w:val"), "single" if visivel else "nil")
            if visivel:
                b.set(qn("w:sz"), "4")
                b.set(qn("w:color"), cor)
            el.append(b)
        t._tbl.tblPr.append(el)

    def folga(celula, topo: int, lado: int, fundo: int | None = None) -> None:
        mar = OxmlElement("w:tcMar")
        for nome, valor in (("top", topo), ("left", lado), ("bottom", fundo or topo),
                            ("right", lado)):
            m_ = OxmlElement(f"w:{nome}")
            m_.set(qn("w:w"), str(valor))
            m_.set(qn("w:type"), "dxa")
            mar.append(m_)
        celula._tc.get_or_add_tcPr().append(mar)

    def tabela(cabecalho: list[str], linhas: list[list[str]], larguras=None) -> None:
        if not linhas:
            return
        t = doc.add_table(rows=1 if cabecalho else 0, cols=len(linhas[0]))
        bordas(t)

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
                r.font.color.rgb = branco
                sombra(c._tc.get_or_add_tcPr(), ESCURO)
                folga(c, 70, 90)
                c.paragraphs[0].paragraph_format.space_after = Pt(0)
        for linha in linhas:
            nova = t.add_row()
            marcar(nova, "w:cantSplit")
            celulas = nova.cells
            for i, (c, texto) in enumerate(zip(celulas, linha)):
                c.text = ""
                r = c.paragraphs[0].add_run(str(texto or ""))
                r.font.size = Pt(9.5)
                folga(c, 60, 90)
                c.paragraphs[0].paragraph_format.space_after = Pt(0)
                if not cabecalho and i == 0:
                    r.font.color.rgb = cinza
                elif str(texto) in COR:
                    r.bold = True
                    r.font.color.rgb = RGBColor.from_string(COR[str(texto)][1:].upper())
        if larguras:
            t.autofit = False
            for coluna, largura in zip(t.columns, larguras):
                coluna.width = Cm(largura)
            for linha in t.rows:
                for c, largura in zip(linha.cells, larguras):
                    c.width = Cm(largura)
        doc.add_paragraph().paragraph_format.space_after = Pt(2)

    # Capa: um bloco escuro com o título e, abaixo, os dados do trabalho.
    capa = doc.add_table(rows=1, cols=1)
    celula = capa.rows[0].cells[0]
    sombra(celula._tc.get_or_add_tcPr(), ESCURO)
    folga(celula, 560, 480, 700)

    def na_capa(texto: str, tamanho: float, negrito: bool = False, cor=branco,
                antes: float = 0, depois: float = 0, novo: bool = True) -> None:
        p = celula.add_paragraph() if novo else celula.paragraphs[0]
        p.paragraph_format.space_before, p.paragraph_format.space_after = Pt(antes), Pt(depois)
        r = p.add_run(str(texto))
        r.bold, r.font.size, r.font.color.rgb = negrito, Pt(tamanho), cor

    na_capa(_emissor(d), 15, True, novo=False)
    na_capa(_titulo_documento(d), 13, cor=claro, antes=190, depois=4)
    na_capa(m["empresa"], 34, True, depois=150)
    na_capa("Confidencial", 10, cor=RGBColor(0xff, 0x9c, 0x8a))
    espaco = doc.add_paragraph()
    espaco.paragraph_format.space_after = Pt(6)
    tabela([], [[r_, v_] for r_, v_ in _linhas_capa(d)], [4.8, 11.6])
    doc.paragraphs[-1].add_run().add_break(WD_BREAK.PAGE)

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
    if ok["plano"]["tasks"]:
        doc.add_heading("1.2 Plano de Correção", 2)
        par(_frase_plano(ok["plano"]))
        tabela(["", "O que fazer", "Gravidade", "Esforço"],
               [[str(i)] + linha for i, linha in enumerate(_linhas_plano(ok["plano"]), 1)],
               [1, 9.4, 2.8, 3])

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
        par(x["entradas_texto"])
        tabela(["Entrada sem sinal de login", "Local"],
               [linha[:2] for linha in x["entradas_abertas"]], [6.6, 9.6])
    if review and x["camadas"]:
        doc.add_heading("3.5 Cobertura da Auditoria", 2)
        par(x["cobertura_texto"])
        tabela(["Camada", "Situação", "Arquivos"], x["camadas"], [9.2, 4, 3])
        if x["lacunas"]:
            par("O que ficou de fora ou merece atenção:", negrito=True, depois=3)
            for l in x["lacunas"]:
                doc.add_paragraph(str(l), style="List Bullet")

    deps = [v for v in vulns if _eh_biblioteca(v)]
    doc.add_heading("4. Resumo das Vulnerabilidades", 1)
    tabela(["Vulnerabilidade", "Criticidade", "Impacto ao Negócio"],
           [[f"{v['id']}: {v['nome']}", v["severidade"], v["impacto_resumo"]]
            for v in vulns if not _eh_biblioteca(v)]
           + ([[f"{len(deps)} biblioteca(s) com vulnerabilidade publicada", deps[0]["severidade"],
                deps[0]["impacto_resumo"]]] if deps else []) or [["Nenhuma vulnerabilidade registrada", "", ""]],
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
    if deps:
        doc.add_heading("Bibliotecas com Vulnerabilidade Publicada", 2)
        par(deps[0]["impacto_negocio"])
        tabela(["ID", "Biblioteca", "Versão", "Atualizar para", "Gravidade", "Principal aviso"],
               _linhas_bibliotecas(deps), [1.7, 2.9, 1.8, 2.6, 2.1, 5.1])
    for v in vulns:
        if _eh_biblioteca(v):
            continue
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
        # Numeração escrita: a lista numerada do Word continuaria de uma falha para a outra.
        for i, r_ in enumerate(v["recomendacoes"], 1):
            par(str(r_) if len(v["recomendacoes"]) == 1 else f"{i}. {r_}", depois=3)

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

    doc.core_properties.title = f"{_titulo_documento(d)} - {m['empresa']}"
    doc.core_properties.author = _emissor(d)
    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()
