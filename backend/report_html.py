"""Relatório em HTML e a versão que vira PDF.

Um único documento, sem script e sem nada buscado na rede: abre no navegador, funciona no
celular e é o mesmo que o Chromium imprime em PDF. O resumo executivo usa os mesmos blocos
do relatório completo, em uma ou duas páginas.

As bibliotecas vulneráveis saem em uma tabela única. Repetir a ficha completa para cada uma
enche o documento de páginas iguais; o detalhe de cada aviso continua no findings.json.
"""

from __future__ import annotations

import base64
import html
import re
from pathlib import Path

from . import __version__, findings_json, plano
from .models import SEVERITY_LABEL, Scan

ROOT = Path(__file__).resolve().parent.parent
ORDEM = ["Crítico", "Alto", "Médio", "Baixo", "Informativo"]
# Cor do texto sobre fundo claro e cor das barras (que também aparecem em fundo escuro).
COR = {"Crítico": "#c62828", "Alto": "#a84d00", "Médio": "#7a5b00", "Baixo": "#2a69ad",
       "Informativo": "#5c626e"}
COR_BARRA = {"Crítico": "#ff5a45", "Alto": "#f2a03d", "Médio": "#e9dda0",
             "Baixo": "#8fb8e6", "Informativo": "#b4b9c4"}
PLURAL = {"Crítico": ("crítica", "críticas"), "Alto": ("alta", "altas"),
          "Médio": ("média", "médias"), "Baixo": ("baixa", "baixas"),
          "Informativo": ("informativa", "informativas")}
NIVEL = {
    "Crítico": ("Risco crítico", "Há falhas que permitem acesso a dados ou contas sem "
                "autenticação. A correção delas deve vir antes de qualquer publicação."),
    "Alto": ("Risco alto", "Há falhas sérias, exploráveis em condições realistas. "
             "Recomenda-se corrigi-las antes da próxima versão."),
    "Médio": ("Risco moderado", "As falhas encontradas têm impacto limitado ou dependem de "
              "outra falha para serem exploradas."),
    "Baixo": ("Risco baixo", "Os apontamentos são de boas práticas e defesa adicional."),
    "Informativo": ("Sem falhas relevantes", "As verificações executadas não encontraram "
                    "falhas com impacto.")}

_fontes_cache: str | None = None


def _fontes_css() -> str:
    """Archivo e JetBrains Mono embutidas no documento."""
    global _fontes_cache
    if _fontes_cache is None:
        partes = []
        for familia, arquivo, pesos in (("Archivo", "archivo", (400, 600, 800)),
                                        ("JetBrains Mono", "jetbrains-mono", (400,))):
            for peso in pesos:
                arq = ROOT / "frontend" / "fonts" / f"{arquivo}-latin-{peso}-normal.woff2"
                try:
                    dados = base64.b64encode(arq.read_bytes()).decode()
                except OSError:
                    continue
                partes.append(f"@font-face{{font-family:'{familia}';font-style:normal;"
                              f"font-weight:{peso};font-display:swap;"
                              f"src:url(data:font/woff2;base64,{dados}) format('woff2')}}")
        _fontes_cache = "".join(partes)
    return _fontes_cache


def _css_str(texto: str) -> str:
    """Texto seguro para uma string de CSS (cabeçalho e rodapé das páginas do PDF)."""
    t = " ".join(str(texto or "").split())[:90]
    return (t.replace("\\", "\\\\").replace('"', '\\"').replace("<", "\\3C ")
            .replace(">", "\\3E "))


_CSS = """
:root{--tinta:#1a1d24;--cinza:#5c626e;--linha:#e2e5ea;--acento:#b23f2a;--suave:#f3f4f7;
  --mono:"JetBrains Mono","SFMono-Regular",Consolas,"Liberation Mono",Menlo,monospace}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%;scroll-behavior:smooth}
body{margin:0;background:#e9ebef;color:var(--tinta);
  font:16px/1.62 Archivo,"Segoe UI",system-ui,-apple-system,Arial,sans-serif;
  -webkit-print-color-adjust:exact;print-color-adjust:exact}
a{color:inherit}
.folha{max-width:940px;margin:0 auto;background:#fff;padding:0 72px 72px}
.capa{margin:0 -72px 56px;padding:56px 72px 48px;min-height:640px;background:var(--tinta);
  color:#fff;display:flex;flex-direction:column;justify-content:space-between}
.capa-topo{display:flex;justify-content:space-between;align-items:baseline;gap:16px}
.marca{font-weight:800;font-size:22px;letter-spacing:-.02em}
.confidencial{font-size:14px;font-weight:600;color:#ff9c8a}
.capa .tipo{font-size:19px;color:#d3d6dd;margin:0 0 10px}
.capa h1{font-size:60px;line-height:1.02;font-weight:800;letter-spacing:-.035em;margin:0;
  overflow-wrap:anywhere;text-wrap:balance}
table.meta{border-collapse:collapse;width:100%}
table.meta td{padding:11px 24px 11px 0;vertical-align:top;font-size:16px;
  border-top:1px solid #3a3f4b}
table.meta td:first-child{color:#b4b9c4;width:210px}
h2{font-size:30px;line-height:1.15;font-weight:800;letter-spacing:-.025em;margin:72px 0 18px;
  text-wrap:balance}
h3{font-size:20px;line-height:1.3;font-weight:800;letter-spacing:-.01em;margin:38px 0 10px}
h4{font-size:16px;line-height:1.35;font-weight:600;margin:0 0 4px}
p{margin:0 0 14px;max-width:74ch}
ul,ol{margin:0 0 16px;padding-left:22px}
li{margin:0 0 6px}
.fraco{color:var(--cinza)}
.mono{font-family:var(--mono);font-size:.86em;overflow-wrap:anywhere}
.sev{font-weight:600;white-space:nowrap}

/* Índice */
.indice{list-style:none;margin:0 0 8px;padding:0;columns:2;column-gap:40px}
.indice li{break-inside:avoid;margin:0}
.indice a{display:block;padding:9px 0;border-bottom:1px solid var(--linha);
  text-decoration:none}
.indice a:hover{color:var(--acento)}

/* Faixa de risco */
.risco{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.2fr);gap:28px 48px;
  align-items:center;background:var(--tinta);color:#fff;border-radius:16px;padding:28px 32px;
  margin:4px 0 28px;break-inside:avoid}
.risco .nota{font-size:74px;line-height:1;font-weight:800;letter-spacing:-.05em}
.risco .nivel{font-size:20px;font-weight:600;color:#ff9c8a;margin-left:12px}
.risco p{color:#d3d6dd;margin:12px 0 0;font-size:15px;line-height:1.5}
.barra{display:flex;gap:3px;height:14px}
.barra span{display:block;height:100%;min-width:5px}
.barra span:first-child{border-radius:4px 0 0 4px}
.barra span:last-child{border-radius:0 4px 4px 0}
.contas{display:flex;gap:28px;margin:14px 0 0}
.contas div{flex:1;font-size:15px}
.contas b{display:block;font-size:30px;line-height:1.1;font-weight:800}
.risco .obs{font-size:14px;color:#b4b9c4;margin-top:12px}

/* Tabelas */
table.dados{width:100%;border-collapse:collapse;margin:10px 0 26px;font-size:15px;
  line-height:1.48}
table.dados th{text-align:left;font-weight:600;color:var(--cinza);font-size:14px;
  border-bottom:1.5px solid var(--tinta);padding:7px 16px 7px 0;vertical-align:bottom}
table.dados td{border-bottom:1px solid var(--linha);padding:10px 16px 10px 0;
  vertical-align:top;overflow-wrap:anywhere}
table.dados td:last-child,table.dados th:last-child{padding-right:0}
table.dados td p{margin:0}
table.ficha td:first-child{width:180px;color:var(--cinza)}
td.ord{width:34px;font-size:19px;font-weight:800;color:var(--cinza)}
td.nq,th.nq{white-space:nowrap;overflow-wrap:normal}
table.plano td{padding-top:13px;padding-bottom:13px}
table.plano b{display:block;font-size:16.5px;line-height:1.35}

/* Barras de categoria */
.graficos{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:28px 48px;
  margin:12px 0 30px}
.grafico{break-inside:avoid}
.gb-linha{display:grid;grid-template-columns:minmax(0,1.5fr) minmax(0,1fr) 24px;gap:12px;
  align-items:center;padding:5px 0;font-size:14.5px;line-height:1.35}
.gb-trilho{display:block;height:10px;background:var(--suave);border-radius:3px}
.gb-trilho i{display:block;height:100%;background:var(--tinta);border-radius:3px}
.gb-n{text-align:right;font-weight:600}

/* Ficha de cada falha */
.vuln{margin:0 0 44px;padding-top:26px;border-top:1.5px solid var(--tinta)}
.vuln-topo{display:flex;justify-content:space-between;align-items:baseline;gap:20px;
  font-size:15px;color:var(--cinza)}
.vuln h3{font-size:24px;margin:2px 0 16px;letter-spacing:-.02em;text-wrap:balance}
.dl{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px 28px;margin:0 0 20px;
  padding:16px 20px;background:var(--suave);border-radius:12px;font-size:14.5px;line-height:1.45}
.dl div{min-width:0}
.dl .toda{grid-column:1 / -1}
.dl .larga{grid-column:span 2}
.dl dt{color:var(--cinza);font-size:13.5px}
.dl dd{margin:0;overflow-wrap:anywhere}
.duas{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:20px 40px;
  margin:0 0 20px}
.duas p,.duas ol{margin:0}
.nota-loc{font-size:14.5px;margin:0 0 20px}
.nota-loc .mono{margin-right:14px;display:inline-block;max-width:100%}
.cod-rotulo{overflow-wrap:anywhere;font-size:14px;color:var(--cinza);margin:0 0 6px}
pre.codigo{background:var(--suave);border-radius:12px;padding:12px 0;margin:0 0 8px;
  color:var(--tinta);font:13px/1.65 var(--mono);white-space:normal}
pre.codigo span.l{display:flex;padding-right:16px}
pre.codigo span.l i{flex:0 0 58px;padding-right:16px;text-align:right;font-style:normal;
  color:#737987}
pre.codigo span.l code{font:inherit;flex:1;min-width:0;white-space:pre-wrap;
  overflow-wrap:anywhere}
pre.codigo span.alvo{background:#fbdcd5}
pre.codigo span.alvo i{color:var(--acento);font-weight:600}
.nota-cod{font-size:14.5px;color:var(--cinza);margin:0 0 20px}
.rodape{margin-top:56px;padding-top:18px;border-top:1px solid var(--linha);font-size:14px;
  color:var(--cinza)}

/* Resumo executivo */
.resumo{padding-top:44px}
.resumo header{display:flex;justify-content:space-between;align-items:flex-start;gap:24px;
  margin:0 0 22px}
.resumo h1{font-size:38px;line-height:1.05;letter-spacing:-.03em;font-weight:800;margin:0;
  overflow-wrap:anywhere}
.resumo header p{margin:6px 0 0;color:var(--cinza)}
.resumo h2{font-size:22px;margin:30px 0 8px}

@media screen and (max-width:760px){
  body{font-size:16px}.folha{padding:0 20px 44px}
  .capa{margin:0 -20px 40px;padding:28px 20px 32px;min-height:520px}.capa h1{font-size:40px}
  h2{font-size:25px;margin-top:54px}.vuln h3{font-size:21px}
  .capa{gap:36px}table.meta,table.meta tbody,table.meta tr{display:block}
  table.meta td{display:block;padding:0;border:0}
  table.meta td:first-child{width:auto;padding-top:10px;border-top:1px solid #3a3f4b;font-size:14px}
  table.meta td+td{padding-bottom:10px}
  .indice{columns:1}.risco,.graficos,.duas{grid-template-columns:minmax(0,1fr)}
  .risco{padding:22px 20px}.dl{grid-template-columns:repeat(2,minmax(0,1fr))}
  .contas{gap:14px}.contas b{font-size:25px}
  .rola{overflow-x:auto}.rola table.dados{min-width:620px}
  table.ficha td:first-child{width:112px}
  pre.codigo span.l i{flex-basis:44px;padding-right:10px}
  .resumo header{display:block}
}
@media print{
  html,body{background:#fff}
  body{font-size:10.2pt;line-height:1.55}
  .folha{max-width:none;padding:0}
  .capa{page:capa;margin:0;width:210mm;height:297mm;min-height:0;padding:24mm 20mm 20mm;
    break-after:page}
  .marca{font-size:15pt}.confidencial{font-size:10pt}.capa .tipo{font-size:14pt}
  .capa h1{font-size:46pt}table.meta td{font-size:11pt;padding:8pt 16pt 8pt 0}
  table.meta td:first-child{width:52mm}
  h2{font-size:20pt;margin:26pt 0 10pt;break-after:avoid}
  h2.nova{break-before:page;margin-top:0}
  h3{font-size:13.5pt;margin:15pt 0 4pt;break-after:avoid}
  h4{font-size:10.6pt}h4,.cod-rotulo,.vuln-topo{break-after:avoid}
  p{margin-bottom:8pt;orphans:3;widows:3}
  table.dados{font-size:9.6pt;margin:4pt 0 13pt}
  table.dados th{font-size:9pt;padding:4pt 10pt 4pt 0}
  table.dados td{padding:6pt 10pt 6pt 0}
  table.plano td{padding-top:7pt;padding-bottom:7pt}table.plano b{font-size:11pt}
  td.ord{font-size:13pt}
  thead{display:table-header-group}tr{break-inside:avoid}
  .risco{padding:16pt 20pt;border-radius:9pt;margin:2pt 0 16pt;gap:14pt 28pt}
  .risco .nota{font-size:44pt}.risco .nivel{font-size:13pt;margin-left:7pt}
  .risco p{font-size:9.6pt;margin-top:7pt}.risco .obs{font-size:9pt}
  .contas{gap:16pt;margin-top:9pt}.contas div{font-size:9.6pt}.contas b{font-size:18pt}
  .barra{height:9pt}
  .gb-linha{font-size:9.4pt;padding:3pt 0}.gb-trilho{height:6.5pt}
  .graficos{gap:14pt 30pt;margin:6pt 0 16pt}
  .vuln{margin:0 0 20pt;padding-top:11pt}
  .cabeca{break-inside:avoid;break-after:avoid}.duas,.fecho{break-inside:avoid}
  p{max-width:none}
  .vuln-topo{font-size:9.6pt}.vuln h3{font-size:15pt;margin:1pt 0 8pt}
  .dl{font-size:9.2pt;padding:9pt 12pt;gap:7pt 16pt;margin-bottom:11pt;border-radius:7pt;
    break-inside:avoid}
  .dl dt{font-size:8.8pt}
  .duas{gap:10pt 24pt;margin-bottom:11pt}
  .cod-rotulo{font-size:9.2pt;margin-bottom:3pt}
  pre.codigo{font-size:8.2pt;padding:7pt 0;border-radius:7pt;margin-bottom:5pt;
    break-inside:avoid}
  pre.codigo span.l i{flex-basis:32pt;padding-right:9pt}
  .nota-cod,.nota-loc{font-size:9.4pt;margin-bottom:9pt}
  .nota-loc .mono{margin-right:9pt}
  h3.nova{break-before:page;margin-top:0}
  .indice a{padding:5.5pt 0}
  .rodape{font-size:9pt;margin-top:24pt}
  .resumo{padding:0}.resumo h1{font-size:26pt}.resumo h2{font-size:14.5pt;margin:16pt 0 4pt}
  .resumo header{margin-bottom:12pt}
  a{text-decoration:none}
}
"""


def _e(texto) -> str:
    return html.escape(str(texto or ""), quote=True)


def _paragrafos(texto: str) -> str:
    partes = [p.strip() for p in str(texto or "").split("\n\n") if p.strip()]
    return "".join(f"<p>{_e(' '.join(p.split()))}</p>" for p in partes)


def _tabela(cabecalho: list[str], linhas: list[list[str]], classe: str = "",
            nq: tuple[int, ...] = ()) -> str:
    """Tabela com células já escapadas. nq: colunas que não quebram linha."""
    def c(i: int) -> str:
        return ' class="nq"' if i in nq else ""
    th = "".join(f"<th{c(i)}>{_e(t)}</th>" for i, t in enumerate(cabecalho))
    corpo = "".join("<tr>" + "".join(f"<td{c(i)}>{t}</td>" for i, t in enumerate(linha))
                    + "</tr>" for linha in linhas)
    cab = f"<thead><tr>{th}</tr></thead>" if cabecalho else ""
    rola = "rola" if len(linhas[0] if linhas else []) > 3 else ""
    return (f'<div class="{rola}"><table class="dados {classe}">{cab}<tbody>{corpo}'
            "</tbody></table></div>")


def _sev(sev: str) -> str:
    return f'<span class="sev" style="color:{COR.get(sev, COR["Informativo"])}">{_e(sev)}</span>'


def _mono(t) -> str:
    return f'<span class="mono">{_e(t)}</span>'


def _esforco_total(vulns: list[dict]) -> str:
    """Soma das estimativas de correção."""
    lo = hi = 0.0
    sem = 0
    for v in vulns:
        x = plano.horas((v.get("remediacao") or {}).get("tempo_estimado"))
        if x is None:
            sem += 1
            continue
        lo, hi = lo + x[0], hi + x[1]
    if not hi:
        return "a estimar"
    a, b = round(lo), round(hi)
    txt = f"{a} h" if a == b else f"{a} a {b} h"
    return txt + (f" (mais {sem} sem estimativa)" if sem else "")


def _barras(linhas: list[tuple[str, int]], titulo: str) -> str:
    if not linhas:
        return ""
    maior = max(n for _r, n in linhas) or 1
    corpo = "".join(
        f'<div class="gb-linha"><span>{_e(r)}</span><span class="gb-trilho">'
        f'<i style="width:{n / maior * 100:.1f}%"></i></span><span class="gb-n">{n}</span></div>'
        for r, n in linhas)
    return f'<div class="grafico"><h4>{_e(titulo)}</h4>{corpo}</div>'


_OWASP_PT = {
    "A01": "Controle de acesso quebrado", "A02": "Falhas de criptografia",
    "A03": "Injeção", "A04": "Design inseguro", "A05": "Configuração incorreta",
    "A06": "Componentes vulneráveis", "A07": "Identificação e autenticação",
    "A08": "Integridade de software e dados", "A09": "Registro e monitoramento",
    "A10": "SSRF"}


def _confirmada(v: dict) -> bool:
    return v.get("confianca") == "confirmed"


def _eh_biblioteca(v: dict) -> bool:
    return plano.eh_biblioteca(v.get("categoria_numero") or 0, v["nome"])


def _faixa_risco(vulns: list[dict]) -> str:
    """A mesma leitura da tela: nota da falha mais grave, contagem e o que está confirmado."""
    abertas = [v for v in vulns if not v["status"].startswith("Corrigido")]
    conf = [v for v in abertas if _confirmada(v)]
    base = conf or abertas
    nota = round(max((v.get("risco") or 0 for v in base), default=0))
    pior = next((s for s in ORDEM if any(v["severidade"] == s for v in base)), "Informativo")
    nome, texto = NIVEL[pior]
    if abertas and not conf:
        nome, texto = "Indícios a revisar", ("Nenhuma falha foi confirmada. Os itens são "
                                             "indícios da busca por padrões e precisam de "
                                             "revisão.")
    por = [(s, sum(1 for v in abertas if v["severidade"] == s)) for s in ORDEM]
    por = [(s, n) for s, n in por if n]
    barra = "".join(f'<span style="flex:{n};background:{COR_BARRA[s]}"></span>' for s, n in por)
    contas = "".join(f'<div><b style="color:{COR_BARRA[s]}">{n}</b>'
                     f"{PLURAL[s][0 if n == 1 else 1]}</div>" for s, n in por)
    n_ind = len(abertas) - len(conf)
    if n_ind and conf:
        obs = (f"{len(conf)} " + ("confirmada" if len(conf) == 1 else "confirmadas")
               + f". {n_ind} " + ("é indício" if n_ind == 1 else "são indícios")
               + " a revisar, fora da nota.")
    elif conf:
        obs = "Todas confirmadas."
    else:
        obs = ""
    direita = (f'<div><div class="barra">{barra}</div><div class="contas">{contas}</div>'
               + (f'<p class="obs">{obs}</p>' if obs else "") + "</div>") if por else ""
    return (f'<div class="risco"><div><span class="nota">{nota}</span>'
            f'<span class="nivel">{nome}</span><p>{texto}</p></div>{direita}</div>')


def _tabela_plano(p: dict) -> str:
    rotulo = {s.value: r for s, r in SEVERITY_LABEL.items()}
    linhas = [[f'<span class="ord">{i}</span>',
               f"<b>{_e(t['title'])}</b><span class=\"fraco\">{_e(t['detail'])}</span>",
               "A confirmar" if t["kind"] == "indicios" else _sev(rotulo[t["severity"]]),
               _e(t["effort"])] for i, t in enumerate(p["tasks"], 1)]
    corpo = _tabela(["", "O que fazer", "Gravidade", "Esforço"], linhas, "plano", (2, 3))
    return corpo.replace('<td><span class="ord">', '<td class="ord"><span>')


def _codigo(texto: str, primeira: int | None, alvo: list | None) -> str:
    """Trecho em fundo claro, com número de linha e a linha da falha destacada."""
    ini, fim = (alvo or [None, None])[:2]
    linhas = []
    for i, linha in enumerate(str(texto).split("\n")):
        n = primeira + i if primeira else None
        marcada = n is not None and ini and ini <= n <= (fim or ini)
        linhas.append(f'<span class="l{" alvo" if marcada else ""}"><i>{n or ""}</i>'
                      f"<code>{_e(linha) or ' '}</code></span>")
    return f'<pre class="codigo">{"".join(linhas)}</pre>'


# Frases padrão da triagem, já ditas pela situação e pela validação da ficha.
_GENERICAS = ("O trecho corresponde ao padrão descrito", "O padrão identificado no trecho")


def _ficha_falha(v: dict, review: bool) -> str:
    P = [f'<section class="vuln" id="{_e(v["id"])}"><div class="cabeca">',
         f'<div class="vuln-topo"><span>{_e(v["id"])}</span><span>{_sev(v["severidade"])}'
         f', {_e(v["status"].lower())}</span></div>',
         f"<h3>{_e(v['nome'])}</h3>", '<dl class="dl">']

    def dd(rot: str, val: str, classe: str = "") -> None:
        P.append(f'<div{f" class={classe}" if classe else ""}><dt>{rot}</dt>'
                 f"<dd>{val}</dd></div>")
    m = re.search(r"\((\d+(?:\.\d+)?)\)\s*$", v["cvss"])
    dd("Arquivo" if review else "Endpoint", _mono(v["endpoint"]), "toda")
    dd("CWE", _e(v["cwe"]))
    dd("OWASP", _e(v["owasp"]))
    dd("Esforço de correção", _e(v["remediacao"]["tempo_estimado"]))
    dd("CVSS v3.1", (f"<b>{m.group(1).replace('.', ',')}</b>, "
                     + _e(v["cvss"][:m.start()].strip().split("/", 1)[-1])) if m
       else _e(v["cvss"]))
    if not review:
        dd("Autenticação", _e(v["autenticacao"]), "toda")
    if v.get("validacao"):
        dd("Validação", _e(v["validacao"]), "larga")
    recs = v["recomendacoes"]
    corrigir = (f"<p>{_e(recs[0])}</p>" if len(recs) == 1 else
                "<ol>" + "".join(f"<li>{_e(r)}</li>" for r in recs) + "</ol>")
    P.append(f'</dl></div><div class="duas"><div><h4>O que acontece</h4>'
             f'<p>{_e(v["descricao"])}</p></div><div><h4>Como corrigir</h4>{corrigir}</div></div>')
    for i, p in enumerate(v["prova_conceito"]):
        for chave, rotulo in (("codigo", p.get("codigo_rotulo") or "Trecho de código"),
                              ("comando", "Comando utilizado"),
                              ("payload", "Payload utilizado"),
                              ("output", "Resposta obtida")):
            if not p.get(chave):
                continue
            if chave == "codigo" and i > 0 and not p.get("codigo_linha"):
                P.append('<div class="fecho"><h4>Também aparece em</h4><p class="nota-loc">'
                         + " ".join(_mono(x) for x in str(p[chave]).split("\n"))
                         + "</p></div>")
                continue
            P.append(f'<p class="cod-rotulo">{_e(rotulo)}</p>'
                     + _codigo(p[chave], p.get("codigo_linha"), p.get("codigo_alvo")))
        texto = str(p.get("explicacao") or "")
        if texto and i == 0 and not texto.startswith(_GENERICAS):
            P.append(f'<p class="nota-cod">{_e(texto)}</p>')
    P.append(f'<div class="fecho"><h4>Impacto ao negócio</h4><p>{_e(v["impacto_negocio"])}</p>'
             "</div></section>")
    return "".join(P)


def _tabela_bibliotecas(deps: list[dict]) -> str:
    linhas = []
    for v in deps:
        b = plano.biblioteca(v["nome"], v["descricao"], v["recomendacoes"])
        aviso = b["principais"][0] if b["principais"] else ""
        mais = b["avisos"] - 1
        linhas.append([
            _e(v["id"]), f"<b>{_e(b['nome'])}</b>", _e(b["versao"]),
            _e(b["destino"] + " ou superior") if b["destino"]
            else "mais recente",
            _sev(v["severidade"]),
            _e(aviso) + (f' <span class="fraco">e mais {mais}</span>' if mais > 0 else "")])
    return _tabela(["ID", "Biblioteca", "Versão", "Atualizar para", "Gravidade",
                    "Principal aviso"], linhas, "bibliotecas", (0, 1, 2, 3, 4))


def _graficos(vulns: list[dict], review: bool) -> str:
    partes = []
    if review:
        por_cat: dict[str, int] = {}
        for v in vulns:
            por_cat[v.get("categoria") or "Outros"] = por_cat.get(
                v.get("categoria") or "Outros", 0) + 1
        partes.append(_barras(sorted(por_cat.items(), key=lambda t: -t[1]), "Por categoria"))
    por_owasp: dict[str, int] = {}
    for v in vulns:
        mo = re.match(r"(A\d{2}):20\d\d", str(v.get("owasp") or ""))
        if mo and mo.group(1) in _OWASP_PT:
            por_owasp[mo.group(1)] = por_owasp.get(mo.group(1), 0) + 1
    if por_owasp:
        partes.append(_barras([(f"{k} {_OWASP_PT[k]}", por_owasp[k])
                               for k in sorted(por_owasp)], "Por OWASP Top 10 (2021)"))
    return f'<div class="graficos">{"".join(partes)}</div>' if partes else ""


def _pagina_css(titulo: str, empresa: str, emissor: str, capa: bool) -> str:
    """Cabeçalho e rodapé das páginas do PDF. A capa ocupa a folha inteira, sem eles."""
    f = "font:400 8pt Archivo,Arial,sans-serif;color:#5c626e"
    css = ('@page{size:A4;margin:22mm 18mm 20mm;'
           '@top-left{content:"' + _css_str(emissor) + '";font:600 8pt Archivo,Arial,'
           'sans-serif;color:#1a1d24}'
           '@top-right{content:"Confidencial";' + f + '}'
           '@bottom-left{content:"' + _css_str(f"{titulo}, {empresa}") + '";' + f + '}'
           '@bottom-right{content:counter(page);font:600 8pt Archivo,Arial,sans-serif;'
           'color:#1a1d24}}')
    if capa:
        css += ('@page capa{size:A4;margin:0;@top-left{content:none}@top-right{content:none}'
                '@bottom-left{content:none}@bottom-right{content:none}}')
    return css


def _documento(titulo: str, empresa: str, emissor: str, corpo: str, capa: bool = True) -> str:
    return ('<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
            "style-src 'unsafe-inline'; img-src data:; font-src data:\">"
            '<meta name="robots" content="noindex">'
            f"<title>{_e(titulo)}: {_e(empresa)}</title>"
            f"<style>{_fontes_css()}{_CSS}{_pagina_css(titulo, empresa, emissor, capa)}</style>"
            f'</head><body><main class="folha{"" if capa else " resumo"}">{corpo}</main>'
            "</body></html>")


def to_html_resumo(scan: Scan) -> str:
    """Resumo executivo: risco, plano e o que falta, para quem decide."""
    from . import report
    d = findings_json.build(scan)
    m, vulns, ok = d["meta"], d["vulnerabilidades"], d["openklock"]
    review = ok["modo"] == "review"
    P = [f'<header><div><h1>{_e(m["empresa"])}</h1><p>Resumo executivo da revisão de código, '
         f'{_e(m["data_execucao"])}</p></div><div class="marca">{_e(report._emissor(d))}</div>'
         "</header>", _faixa_risco(vulns), _paragrafos(d["sumario_executivo"])]
    if ok["plano"]["tasks"]:
        P.append(f"<h2>Plano de correção</h2><p>{_frase_plano(ok['plano'])}</p>"
                 + _tabela_plano(ok["plano"]))
    if vulns:
        P.append("<h2>Onde estão as falhas</h2>" + _graficos(vulns, review))
    if ok["limitacoes"]:
        P.append("<h2>O que esta auditoria não cobre</h2><ul>"
                 + "".join(f"<li>{_e(x)}</li>" for x in ok["limitacoes"])
                 + "<li>Testes na aplicação em funcionamento e na infraestrutura de "
                 "hospedagem.</li></ul>")
    P.append(f'<p class="rodape">Gerado pelo OpenKlock {_e(__version__)}. O detalhe técnico de '
             "cada falha está no relatório completo.</p>")
    return _documento("Resumo Executivo", m["empresa"], report._emissor(d), "".join(P), False)


def _frase_plano(p: dict) -> str:
    n, t = p["open"], len(p["tasks"])
    return (f"{n} " + ("achado em aberto reunido" if n == 1 else "achados em aberto reunidos")
            + f" em {t} " + ("tarefa" if t == 1 else "tarefas")
            + f", na ordem de fazer. Esforço estimado de {p['effort']} de desenvolvimento.")


def to_html(scan: Scan) -> str:
    """Relatório completo em um único arquivo HTML."""
    from . import report
    d = findings_json.build(scan)
    m, vulns, ok = d["meta"], d["vulnerabilidades"], d["openklock"]
    review = ok["modo"] == "review"
    titulo, emissor = report._titulo_documento(d), report._emissor(d)
    x = report._extras(d)
    codigo = [v for v in vulns if not _eh_biblioteca(v)]
    deps = [v for v in vulns if _eh_biblioteca(v)]
    P: list[str] = []
    a = P.append
    secoes: list[tuple[str, str]] = []

    def h2(texto: str, nova: bool = False) -> None:
        ancora = f"s{len(secoes) + 1}"
        secoes.append((ancora, texto))
        a(f'<h2 id="{ancora}"{" class=nova" if nova else ""}>{_e(texto)}</h2>')

    # 1
    h2("1. Sumário Executivo", True)
    if vulns:
        a(_faixa_risco(vulns))
    a(_paragrafos(d["sumario_executivo"]) or "<p>Sumário não disponível.</p>")
    a("<h3>1.1 Resumo de Vulnerabilidades Encontradas</h3>")
    if vulns:
        por = report._contagem(vulns)
        a(_tabela(["Severidade", "Total", "No código", "Bibliotecas", "Confirmadas"], [
            [_sev(s), f"<b>{len(por[s])}</b>",
             str(sum(1 for v in por[s] if not _eh_biblioteca(v))),
             str(sum(1 for v in por[s] if _eh_biblioteca(v))),
             str(sum(1 for v in por[s] if _confirmada(v)))] for s in ORDEM if por[s]]))
        if ok["plano"]["tasks"]:
            a(f"<h3>1.2 Plano de Correção</h3><p>{_frase_plano(ok['plano'])}</p>")
            a(_tabela_plano(ok["plano"]))
    else:
        a("<p>Nenhuma vulnerabilidade foi registrada nesta execução.</p>")

    # 2
    e = d["escopo"]
    h2("2. Escopo e Metodologia", True)
    a(f"<h3>2.1 Escopo do Teste</h3><p>{_e(e['texto'])}</p>")
    linhas = []
    if review:
        linhas += [["Repositório", _mono(e.get("repositorio"))],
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
        a("<h4>Limitações desta execução</h4><ul>"
          + "".join(f"<li>{_e(l)}</li>" for l in ok["limitacoes"]) + "</ul>")
    met = d["metodologia"]
    a(f"<h3>2.2 Metodologia Utilizada</h3><p>{_e(met['descricao'])}</p>")
    a(_tabela(["Fase", "Nome", "Descrição"],
              [[_e(f["fase"]), _e(f["nome"]), _e(f["descricao"])] for f in met["fases"]],
              "fases", (0,)))
    if met["ferramentas"]:
        a("<p>Camadas e ferramentas executadas: " + _e("; ".join(met["ferramentas"])) + ".</p>")
    if x["guias"]:
        a("<p>Guias de revisão aplicados à stack: " + _e(", ".join(x["guias"])) + ".</p>")

    # 3
    s = d["superficie"]
    h2("3. Superfície de Ataque Mapeada", True)
    a(f"<p>{_e(s['texto'])}</p>")
    if s["fingerprinting"]:
        a("<h3>3.2 Fingerprinting de Tecnologias</h3>")
        a(_tabela([], [[_e(f["categoria"]), _e(f["detalhe"])] for f in s["fingerprinting"]],
                  "ficha"))
    if review and s.get("arquivos"):
        a("<h3>3.3 Arquivos com Achados</h3>")
        a(_tabela(["Arquivo", "Lado", "Achados"], [
            [_mono(f["arquivo"]), _e(f["lado"]), str(f["achados"])] for f in s["arquivos"]],
            "", (1, 2)))
    elif s["subdominios"]:
        a("<h3>3.3 Enumeração de Subdomínios</h3>")
        a(_tabela(["Subdomínio", "Situação"], [
            [_mono(f["subdominio"]), _e(f["tecnologia"])] for f in s["subdominios"]]))
    if review and x["entradas"]:
        a(f"<h3>3.4 Pontos de Entrada</h3><p>{_e(x['entradas_texto'])}</p>")
        if x["entradas_abertas"]:
            a(_tabela(["Entrada sem sinal de login", "Local"], [
                [_mono(e1), _mono(e2)] for e1, e2, _e3 in x["entradas_abertas"]]))
    if review and x["camadas"]:
        a(f"<h3>3.5 Cobertura da Auditoria</h3><p>{_e(x['cobertura_texto'])}</p>")
        a(_tabela(["Camada", "Situação", "Arquivos"],
                  [[_e(c1), _e(c2), _e(c3)] for c1, c2, c3 in x["camadas"]], "", (1, 2)))
        if x["lacunas"]:
            a("<h4>O que ficou de fora ou merece atenção</h4><ul>"
              + "".join(f"<li>{_e(l)}</li>" for l in x["lacunas"]) + "</ul>")

    # 4
    h2("4. Resumo das Vulnerabilidades", True)
    if vulns:
        a(_graficos(vulns, review))
        linhas = [[f'<a href="#{_e(v["id"])}">{_e(v["id"])}</a>',
                   f"<b>{_e(v['nome'])}</b>", _sev(v["severidade"]), _e(v["impacto_resumo"])]
                  for v in codigo]
        if deps:
            piores = report._contagem(deps)
            linhas.append(["Seção 6.2", f"<b>{len(deps)} "
                           + ("biblioteca" if len(deps) == 1 else "bibliotecas")
                           + " com vulnerabilidade publicada</b>",
                           _sev(next(s_ for s_ in ORDEM if piores[s_])),
                           _e(deps[0]["impacto_resumo"])])
        a(_tabela(["ID", "Vulnerabilidade", "Criticidade", "Impacto ao Negócio"], linhas,
                  "resumo-vulns", (0, 2)))
    else:
        a("<p>Nenhuma vulnerabilidade registrada.</p>")

    # 5
    h2("5. Cadeia de Ataque")
    if d["cadeia_ataque"]:
        a("<ol>" + "".join(f"<li><b>{_e(c['passo'])}</b><br>{_e(c['descricao'])}</li>"
                           for c in d["cadeia_ataque"]) + "</ol>")
    else:
        a("<p>Nesta execução não foi registrada cadeia de ataque combinando os achados.</p>")

    # 6
    h2("6. Evidências e Recomendações", bool(d["cadeia_ataque"]))
    if not vulns:
        a("<p>Nenhuma vulnerabilidade registrada nesta execução.</p>")
    if codigo:
        if deps:
            a("<h3>6.1 Falhas no Código</h3>")
        for v in codigo:
            a(_ficha_falha(v, review))
    if deps:
        a(f"<h3 class=nova>{'6.2' if codigo else '6.1'} Bibliotecas com Vulnerabilidade Publicada</h3>")
        a(f"<p>{_e(deps[0]['impacto_negocio'])} A atualização costuma ser feita de uma vez, "
          "pelo gerenciador de pacotes, seguida dos testes da aplicação.</p>")
        a(_tabela_bibliotecas(deps))

    # 7
    h2(f"7. {report.TITULO_7}", True)
    if d["testes_sem_exploracao"]:
        a(_tabela(["Vetor de Ataque", "O que foi testado", "Por que não explorável"], [
            [f"<b>{_e(t['vetor'])}</b>", _e(t["testado"]), _e(t["motivo"])]
            for t in d["testes_sem_exploracao"]]))
    else:
        a("<p>Todas as categorias verificadas resultaram em ao menos um achado.</p>")

    # 8
    h2("8. Plano de Remediação Priorizado")
    if vulns:
        linhas = [[_e(v["remediacao"]["prioridade"]), _e(v["id"]), f"<b>{_e(v['nome'])}</b>",
                   _e(v["remediacao"]["acao"]), _e(v["remediacao"]["tempo_estimado"])]
                  for v in report._plano(codigo)]
        if deps:
            linhas.insert(0, ["Alta" if any(v["remediacao"]["prioridade"] == "Alta"
                                            for v in deps) else "Média", "6.2",
                              f"<b>{len(deps)} "
                              + ("biblioteca" if len(deps) == 1 else "bibliotecas") + "</b>",
                              "Atualizar as versões listadas na seção de bibliotecas e repetir "
                              "a análise.", _e(_esforco_total(deps).replace(" h", " horas"))])
        a(_tabela(["Prioridade", "ID", "Vulnerabilidade", "Ação", "Tempo Estimado"], linhas,
                  "", (1, 4)))
    else:
        a("<p>Sem ações de remediação a planejar.</p>")

    # 9
    h2("9. Conclusão")
    a(_paragrafos(d["conclusao"]) or "<p>Conclusão não disponível.</p>")
    if review and x["ameacas"]:
        h2(report.TITULO_APENDICE, True)
        a(f"<p>{_e(report.TEXTO_APENDICE)}</p>")
        a(_tabela([], [["Ativos", _e("; ".join(x["ativos"]))],
                       ["Atores", _e("; ".join(x["atores"]))]], "ficha"))
        if x["fronteiras"]:
            a("<h3>Fronteiras de confiança</h3>")
            a(_tabela(["De", "Para", "Por onde"], [[_e(c) for c in f] for f in x["fronteiras"]]))
        a("<h3>Ameaças</h3>")
        a(_tabela(["Tipo", "Ameaça", "Onde", "Situação", "O que conferir"],
                  [[_e(c) for c in l] for l in x["ameacas"]], "ameacas"))
    a(f'<p class="rodape">Relatório gerado pelo OpenKlock {_e(__version__)}. O conteúdo '
      "reflete o material analisado na data de execução.</p>")

    capa = ('<section class="capa"><div class="capa-topo">'
            f'<div class="marca">{_e(emissor)}</div><div class="confidencial">Confidencial'
            f'</div></div><div><p class="tipo">{_e(titulo)}</p><h1>{_e(m["empresa"])}</h1></div>'
            '<table class="meta">'
            + "".join(f"<tr><td>{r}</td><td>{_e(v)}</td></tr>" for r, v in report._linhas_capa(d))
            + "</table></section>")
    abertura = ("<h2>Informações do Relatório</h2>"
                + _tabela([], [[_e(r), _e(m[c])] for r, c in (
                    ("Data de elaboração", "data_elaboracao"),
                    ("Tipo de relatório", "tipo_relatorio"), ("Versão", "versao"),
                    ("Classificação", "classificacao_detalhe"))], "ficha")
                + "<h3>Conteúdo</h3><ol class=\"indice\">"
                + "".join(f'<li><a href="#{i}">{_e(t)}</a></li>' for i, t in secoes) + "</ol>")
    return _documento(titulo, m["empresa"], emissor, capa + abertura + "".join(P))

