"""Relatórios: findings.json, HTML, Markdown, DOCX, PDF, SARIF e CSV."""

import asyncio
import io
import json

import pytest

from backend import findings_json, report
from backend.models import Confidence, Finding, Scan, ScanStatus, Severity
from backend.review import runner
from backend.textutil import tem_travessao


@pytest.fixture(scope="module")
def auditoria(projeto_versionado, tmp_path_factory):
    mp = pytest.MonkeyPatch()
    mp.setenv("OPENKLOCK_AI_PROVIDER", "rules")
    mp.setenv("OPENKLOCK_WORKSPACE", str(projeto_versionado.parent))
    mp.setenv("OPENKLOCK_RUNS", str(tmp_path_factory.mktemp("runs")))
    # o ambiente_limpo ainda não vale aqui (escopo de módulo): rede desligada à mão
    from backend.review import deps

    async def osv_fora(_deps, _transport=None):
        import httpx
        raise httpx.ConnectError("rede desligada nos testes")
    mp.setattr(deps, "query_osv", osv_fora)
    scan = Scan(target="código", mode="review")

    async def emit(_ev):
        return
    try:
        asyncio.run(runner.run_review(scan, emit, {
            "source": {"kind": "local", "path": "app-vulneravel"},
            "owner": "Empresa Exemplo Ltda.", "authorized": True}))
    finally:
        mp.undo()
    assert scan.status == ScanStatus.DONE
    return scan


def test_findings_json_segue_o_esquema_do_padrao(auditoria):
    d = json.loads(report.to_json(auditoria))
    assert set(d) >= {"meta", "sumario_executivo", "escopo", "metodologia", "superficie",
                      "cadeia_ataque", "vulnerabilidades", "testes_sem_exploracao",
                      "conclusao"}
    m = d["meta"]
    assert m["tipo_teste"] == "Revisão de Código com Foco em Segurança"
    assert m["ambiente"] == "Desenvolvimento" and m["empresa"] == "Empresa Exemplo Ltda."
    assert set(m) == {"empresa", "tipo_teste", "contratante", "data_execucao", "ambiente",
                      "data_elaboracao", "tipo_relatorio", "versao", "classificacao_detalhe"}
    assert [f["nome"] for f in d["metodologia"]["fases"]] == [
        "Reconhecimento", "Busca guiada pelo catálogo", "Segredos e dependências",
        "Validação dos achados", "Modelo de ameaças e relatório"]
    assert d["openklock"]["mapa"]["entradas"] and d["openklock"]["modelo_ameacas"]["ameacas"]
    assert d["openklock"]["cobertura"]["camadas"] and d["openklock"]["guias"]
    assert all(v["validacao"] for v in d["vulnerabilidades"])
    v = d["vulnerabilidades"][0]
    assert set(v) >= {"id", "nome", "severidade", "status", "cvss", "cwe", "owasp", "endpoint",
                      "autenticacao", "escopo", "impacto_resumo", "descricao",
                      "prova_conceito", "impacto_negocio", "recomendacoes", "remediacao"}
    assert v["id"] == "VUL-01" and v["severidade"] == "Crítico"
    assert v["cvss"].startswith("CVSS:3.1/") and v["cvss"].endswith(")")
    assert ":" in v["endpoint"]                                  # arquivo:linha
    passo = v["prova_conceito"][0]
    assert passo["codigo"] and passo["codigo_rotulo"].startswith("Trecho vulnerável (")
    assert passo["explicacao"]
    assert set(v["remediacao"]) == {"prioridade", "acao", "tempo_estimado"}
    assert v["remediacao"]["prioridade"] in ("Alta", "Média", "Baixa")
    assert {x["severidade"] for x in d["vulnerabilidades"]} <= {
        "Crítico", "Alto", "Médio", "Baixo", "Informativo"}
    assert not tem_travessao(json.dumps(d, ensure_ascii=False))


def test_html_tem_as_secoes_na_ordem_e_politica_de_conteudo(auditoria):
    pagina = report.to_html(auditoria)
    ordem = ["Informações do Relatório", "1. Sumário Executivo",
             "1.1 Resumo de Vulnerabilidades Encontradas", "2. Escopo e Metodologia",
             "3. Superfície de Ataque Mapeada", "4. Resumo das Vulnerabilidades",
             "5. Cadeia de Ataque", "6. Evidências e Recomendações",
             "7. Testes Realizados Sem Exploração Confirmada",
             "8. Plano de Remediação Priorizado", "9. Conclusão"]
    corpo = pagina[pagina.index('class="capa"'):]
    indice, resto = corpo.split('class="indice">', 1)
    resto = resto.split("</ol>", 1)[1]
    posicoes = [resto.index(t) for t in ordem[1:]]
    assert ordem[0] in indice and posicoes == sorted(posicoes)
    assert "default-src 'none'" in pagina and "<script" not in pagina.lower()
    assert "http://" not in pagina.replace("http://scripts.sil.org", "")   # nada externo
    assert "Empresa Exemplo Ltda." in pagina and "CONFIDENCIAL" in pagina
    assert not tem_travessao(pagina)
    # bloco de código em fundo claro, nunca terminal escuro
    assert "pre.codigo{background:var(--suave)" in pagina


def test_conteudo_malicioso_e_escapado_no_html_e_no_markdown():
    scan = Scan(target="alvo<script>alert(1)</script>", mode="review",
                owner="<img src=x onerror=alert(1)>", status=ScanStatus.DONE)
    scan.findings = [Finding(
        kind="review", vid="VUL-01", title="Título <script>alert(2)</script> | com barra",
        severity=Severity.HIGH, url="a.js:1", file="a.js", line=1,
        description="</style><script>alert(3)</script>",
        evidence="</pre><script>alert(4)</script>\n```\n# título falso",
        explanation="<b>x</b>", impact="i", recommendations=["r"],
        confidence=Confidence.CONFIRMED)]
    pagina = report.to_html(scan)
    assert "<script" not in pagina.lower() and "<img" not in pagina.lower()
    assert "&lt;script&gt;alert(2)" in pagina
    assert "&lt;img src=x onerror=alert(1)&gt;" in pagina
    # no rodapé de página (texto dentro de CSS) os sinais de menor e maior viram escapes
    assert "\\3C img" in pagina and "</style><script" not in pagina
    md = report.to_markdown(scan)
    assert "<script" not in md.split("```")[0]
    assert "\\| com barra" in md                       # não quebra a tabela
    assert "````" in md                                # cerca maior que a do conteúdo


def test_markdown_tem_a_mesma_estrutura(auditoria):
    md = report.to_markdown(auditoria)
    for titulo in ("## 1. Sumário Executivo", "## 2. Escopo e Metodologia",
                   "## 6. Evidências e Recomendações", "## 8. Plano de Remediação Priorizado",
                   "## 9. Conclusão", "**PROVA DE CONCEITO**", "### VUL-01:"):
        assert titulo in md
    assert not tem_travessao(md)


def test_sarif_aponta_arquivo_e_linha(auditoria):
    sarif = json.loads(report.to_sarif(auditoria))
    assert sarif["version"] == "2.1.0"
    execucao = sarif["runs"][0]
    assert execucao["tool"]["driver"]["name"] == "OpenKlock"
    assert "igordoin/openklock" in execucao["tool"]["driver"]["informationUri"]
    assert len(execucao["results"]) == len(auditoria.findings)
    local = execucao["results"][0]["locations"][0]["physicalLocation"]
    assert local["artifactLocation"]["uri"] and local["region"]["startLine"] >= 1
    ids = [r["id"] for r in execucao["tool"]["driver"]["rules"]]
    assert len(ids) == len(set(ids))


def test_csv_neutraliza_formulas(auditoria):
    assert report.to_csv(auditoria).splitlines()[0].startswith("id,severidade,titulo")
    scan = Scan(target="t", status=ScanStatus.DONE)
    scan.findings = [Finding(title="=HYPERLINK(\"http://x\")", severity=Severity.LOW,
                             url="+cmd")]
    linha = report.to_csv(scan).splitlines()[1]
    assert "'=HYPERLINK" in linha and "'+cmd" in linha


def test_docx_abre_e_tem_as_secoes(auditoria):
    docx = pytest.importorskip("docx")
    dados = report.to_docx(auditoria)
    doc = docx.Document(io.BytesIO(dados))
    titulos = [p.text for p in doc.paragraphs if p.style.name == "Heading 1"]
    assert titulos[0] == "Informações do Relatório" and titulos[-2] == "9. Conclusão"
    assert titulos[-1] == "Apêndice A. Modelo de Ameaças (Rascunho)"
    assert len(titulos) == 11 and len(doc.tables) > 10
    sub = [p.text for p in doc.paragraphs if p.style.name == "Heading 2"]
    assert "3.4 Pontos de Entrada" in sub and "3.5 Cobertura da Auditoria" in sub
    capa = [p.text for p in doc.tables[0].rows[0].cells[0].paragraphs]
    assert "Empresa Exemplo Ltda." in capa


def test_pdf_quando_ha_chromium(auditoria):
    if not report.find_chromium():
        pytest.skip("sem Chromium neste ambiente")
    try:
        dados = asyncio.run(report.to_pdf(auditoria))
    except RuntimeError as e:
        pytest.skip(f"Chromium presente, mas a impressão não funcionou aqui: {e}")
    assert dados[:5] == b"%PDF-" and len(dados) > 20_000


def test_emissor_configuravel(monkeypatch, auditoria):
    monkeypatch.setenv("OPENKLOCK_REPORT_COMPANY", "Segurança Aplicada Ltda.")
    assert '<div class="marca">Segurança Aplicada Ltda.</div>' in report.to_html(auditoria)
    monkeypatch.delenv("OPENKLOCK_REPORT_COMPANY")
    assert '<div class="marca">OpenKlock</div>' in report.to_html(auditoria)


def test_relatorio_mostra_so_o_nome_da_pasta_local():
    """O caminho completo descreve a máquina de quem auditou, não o projeto."""
    from backend.findings_json import _origem
    from backend.models import Scan
    assert _origem(Scan(target="loja", source="/home/ana/clientes/acme/loja")) \
        == "pasta local: loja"
    assert _origem(Scan(target="loja", source="C:\\Users\\ana\\projetos\\loja")) \
        == "pasta local: loja"
    assert _origem(Scan(target="x", source="https://github.com/empresa/loja")) \
        == "https://github.com/empresa/loja"
    assert _origem(Scan(target="x", source="arquivo enviado (loja.zip)")) \
        == "arquivo enviado (loja.zip)"


def test_relatorio_traz_painel_e_graficos():
    from backend import report
    scan = _auditar() if "_auditar" in globals() else None
    if scan is None:
        import asyncio
        from backend.models import Scan
        from backend.review.runner import run_review
        scan = Scan(target="exemplo", mode="review")

        async def emit(_ev):
            pass
        asyncio.run(run_review(scan, emit, {"source": {"kind": "local", "path": "app-vulneravel"}, "authorized": True}))
    pagina = report.to_html(scan)
    assert 'class="risco"' in pagina
    assert "Plano de Correção" in pagina
    assert "Por categoria" in pagina
    assert "OWASP Top 10 (2021)" in pagina
    assert report._esforco_total([{"remediacao": {"tempo_estimado": "2 a 4 horas"}},
                                  {"remediacao": {"tempo_estimado": "1 hora"}},
                                  {"remediacao": {"tempo_estimado": "30 minutos"}},
                                  {"remediacao": {"tempo_estimado": "A estimar"}}]) \
        == "4 a 6 h (mais 1 sem estimativa)"
