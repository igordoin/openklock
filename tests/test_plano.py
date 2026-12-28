"""Plano de correção, situação dos achados e censura de chave privada."""

import time

import pytest
from fastapi.testclient import TestClient

from backend import baseline, findings_json, plano, report, storage
from backend.main import app
from backend.models import Confidence, Finding, Scan, ScanStatus, Severity
from backend.review.patterns import redact


def _achado(titulo, sev=Severity.HIGH, cat=4, conf=Confidence.CONFIRMED, **extra):
    base = {"kind": "review", "file": "src/a.js", "url": "src/a.js:3", "line": 3,
            "category_name": "Injeção", "fix_effort": "2 a 4 horas"}
    return Finding(title=titulo, severity=sev, category=cat, confidence=conf, **(base | extra))


def _lib(nome, versao, sev=Severity.HIGH, n=2, **extra):
    return _achado(
        f"Dependência {nome} {versao} com {n} vulnerabilidades conhecidas", sev, 10,
        category_name="Dependências", fix_effort="1 a 4 horas",
        description=f"O projeto usa {nome} na versão {versao}, afetada por {n} vulnerabilidades "
                    "publicadas. (1) CVE-1: falha um. (2) CVE-2: falha dois.",
        recommendations=[f"Recomenda-se atualizar {nome} para a versão 9.0.3 ou superior."],
        **extra)


@pytest.fixture
def cliente():
    with TestClient(app, base_url="http://localhost") as c:
        yield c


@pytest.fixture
def auditoria():
    scan = Scan(target="loja-do-teste", mode="review", status=ScanStatus.DONE,
                finished_at=time.time(), summary="Sumário.")
    scan.findings = [
        _lib("lodash", "2.4.2", Severity.CRITICAL), _lib("ws", "8.0.0"),
        _achado("Chave privada versionada no repositório", Severity.CRITICAL, 1,
                category_name="Segredos", fix_effort="1 a 2 horas"),
        _achado("Filtro NoSQL recebendo o corpo da requisição"),
        _achado("Consulta SQL montada por template string", Severity.CRITICAL,
                conf=Confidence.REVIEW)]
    for i, f in enumerate(scan.findings, 1):
        f.vid = f"VUL-{i:02d}"
    storage.put(scan)
    yield scan
    storage.delete(scan.id)


def test_plano_agrupa_na_ordem_de_fazer(auditoria):
    p = plano.montar(auditoria.findings)
    assert [t["kind"] for t in p["tasks"]] == ["segredos", "bibliotecas", "falha", "indicios"]
    assert p["tasks"][1]["title"] == "Atualizar 2 bibliotecas com falha publicada"
    assert p["tasks"][1]["effort"] == "2 a 8 horas"
    assert p["tasks"][2]["title"].startswith("Corrigir filtro NoSQL")
    assert p["effort"] == "7 a 18 horas" and p["open"] == 5
    # todo achado em aberto está em exatamente uma tarefa
    ids = [i for t in p["tasks"] for i in t["findings"]]
    assert sorted(ids) == sorted(f.id for f in auditoria.findings)


def test_falta_de_lockfile_nao_e_biblioteca():
    p = plano.montar([_achado("Projeto sem lockfile de dependências", Severity.LOW, 10)])
    assert p["tasks"][0]["kind"] == "falha"
    assert plano.montar([])["tasks"] == []


def test_dados_da_biblioteca():
    f = _lib("@fastify/busboy", "2.1.1")
    b = plano.biblioteca(f.title, f.description, f.recommendations)
    assert b == {"nome": "@fastify/busboy", "versao": "2.1.1", "avisos": 2, "destino": "9.0.3",
                 "principais": ["CVE-1: falha um", "CVE-2: falha dois"]}


def test_situacao_do_achado_muda_plano_e_relatorio(cliente, auditoria):
    sql = auditoria.findings[4]
    rota = f"/api/scan/{auditoria.id}/triage"
    r = cliente.post(rota, json={"finding_id": sql.id, "status": "falso"})
    assert r.status_code == 200 and r.json()["plan"]["false_positives"] == 1
    assert baseline.fingerprint(sql) in baseline.suppressed(auditoria.target)
    r = cliente.post(rota, json={"finding_id": auditoria.findings[3].id, "status": "corrigido"})
    assert r.json()["plan"]["fixed"] == 1
    assert [t["kind"] for t in r.json()["plan"]["tasks"]] == ["segredos", "bibliotecas"]
    dados = cliente.get(f"/api/scan/{auditoria.id}").json()
    assert dados["plan"]["open"] == 3 and dados["findings"][4]["triage"] == "falso"

    d = findings_json.build(auditoria)
    nomes = {v["nome"]: v["status"] for v in d["vulnerabilidades"]}
    assert sql.title not in nomes
    assert nomes["Filtro NoSQL recebendo o corpo da requisição"] == "Corrigido (informado)"
    assert "alarme falso" in d["sumario_executivo"]
    assert sql.title in [x["titulo"] for x in d["openklock"]["indicios_descartados"]]
    assert sql.title not in report.to_csv(auditoria) and sql.title not in report.to_sarif(auditoria)

    # desfazer tira da lista do projeto
    cliente.post(rota, json={"finding_id": sql.id, "status": ""})
    assert baseline.fingerprint(sql) not in baseline.suppressed(auditoria.target)
    assert cliente.post(rota, json={"finding_id": sql.id, "status": "x"}).status_code == 400
    assert cliente.post(rota, json={"finding_id": "nada", "status": ""}).status_code == 404


def test_relatorio_reune_bibliotecas_em_uma_tabela(auditoria):
    pagina = report.to_html(auditoria)
    assert "Bibliotecas com Vulnerabilidade Publicada" in pagina
    assert 'id="VUL-04"' in pagina and 'id="VUL-01"' not in pagina
    assert "9.0.3 ou superior" in pagina
    resumo = report.to_html_resumo(auditoria)
    assert "Plano de correção" in resumo and "<script" not in resumo.lower()
    md = report.to_markdown(auditoria)
    assert "| VUL-01 | lodash | 2.4.2 |" in md and "### VUL-01:" not in md


@pytest.mark.parametrize("texto", [
    'k = "-----BEGIN RSA PRIVATE KEY-----\\nMIICXAIBAAKBgQDNwqLE\\nabcDEF"',
    "-----BEGIN PRIVATE KEY-----\nMIICXAIBAAKBgQDNwqLE\nabcDEF1234567890\n"
    "-----END PRIVATE KEY-----\nconst depois = 1"])
def test_corpo_de_chave_privada_nunca_aparece(texto):
    saida = redact(texto, ["-----BEGIN RSA PRIVATE KEY-----"])
    assert "MIIC" not in saida and "abcDEF" not in saida and "PRIVATE KEY-----" in saida
    assert saida.count("\n") == texto.count("\n")            # a numeração não muda
    if "depois" in texto:
        assert "const depois = 1" in saida


def test_saude_informa_o_que_a_pasta_arrastada_pode_ignorar(cliente):
    rev = cliente.get("/api/health").json()["review"]
    assert "node_modules" in rev["ignored_dirs"] and ".png" in rev["binary_ext"]
