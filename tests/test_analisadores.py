"""Opengrep e Trivy: leitura da saída, filtros e execução de verdade quando instalados."""

import asyncio
import json
import shutil
from pathlib import Path

import pytest

from backend.review import analisadores
from backend.review.patterns import Hit

FIXTURES = Path(__file__).parent / "fixtures"


def test_saida_do_opengrep_vira_indicio_do_catalogo():
    data = json.loads((FIXTURES / "opengrep_saida.json").read_text())
    hits = analisadores.parse_opengrep(data)
    assert len(hits) == len(data["results"])
    sql = next(h for h in hits if h.rule_id == "og-py-sql-montado")
    assert sql.category == 4 and sql.file == "app.py" and sql.line == 14
    assert sql.title == "Consulta SQL montada com texto variável"
    assert sql.cwe.startswith("CWE-89") and sql.confirmed and sql.source == "opengrep"
    assert sql.fix.startswith("Recomenda-se")
    # regra de confiança média vira indício a revisar
    assert not next(h for h in hits if h.rule_id == "og-py-eval").confirmed
    # todas as linguagens do pacote aparecem
    arquivos = {h.file for h in hits}
    assert {"app.py", "servidor.js", "index.php", "Busca.java", "main.go", "Busca.cs",
            "busca.rb"} <= arquivos


def test_opengrep_respeita_arquivos_auditados_e_pastas_de_teste():
    data = {"results": [
        {"check_id": "x.py-eval", "path": "app.py", "start": {"line": 3},
         "extra": {"severity": "ERROR", "metadata": {"categoria": 4}}},
        {"check_id": "x.py-eval", "path": "tests/test_app.py", "start": {"line": 3},
         "extra": {"severity": "ERROR", "metadata": {"categoria": 4}}},
        {"check_id": "x.py-eval", "path": "node_modules/x/a.js", "start": {"line": 3},
         "extra": {"severity": "ERROR", "metadata": {"categoria": 4}}},
        {"check_id": "x.py-eval", "path": "fora.py", "start": {"line": 3},
         "extra": {"severity": "ERROR", "metadata": {"categoria": 4}}},
    ]}
    hits = analisadores.parse_opengrep(data, {"app.py", "tests/test_app.py"})
    assert [h.file for h in hits] == ["app.py"]
    assert hits[0].severity == "high"


def test_saida_do_trivy_vira_categoria_14():
    data = json.loads((FIXTURES / "trivy_saida.json").read_text())
    hits = analisadores.parse_trivy(data)
    titulos = {h.title: h for h in hits}
    # baixa gravidade, PASS e pasta de teste ficam de fora
    assert len(hits) == 3
    root = titulos["Contêiner executado como root"]
    assert root.category == 14 and root.file == "Dockerfile" and root.confirmed
    assert root.severity == "high" and "AVD-DS-0002" in root.detail
    assert titulos["Imagem base com a tag latest"].line == 1
    sg = titulos["Grupo de segurança aberto para a internet na entrada"]
    assert sg.severity == "critical" and sg.file == "infra/main.tf" and sg.line == 12


def test_mesclar_nao_duplica_e_soma_a_fonte():
    existente = Hit(rule_id="inj-sql-template", category=4, title="SQL", severity="high",
                    file="app.py", line=14, source="padroes")
    mesmo = Hit(rule_id="og-py-sql-montado", category=4, title="SQL", severity="high",
                file="app.py", line=15, source="opengrep", confirmed=True)
    outro = Hit(rule_id="og-py-eval", category=4, title="eval", severity="high",
                file="app.py", line=40, source="opengrep")
    novos = analisadores.mesclar([mesmo, outro], [existente])
    assert novos == [outro]
    assert existente.source == "padroes+opengrep" and existente.confirmed


def test_sem_ferramenta_a_etapa_e_pulada(monkeypatch):
    monkeypatch.setenv("OPENKLOCK_OPENGREP_BIN", "nao-existe-openklock")
    monkeypatch.setenv("OPENKLOCK_TRIVY_BIN", "nao-existe-openklock")
    assert asyncio.run(analisadores.opengrep(Path("."))).erro == "não instalado"
    assert asyncio.run(analisadores.trivy(Path("."))).erro == "não instalado"


@pytest.mark.skipif(not analisadores.opengrep_bin(), reason="Opengrep e Semgrep ausentes")
def test_regras_do_openklock_de_verdade(tmp_path):
    """Roda o motor instalado sobre o projeto multilinguagem: cada regra do pacote precisa
    disparar pelo menos uma vez e nenhuma linha marcada como segura pode aparecer."""
    alvo = tmp_path / "projeto"
    shutil.copytree(FIXTURES / "multilinguagem", alvo)
    res = asyncio.run(analisadores.opengrep(alvo))
    assert res.ferramenta and not res.erro
    disparadas = {h.rule_id for h in res.hits}
    import yaml
    todas = {"og-" + r["id"] for arq in analisadores.REGRAS.glob("*.yaml")
             for r in yaml.safe_load(arq.read_text())["rules"]}
    assert todas <= disparadas, todas - disparadas
    for h in res.hits:
        linha = (alvo / h.file).read_text().splitlines()[h.line - 1]
        assert "seguro" not in linha, (h.rule_id, h.file, h.line)
