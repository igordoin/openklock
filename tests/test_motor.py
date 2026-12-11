"""Integração com o motor open-code-review."""

import asyncio
import json
import shutil
from pathlib import Path

import pytest

from backend import ai_config
from backend.review import ocr_engine, workspace

FIXTURE = Path(__file__).parent / "fixtures" / "ocr_scan.json"


def test_saida_real_do_motor_vira_indicio():
    res = ocr_engine.parse(json.loads(FIXTURE.read_text()))
    assert res.ok and res.total_comments == 1 and res.files_reviewed == 1
    assert res.tokens["total_tokens"] == 240
    h = res.hits[0]
    assert h.rule_id == "motor" and h.source == "motor" and not h.confirmed
    assert h.file == "src/user.js" and h.line == 6 and h.severity == "critical"
    assert h.category == 4 and "db.query" in h.match and "sugerida" in h.fix


def test_so_comentarios_de_seguranca_entram():
    dados = {"status": "success", "summary": {}, "comments": [
        {"path": "a.js", "content": "Nome de variável ruim.", "category": "style",
         "severity": "low", "start_line": 1},
        {"path": "b.js", "content": "XSS por innerHTML.", "category": "security",
         "severity": "high", "start_line": 3, "end_line": 4},
        {"path": "c.js", "content": "Divisão por zero.", "category": "bug",
         "severity": "critical", "start_line": 9},
        {"path": "d.js", "content": "Laço lento.", "category": "performance",
         "severity": "high", "start_line": 2}]}
    res = ocr_engine.parse(dados)
    assert res.total_comments == 4
    assert [(h.file, h.category) for h in res.hits] == [("b.js", 5), ("c.js", 0)]


def test_falha_do_motor_e_reconhecida_pelo_conteudo():
    res = ocr_engine.parse({"status": "failed", "error": "all 1 file scan(s) failed"})
    assert not res.ok and "failed" in res.error
    assert not ocr_engine.parse([]).ok


def test_configuracao_traduzida_para_o_motor():
    chave = "chave-" + "x" * 20
    conf, env = ocr_engine.build_config(ai_config.AIConfig(
        provider="anthropic", api_key=chave, model="claude-sonnet-5-5"))
    assert env == {} and conf["provider"] == "anthropic"
    assert conf["providers"]["anthropic"] == {"api_key": chave, "model": "claude-sonnet-5-5"}

    conf, env = ocr_engine.build_config(ai_config.AIConfig(
        provider="anthropic", api_key=chave, model="m", base_url="https://gw.exemplo/v1"))
    assert conf is None and env["OCR_LLM_URL"] == "https://gw.exemplo"
    assert env["OCR_LLM_TOKEN"] == chave

    conf, _ = ocr_engine.build_config(ai_config.AIConfig(
        provider="openai", api_key=chave, model="m", base_url="https://openrouter.ai/api/v1"))
    custom = conf["custom_providers"]["openklock"]
    assert custom["protocol"] == "openai" and custom["url"].endswith("/api/v1")

    conf, _ = ocr_engine.build_config(ai_config.AIConfig(
        provider="ollama", model="llama3.1", base_url="http://localhost:11434"))
    assert conf["custom_providers"]["openklock"]["url"] == "http://localhost:11434/v1"
    assert ocr_engine.build_config(ai_config.AIConfig()) == (None, {})


@pytest.mark.skipif(shutil.which("git") is None, reason="exige git")
def test_copia_entregue_ao_motor_tem_os_segredos_censurados(tmp_path, exemplo):
    from backend.review import patterns, stack
    co = workspace.Checkout(root=exemplo, label="t", kind="example", source="t")
    arquivos, _ = workspace.walk(co)
    ps = patterns.scan_project(arquivos, stack.detect(arquivos), co)
    casa = tmp_path / "casa"
    casa.mkdir()
    repo, tem_diff = asyncio.run(ocr_engine.prepare_snapshot(co, arquivos, ps.secrets, casa))
    assert not tem_diff and (repo / ".git").is_dir()
    env_copiado = (repo / ".env").read_text()
    assert "****(" in env_copiado
    for segredo in ("Exemplo2024admin", "segredo-do-app-exemplo-2024", "sk-appexemplo"):
        assert segredo not in env_copiado
    assert "AKIAIOSFODNN7EXAMPLE" not in (repo / "src" / "lib" / "storage.ts").read_text()
    assert (repo / "src" / "app" / "api" / "login" / "route.ts").exists()
    assert not (repo / "README.md").exists()         # só o que vale revisão
    # o original não foi tocado
    assert "Exemplo2024admin" in (exemplo / ".env").read_text()
