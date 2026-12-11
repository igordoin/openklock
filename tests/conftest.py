"""Configuração comum dos testes.

Os testes não tocam a rede: a IA é simulada por um transporte HTTP falso e as consultas a
bases externas são substituídas ou desligadas.
"""

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))

from backend.review import deps as _deps  # noqa: E402

QUERY_OSV = _deps.query_osv      # a função real, para os testes que a exercitam

# Variáveis de IA do ambiente de quem roda os testes não devem interferir.
for _v in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL", "ANTHROPIC_MODEL",
           "OPENAI_API_KEY", "OPENAI_BASE_URL", "OCR_LLM_URL", "OCR_LLM_TOKEN",
           "OCR_LLM_MODEL", "OLLAMA_HOST", "OPENKLOCK_AI_MODEL", "OPENKLOCK_AUTH_TOKEN",
           "OPENKLOCK_DB", "OPENKLOCK_ALLOWED_HOSTS"):
    os.environ.pop(_v, None)
os.environ["OPENKLOCK_AI_PROVIDER"] = "rules"


# Projeto vulnerável de propósito, usado só pelos testes (não faz parte do produto).
PROJETO = RAIZ / "tests" / "fixtures" / "app-vulneravel"
# Nas auditorias, ele entra como uma pasta local comum, versionada com git.
FONTE = {"kind": "local", "path": "app-vulneravel"}


@pytest.fixture(scope="session")
def projeto_versionado(tmp_path_factory):
    destino = tmp_path_factory.mktemp("modelo") / "app-vulneravel"
    shutil.copytree(PROJETO, destino)
    git = ["git", "-c", "user.email=testes@openklock.invalid", "-c", "user.name=Testes",
           "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main"]
    subprocess.run(git + ["init", "-q", "."], cwd=destino, check=True)
    subprocess.run(git + ["add", "-A", "-f"], cwd=destino, check=True)
    subprocess.run(git + ["commit", "-q", "-m", "projeto"], cwd=destino, check=True)
    return destino


@pytest.fixture(autouse=True)
def ambiente_limpo(tmp_path_factory, monkeypatch, projeto_versionado):
    """Cada teste roda sem IA, com pastas de trabalho temporárias e sem rede externa.

    As pastas ficam fora do tmp_path do teste, para não entrarem nas varreduras dele."""
    from backend import ai_config, enrichment, llm
    base = tmp_path_factory.mktemp("ambiente")
    monkeypatch.setenv("OPENKLOCK_AI_PROVIDER", "rules")
    monkeypatch.setenv("OPENKLOCK_RUNS", str(base / "runs"))
    monkeypatch.setenv("OPENKLOCK_WORKSPACE", str(base / "workspace"))
    (base / "workspace").mkdir()
    shutil.copytree(projeto_versionado, base / "workspace" / "app-vulneravel",
                    symlinks=True)
    ai_config.clear_runtime()
    llm.DEFAULT_TRANSPORT = None
    # EPSS e KEV: sem rede nos testes.
    monkeypatch.setattr(enrichment, "_kev_cache", set())

    async def sem_epss(_cves):
        return {}
    monkeypatch.setattr(enrichment, "_epss_for", sem_epss)

    # Base de vulnerabilidades e ferramentas externas: desligadas por padrão.
    from backend.review import deps, ocr_engine, secrets

    async def osv_fora(_deps, _transport=None):
        import httpx
        raise httpx.ConnectError("rede desligada nos testes")
    monkeypatch.setattr(deps, "query_osv", osv_fora)

    async def sem_npm(_lock, _files):
        return None
    monkeypatch.setattr(deps, "npm_audit", sem_npm)
    monkeypatch.setattr(secrets, "available", lambda: None)
    monkeypatch.setattr(ocr_engine, "available", lambda: False)
    yield
    ai_config.clear_runtime()
    llm.DEFAULT_TRANSPORT = None


@pytest.fixture
def exemplo():
    return PROJETO
