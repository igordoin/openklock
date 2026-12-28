"""Erros que a pessoa encontra no uso real: cada um vira uma mensagem clara, nunca uma queda."""

import asyncio
import zipfile

import pytest
from fastapi.testclient import TestClient

from backend import main
from backend.main import app
from backend.review import llm_review, workspace
from backend.review.llm_review import FileReview
from backend.review.workspace import WorkspaceError


# ------------------------------------------------------------------ link do repositório

@pytest.mark.parametrize("colado", [
    "github.com/empresa/projeto",
    "http://github.com/empresa/projeto",
    "https://github.com/empresa/projeto?tab=readme-ov-file",
    "https://github.com/empresa/projeto#readme",
    "https://www.github.com/empresa/projeto",
    "  https://github.com/empresa/projeto/  ",
    "<https://github.com/empresa/projeto>",
    "https://github.com/empresa/projeto/blob/main/src/app.js",
])
def test_link_colado_do_navegador_e_aceito(colado):
    url, host, rotulo = workspace.parse_git_url(colado)
    assert url == "https://github.com/empresa/projeto"
    assert host == "github.com" and rotulo == "empresa/projeto"


def test_mensagem_de_repositorio_inexistente_ou_privado():
    erro = "fatal: could not read Username for 'https://github.com': terminal prompts disabled"
    assert "não encontrado ou privado" in workspace._erro_de_clone(erro)
    recusa = "remote: Invalid username or token.\nfatal: Authentication failed for 'x'"
    assert "token" in workspace._erro_de_clone(recusa, com_token=True)
    assert "servidor" in workspace._erro_de_clone("fatal: Could not resolve host: gitx.com")


# ------------------------------------------------------------------ arquivo .zip

def _zip_com_senha(caminho):
    with zipfile.ZipFile(caminho, "w") as z:
        z.writestr("app/index.js", "const a = 1;\n")
    dados = bytearray(caminho.read_bytes())
    dados[dados.find(b"PK\x03\x04") + 6] |= 1           # marca de conteúdo cifrado
    dados[dados.find(b"PK\x01\x02") + 8] |= 1
    caminho.write_bytes(bytes(dados))
    return caminho


def test_zip_com_senha_tem_mensagem_propria(tmp_path):
    with pytest.raises(WorkspaceError, match="senha"):
        workspace.extract_zip(_zip_com_senha(tmp_path / "s.zip"), tmp_path / "saida")


def test_zip_danificado_no_meio_nao_derruba(tmp_path):
    caminho = tmp_path / "d.zip"
    with zipfile.ZipFile(caminho, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("app/index.js", "const segredo = 1;\n" * 2000)
    dados = bytearray(caminho.read_bytes())
    inicio = dados.find(b"index.js") + 8
    dados[inicio + 10:inicio + 60] = b"\xff" * 50          # estraga o conteúdo comprimido
    caminho.write_bytes(bytes(dados))
    with pytest.raises(WorkspaceError, match="danificado|válido"):
        workspace.extract_zip(caminho, tmp_path / "saida")


def test_zip_so_com_imagens_explica_o_que_houve(tmp_path):
    caminho = tmp_path / "i.zip"
    with zipfile.ZipFile(caminho, "w") as z:
        z.writestr("fotos/a.png", b"\x89PNG")
    with pytest.raises(WorkspaceError, match="pasta certa"):
        workspace.extract_zip(caminho, tmp_path / "saida")


def test_envio_de_zip_com_senha_pela_api(tmp_path):
    main._runs.clear()
    with TestClient(app, base_url="http://localhost") as c:
        r = c.post("/api/review/upload", content=_zip_com_senha(tmp_path / "s.zip").read_bytes(),
                   headers={"x-filename": "s.zip"})
        assert r.status_code == 400 and "senha" in r.json()["error"]
        assert c.get("/api/health").json()["review"]["upload_max_mb"] == 100


# ------------------------------------------------------------------ IA instável

class _IA:
    llm = object()


def _rodar(monkeypatch, respostas):
    chamadas = []

    async def falso(ai, choice, fi, hints, secrets, stack, sistema=None):
        chamadas.append(choice)
        return respostas(len(chamadas))

    monkeypatch.setattr(llm_review, "review_file", falso)
    escolhas = [type("C", (), {"file": type("F", (), {"path": f"a{i}.js"})()})()
                for i in range(30)]
    resultados, motivo = asyncio.run(
        llm_review.review_files(_IA(), escolhas, {}, [], {}, ""))
    return chamadas, resultados, motivo


def test_provedor_fora_do_ar_para_na_primeira_falha(monkeypatch):
    chamadas, resultados, motivo = _rodar(
        monkeypatch, lambda n: FileReview(path="x", error="limite de requisições", status=429))
    assert len(chamadas) == 1 and len(resultados) == 1 and "limite" in motivo


def test_provedor_que_cai_no_meio_para_apos_falhas_seguidas(monkeypatch):
    def resposta(n):
        if n <= 3:
            return FileReview(path="x", ok=True)
        return FileReview(path="x", error="O provedor de IA demorou demais para responder.")
    chamadas, resultados, motivo = _rodar(monkeypatch, resposta)
    assert len(chamadas) < 12 and "demorou" in motivo and len(resultados) == 30


def test_falha_isolada_nao_interrompe(monkeypatch):
    def resposta(n):
        if n in (5, 9):
            return FileReview(path="x", error="resposta da IA fora do formato esperado")
        return FileReview(path="x", ok=True)
    chamadas, _resultados, motivo = _rodar(monkeypatch, resposta)
    assert len(chamadas) == 30 and motivo == ""


# ------------------------------------------------------------------ relatório

def test_relatorio_indisponivel_vira_pagina_legivel(monkeypatch):
    main._runs.clear()
    with TestClient(app, base_url="http://localhost") as c:
        from backend import storage
        from backend.models import Scan, ScanStatus
        scan = Scan(target="projeto", mode="review")
        scan.status = ScanStatus.RUNNING
        storage.put(scan)
        r = c.get(f"/api/scan/{scan.id}/report?format=pdf")
        assert r.status_code == 409 and "andamento" in r.text
        assert r.headers["content-type"].startswith("text/html")

        scan.status = ScanStatus.DONE
        storage.put(scan)

        async def sem_chromium(_scan):
            raise RuntimeError("O PDF exige um Chromium instalado.")
        monkeypatch.setattr(main.report, "to_pdf", sem_chromium)
        r = c.get(f"/api/scan/{scan.id}/report?format=pdf")
        assert r.status_code == 501 and "Chromium" in r.text
        assert r.headers["content-type"].startswith("text/html")
