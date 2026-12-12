"""API: proteções do servidor local, conexão da IA e fluxo pelas rotas."""

import io
import json
import time
import zipfile

import pytest
from fastapi.testclient import TestClient

from backend import ai_config, main
from backend.main import app

from .fake_llm import FakeAnthropic, conectar

WS = "ws://localhost"
CHAVE = "chave-da-interface-" + "0123456789abcdef"


@pytest.fixture
def cliente():
    main._runs.clear()
    main._falhas_login.clear()
    with TestClient(app, base_url="http://localhost") as c:
        yield c


def _aguardar(cliente, sid, origem="http://localhost"):
    eventos = []
    with cliente.websocket_connect(f"{WS}/ws/scan/{sid}", headers={"origin": origem}) as ws:
        while True:
            ev = ws.receive_json()
            eventos.append(ev)
            if ev["type"] == "end":
                return eventos


def test_health_e_meta(cliente):
    h = cliente.get("/api/health").json()
    assert h["status"] == "ok" and h["auth_required"] is False
    assert h["ai"]["configured"] is False and "HTML" in h["review"]["formats"]
    m = cliente.get("/api/meta").json()
    assert len(m["categories"]) == 14 and m["repo"].endswith("/openklock")
    assert {p["id"] for p in m["providers"]} == {"anthropic", "openai", "ollama"}


def test_cabecalhos_de_seguranca(cliente):
    r = cliente.get("/")
    assert r.status_code == 200 and "OpenKlock" in r.text
    csp = r.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "'unsafe-eval'" not in csp
    assert "frame-ancestors 'none'" in csp and "object-src 'none'" in csp
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "access-control-allow-origin" not in r.headers          # sem CORS
    assert "<script src=\"/static/app.js\"" in r.text and "onclick=" not in r.text
    assert cliente.get("/static/app.js").status_code == 200
    assert cliente.get("/static/../backend/main.py").status_code in (400, 404)


def test_host_desconhecido_e_recusado(cliente, monkeypatch):
    assert cliente.get("/api/health", headers={"host": "atacante.exemplo"}).status_code == 400
    assert cliente.get("/api/health", headers={"host": "127.0.0.1:8000"}).status_code == 200
    monkeypatch.setenv("OPENKLOCK_ALLOWED_HOSTS", "klock.interno")
    assert cliente.get("/api/health", headers={"host": "klock.interno"}).status_code == 200


def test_escrita_de_outra_origem_e_recusada(cliente):
    corpo = {"source": {"kind": "local", "path": "app-vulneravel"}, "authorized": True}
    for cabecalhos in ({"origin": "https://atacante.exemplo"}, {"origin": "null"},
                       {"sec-fetch-site": "cross-site"}):
        assert cliente.post("/api/review", json=corpo, headers=cabecalhos).status_code == 403
    assert main._runs == {}
    with pytest.raises(Exception):
        with cliente.websocket_connect(f"{WS}/ws/scan/x",
                                       headers={"origin": "https://atacante.exemplo"}):
            pass


def test_token_de_acesso(cliente, monkeypatch):
    monkeypatch.setenv("OPENKLOCK_AUTH_TOKEN", "token-do-teste")
    h = cliente.get("/api/health").json()
    assert h["auth_required"] and h["authenticated"] is False and "tools" not in h
    assert cliente.get("/api/scans").status_code == 401
    assert cliente.get("/api/meta").status_code == 401
    assert cliente.post("/api/login", json={"token": "errado"}).status_code == 401
    r = cliente.post("/api/login", json={"token": "token-do-teste"})
    assert r.status_code == 200 and "httponly" in r.headers["set-cookie"].lower()
    assert "samesite=strict" in r.headers["set-cookie"].lower()
    assert cliente.get("/api/scans").status_code == 200           # cookie de sessão
    assert cliente.get("/api/scans", headers={"authorization": "Bearer token-do-teste"}
                       ).status_code == 200


def test_login_limita_tentativas(cliente, monkeypatch):
    monkeypatch.setenv("OPENKLOCK_AUTH_TOKEN", "token-do-teste")

    async def sem_espera(_s):
        return
    monkeypatch.setattr(main.asyncio, "sleep", sem_espera)
    codigos = [cliente.post("/api/login", json={"token": f"t{i}"}).status_code
               for i in range(7)]
    assert codigos[:5] == [401] * 5 and codigos[-1] == 429


def test_conectar_ia_nunca_devolve_a_chave(cliente, monkeypatch):
    fake = FakeAnthropic()
    conectar(monkeypatch, fake)
    monkeypatch.setenv("OPENKLOCK_AI_PROVIDER", "rules")          # nada vindo do ambiente
    r = cliente.post("/api/settings/ai", json={"provider": "anthropic", "api_key": CHAVE})
    assert r.status_code == 200, r.text
    dados = r.json()
    assert dados["current"]["model"] == "claude-sonnet-5-5"       # escolhido da lista
    assert dados["current"]["source"] == "interface"
    assert dados["current"]["key_end"] == CHAVE[-4:]
    assert {m["id"] for m in dados["models"]} == {"claude-haiku-5-5", "claude-sonnet-5-5"}
    for rota in ("/api/settings/ai", "/api/health", "/api/meta"):
        assert CHAVE not in cliente.get(rota).text
    assert CHAVE not in r.text
    assert ai_config.get_runtime().api_key == CHAVE                # só em memória

    assert cliente.post("/api/settings/ai/model",
                        json={"model": "claude-haiku-5-5"}).json()["current"]["model"] \
        == "claude-haiku-5-5"
    assert cliente.delete("/api/settings/ai").json()["current"]["configured"] is False
    assert ai_config.get_runtime() is None


def test_chave_invalida_nao_fica_configurada(cliente, monkeypatch):
    conectar(monkeypatch, FakeAnthropic(status=401))
    monkeypatch.setenv("OPENKLOCK_AI_PROVIDER", "rules")
    r = cliente.post("/api/settings/ai", json={"provider": "anthropic", "api_key": CHAVE})
    assert r.status_code == 400 and "recusada" in r.json()["error"] and CHAVE not in r.text
    assert ai_config.get_runtime() is None
    assert cliente.post("/api/settings/ai", json={"provider": "x", "api_key": CHAVE}
                        ).status_code == 400


def test_auditoria_pelo_exemplo_e_relatorios(cliente):
    assert cliente.post("/api/review", json={"source": {"kind": "local", "path": "app-vulneravel"}}
                        ).status_code == 400                       # falta a autorização
    r = cliente.post("/api/review", json={"source": {"kind": "local", "path": "app-vulneravel"}, "authorized": True,
                                          "owner": "Empresa Exemplo Ltda."})
    sid = r.json()["scan_id"]
    eventos = _aguardar(cliente, sid)
    tipos = [e["type"] for e in eventos]
    assert tipos[0] == "meta" and tipos[-2:] == ["done", "end"] and "replace" in tipos
    assert all("t" in e for e in eventos[:-1])                     # tempo para a linha do tempo
    scan = cliente.get(f"/api/scan/{sid}").json()
    assert scan["status"] == "done" and scan["mode"] == "review" and len(scan["findings"]) > 20

    # quem conecta depois recebe tudo de novo, na mesma ordem (do progresso, só o último)
    def sem_progresso(lista):
        return [t for t in lista if t != "progress"]
    assert sem_progresso([e["type"] for e in _aguardar(cliente, sid)]) == sem_progresso(tipos)

    for fmt, tipo in (("html", "text/html"), ("md", "text/markdown"),
                      ("json", "application/json"), ("sarif", "application/json"),
                      ("csv", "text/csv")):
        resp = cliente.get(f"/api/scan/{sid}/report?format={fmt}")
        assert resp.status_code == 200 and resp.headers["content-type"].startswith(tipo)
        assert "openklock-app-vulneravel" in resp.headers["content-disposition"]
    html = cliente.get(f"/api/scan/{sid}/report")
    assert "default-src 'none'" in html.headers["content-security-policy"]
    assert cliente.get(f"/api/scan/{sid}/report?format=docx").status_code in (200, 501)

    lista = cliente.get("/api/scans").json()
    assert lista[0]["id"] == sid and lista[0]["mode"] == "review" and lista[0]["counts"]

    # falso positivo some da próxima execução do mesmo alvo
    primeiro = scan["findings"][0]
    assert cliente.post(f"/api/scan/{sid}/baseline",
                        json={"finding_id": primeiro["id"]}).status_code == 200
    r2 = cliente.post("/api/review", json={"source": {"kind": "local", "path": "app-vulneravel"}, "authorized": True})
    _aguardar(cliente, r2.json()["scan_id"])
    outro = cliente.get(f"/api/scan/{r2.json()['scan_id']}").json()
    assert primeiro["title"] not in [f["title"] for f in outro["findings"]
                                     if f["file"] == primeiro["file"]]

    resposta = cliente.post("/api/ai/chat", json={"scan_id": sid,
                                                  "question": "O que corrigir primeiro?"})
    assert resposta.status_code == 200 and "sem IA" in resposta.json()["answer"]


def test_envio_de_zip_previa_e_auditoria(cliente):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("app/package.json", json.dumps({"dependencies": {"express": "^4.18.0"}}))
        z.writestr("app/src/api/rota.js",
                   "const app = require('express')();\n"
                   "app.get('/r', (req, res) => res.redirect(req.query.destino));\n")
    r = cliente.post("/api/review/upload", content=buf.getvalue(),
                     headers={"content-type": "application/zip", "x-filename": "meu%20app.zip"})
    assert r.status_code == 200, r.text
    uid = r.json()["upload_id"]
    assert r.json()["files"] == 2 and r.json()["name"] == "meu app.zip"
    previa = cliente.post("/api/review/preview",
                          json={"source": {"kind": "upload", "upload_id": uid}}).json()
    assert previa["files_total"] == 2 and previa["selected"]
    sid = cliente.post("/api/review", json={"source": {"kind": "upload", "upload_id": uid},
                                            "authorized": True}).json()["scan_id"]
    _aguardar(cliente, sid)
    scan = cliente.get(f"/api/scan/{sid}").json()
    assert scan["target"] == "meu app" and any("Redirecionamento" in f["title"]
                                               for f in scan["findings"])


def test_envios_invalidos(cliente, monkeypatch):
    assert cliente.post("/api/review/upload", content=b"isto nao e um zip",
                        headers={"x-filename": "x.zip"}).status_code == 400
    assert cliente.post("/api/review/upload", content=b"").status_code == 400
    monkeypatch.setenv("OPENKLOCK_UPLOAD_MAX_MB", "1")
    grande = cliente.post("/api/review/upload", content=b"x" * (1024 * 1024 + 1))
    assert grande.status_code == 413 and "node_modules" in grande.json()["error"]
    assert cliente.post("/api/review", json={"source": {"kind": "upload", "upload_id": "a" * 24},
                                             "authorized": True}).status_code == 400
    for origem in ({"kind": "git", "url": "ftp://github.com/a/b"},
                   {"kind": "git", "url": "https://github.com/a/b", "ref": "--upload-pack=x"},
                   {"kind": "local", "path": "../../etc"}, {"kind": "ftp"}):
        assert cliente.post("/api/review", json={"source": origem, "authorized": True}
                            ).status_code == 400, origem
    assert main._runs == {}


def test_scan_de_alvo_nao_existe_mais(cliente):
    # O OpenKlock só audita código: as rotas do antigo scan de alvo não existem.
    assert cliente.post("/api/scan", json={"target": "exemplo.com.br",
                                           "authorized": True}).status_code in (404, 405)
    for rota in ("/api/schedules", "/api/scan/abc/diff", "/api/scan/abc/compliance"):
        assert cliente.get(rota).status_code in (404, 405)
    saude = cliente.get("/api/health").json()
    assert "tools" not in saude and "profiles" not in saude


def test_limite_de_execucoes_simultaneas_e_cancelamento(cliente, monkeypatch):
    import asyncio

    async def auditoria_lenta(scan, emit, opcoes):
        await asyncio.sleep(30)

    monkeypatch.setattr(main, "run_review", auditoria_lenta)
    monkeypatch.setenv("OPENKLOCK_MAX_RUNS", "1")
    corpo = {"source": {"kind": "local", "path": "app-vulneravel"}, "authorized": True}
    sid = cliente.post("/api/review", json=corpo).json()["scan_id"]
    assert cliente.post("/api/review", json=corpo).status_code == 429
    assert cliente.post(f"/api/scan/{sid}/cancel").json()["cancelled"] is True
    eventos = _aguardar(cliente, sid)
    assert eventos[-1]["type"] == "end"
    assert cliente.post("/api/scan/naoexiste/cancel").status_code == 404


def test_rotas_de_execucao_inexistente(cliente):
    for rota in ("/api/scan/abc", "/api/scan/abc/report"):
        assert cliente.get(rota).status_code == 404


def test_historico_persiste_e_reabre_a_linha_do_tempo(cliente, monkeypatch, tmp_path):
    from backend import storage
    monkeypatch.setenv("OPENKLOCK_DB", str(tmp_path / "h.db"))
    sid = cliente.post("/api/review", json={"source": {"kind": "local", "path": "app-vulneravel"}, "authorized": True}
                       ).json()["scan_id"]
    ao_vivo = _aguardar(cliente, sid)
    # simula o reinício do processo
    main._runs.clear()
    storage._scans.clear()
    assert [s["id"] for s in cliente.get("/api/scans").json()] == [sid]
    reaberto = _aguardar(cliente, sid)
    assert reaberto[0]["type"] == "meta" and reaberto[-2]["type"] == "done"
    assert sum(1 for e in reaberto if e["type"] == "log") == \
        sum(1 for e in ao_vivo if e["type"] == "log")
    assert any(e["type"] == "replace" and e["findings"] for e in reaberto)
    scan = cliente.get(f"/api/scan/{sid}").json()
    assert scan["mode"] == "review" and scan["stack"] and scan["findings"][0]["vid"] == "VUL-01"
    banco = (tmp_path / "h.db").read_bytes()
    assert b"Exemplo2024admin" not in banco               # segredo do código não é gravado
    assert cliente.delete(f"/api/scan/{sid}").json()["removed"] is True
    assert cliente.get("/api/scans").json() == []
