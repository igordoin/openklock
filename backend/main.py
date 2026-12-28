"""Aplicação FastAPI do OpenKlock.

Serve a interface, expõe a API e um WebSocket por onde os eventos de cada execução chegam
ao navegador em tempo real.

Rotas principais:
  GET  /                              interface
  GET  /api/health, /api/meta         estado do ambiente e dados fixos da interface
  GET/POST/DELETE /api/settings/ai    conexão da IA (a chave fica só em memória)
  POST /api/review                    inicia uma auditoria de código
  POST /api/review/upload             envia um .zip com o código
  POST /api/review/preview            mostra o que seria lido, sem gastar tokens
  GET  /api/scans, /api/scan/{id}     histórico e estado de uma execução
  POST /api/scan/{id}/cancel          cancela
  GET  /api/scan/{id}/report          relatório (?format=html|pdf|executivo|docx|md|json|
                                      sarif|csv|ameacas)
  POST /api/scan/{id}/baseline        marca um achado como falso positivo
  POST /api/scan/{id}/triage          informa que um achado foi corrigido ou é alarme falso
  POST /api/ai/chat                   assistente
  WS   /ws/scan/{id}                  eventos (reenviados desde o início a cada conexão)

O OpenKlock roda na máquina do usuário e é comandado pelo navegador, então a própria API
precisa se defender de páginas maliciosas abertas no mesmo navegador:

  - só responde quando o cabeçalho Host é um endereço esperado (contra DNS rebinding);
  - recusa requisições de escrita e conexões WebSocket vindas de outra origem (contra
    CSRF), e não habilita CORS;
  - com OPENKLOCK_AUTH_TOKEN definido, exige o token em toda a API;
  - toda resposta sai com política de conteúdo restrita (sem script externo nem inline).
"""

from __future__ import annotations

import asyncio
import hmac
import logging
import os
import re
import shutil
import time
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import unquote, urlparse

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import REPO_URL, __version__, ai_config, auth, baseline, plano, report, storage
from .ai import AI
from .llm import LLM, LLMError
from .models import (
    Scan, ScanStatus, ev_done, ev_files, ev_log, ev_meta, ev_progress, ev_replace,
    ev_stack, ev_stage, ev_summary, ev_usage,
)
from .review import (analisadores, catalog, ocr_engine, secrets as secrets_mod, selection,
                     workspace)
from .review.runner import describe_target, preview as review_preview, run_review
from .review.workspace import WorkspaceError

log = logging.getLogger("openklock")

ROOT = Path(__file__).resolve().parent.parent
FRONTEND = ROOT / "frontend"
_INICIO = time.time()


@asynccontextmanager
async def _lifespan(_app: FastAPI):
    try:
        workspace.workspace_root().mkdir(parents=True, exist_ok=True)
    except OSError:
        pass
    await asyncio.to_thread(workspace.purge_old)
    yield
    for run in list(_runs.values()):
        if run.task and not run.task.done():
            run.task.cancel()


app = FastAPI(title="OpenKlock", version=__version__, lifespan=_lifespan,
              docs_url=None, redoc_url=None, openapi_url=None)


# ------------------------------------------------------------ proteção da API

def _allowed_hosts() -> set[str] | None:
    """Hosts aceitos no cabeçalho Host. None = qualquer um (OPENKLOCK_ALLOWED_HOSTS=*)."""
    extra = os.getenv("OPENKLOCK_ALLOWED_HOSTS", "")
    if extra.strip() == "*":
        return None
    hosts = {"localhost", "127.0.0.1", "[::1]", "::1"}
    hosts.update(h.strip().lower() for h in extra.split(",") if h.strip())
    return hosts


def _host_only(valor: str) -> str:
    v = (valor or "").strip().lower()
    if v.startswith("["):
        return v.split("]")[0] + "]"
    return v.rsplit(":", 1)[0] if ":" in v else v


def _host_ok(valor: str) -> bool:
    permitidos = _allowed_hosts()
    return permitidos is None or _host_only(valor) in permitidos


def _origin_ok(origin: str | None) -> bool:
    """Origem ausente (cliente que não é navegador) passa; origem de outro site, não."""
    if not origin:
        return True
    if origin == "null":
        return False
    try:
        u = urlparse(origin)
    except ValueError:
        return False
    return u.scheme in ("http", "https") and _host_ok(u.netloc)


_falhas_login: dict[str, list[float]] = {}


def _security_headers(resp: Response, host: str, relatorio: bool = False) -> None:
    h = resp.headers
    h["X-Content-Type-Options"] = "nosniff"
    h["X-Frame-Options"] = "DENY"
    h["Referrer-Policy"] = "no-referrer"
    h["Cross-Origin-Opener-Policy"] = "same-origin"
    h["Cross-Origin-Resource-Policy"] = "same-origin"
    h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if relatorio:
        h["Content-Security-Policy"] = ("default-src 'none'; style-src 'unsafe-inline'; "
                                        "img-src data:; font-src data:; "
                                        "frame-ancestors 'none'")
    else:
        seguro = re.sub(r"[^A-Za-z0-9.\-:\[\]]", "", host)
        h["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; font-src 'self'; "
            f"connect-src 'self' ws://{seguro} wss://{seguro}; "
            "object-src 'none'; base-uri 'none'; form-action 'self'; "
            "frame-ancestors 'none'")


@app.middleware("http")
async def protect(request: Request, call_next):
    path = request.url.path
    host = request.headers.get("host", "")
    if not _host_ok(host):
        return JSONResponse(
            {"error": "Endereço não permitido. Para acessar o OpenKlock por este nome ou "
                      "IP, inclua-o em OPENKLOCK_ALLOWED_HOSTS."}, status_code=400)
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        if not _origin_ok(request.headers.get("origin")) \
                or request.headers.get("sec-fetch-site") == "cross-site":
            return JSONResponse({"error": "Requisição de outra origem recusada."},
                                status_code=403)
    aberto = path in ("/api/health", "/api/login", "/api/logout")
    if (path.startswith("/api") or path.startswith("/shots")) and not aberto \
            and not auth.check(request):
        return JSONResponse({"error": "não autorizado"}, status_code=401)
    resp = await call_next(request)
    _security_headers(resp, host, relatorio=path.endswith("/report"))
    if path == "/" or path.startswith("/api"):
        resp.headers["Cache-Control"] = "no-store"
    return resp


# ---------------------------------------------------------------- execuções

class Run:
    """Uma execução em andamento ou recém-concluída, com o registro dos eventos."""

    def __init__(self, scan: Scan):
        self.scan = scan
        self.events: list[dict] = []
        self.subscribers: set[asyncio.Queue] = set()
        self.task: asyncio.Task | None = None
        self.finished = False
        self.started = time.time()

    async def emit(self, event: dict) -> None:
        event = dict(event)
        event["t"] = round(time.time() - self.started, 2)
        # Só o progresso mais recente é guardado.
        if event.get("type") == "progress" and self.events \
                and self.events[-1].get("type") == "progress":
            self.events[-1] = event
        elif len(self.events) < 8000:
            self.events.append(event)
        for q in list(self.subscribers):
            q.put_nowait(event)

    def finish(self) -> None:
        self.finished = True
        for q in list(self.subscribers):
            q.put_nowait({"type": "end"})


_runs: dict[str, Run] = {}
_PERSISTIDOS = ("meta", "log", "stage")


def _active_runs() -> int:
    return sum(1 for r in _runs.values() if not r.finished)


def _max_runs() -> int:
    try:
        return max(1, int(os.getenv("OPENKLOCK_MAX_RUNS", "2")))
    except ValueError:
        return 2


def _trim_runs() -> None:
    terminados = [r for r in _runs.values() if r.finished]
    terminados.sort(key=lambda r: r.started)
    for r in terminados[:-20]:
        _runs.pop(r.scan.id, None)


def _launch(scan: Scan, fn, options: dict) -> Run:
    run = Run(scan)
    _runs[scan.id] = run
    storage.put(scan)

    async def runner() -> None:
        try:
            await fn(scan, run.emit, options)
        except asyncio.CancelledError:
            pass
        except Exception as e:      # falha não prevista: registra e encerra a execução
            scan.status = ScanStatus.ERROR
            scan.error = f"Erro inesperado ({type(e).__name__})."
            scan.finished_at = time.time()
            await run.emit(ev_log("openklock", scan.error, "erro"))
            await run.emit(ev_done(scan))
        finally:
            options.clear()          # tokens e cabeçalhos não ficam além da execução
            storage.save_events(scan.id, [e for e in run.events
                                          if e.get("type") in _PERSISTIDOS])
            run.finish()
            _trim_runs()

    run.task = asyncio.create_task(runner())
    return run


def _grupos_de(scan: Scan) -> list:
    from .review import runner as review_runner
    return review_runner.stage_groups() if scan.stages == review_runner.STAGES else []


def _events_from_scan(scan: Scan, salvos: list[dict]) -> list[dict]:
    """Reconstrói os eventos de uma execução que não está mais em memória."""
    eventos = list(salvos) if salvos else (
        [ev_meta(scan, _grupos_de(scan))] + [ev_stage(n, "done") for n in scan.stages])
    if scan.stack:
        eventos.append(ev_stack(scan.stack))
    eventos.append(ev_replace(scan.findings))
    if scan.files:
        eventos.append(ev_files(scan.files))
    if scan.ai_usage:
        eventos.append(ev_usage(scan.ai_usage))
    if scan.summary:
        eventos.append(ev_summary(scan.summary, scan.ai_provider))
    eventos += [ev_progress(100 if scan.status == ScanStatus.DONE else scan.progress),
                ev_done(scan)]
    return eventos


def _not_found():
    return JSONResponse({"error": "Execução não encontrada."}, status_code=404)


# ------------------------------------------------------------------- páginas

@app.get("/")
async def index():
    arquivo = FRONTEND / "index.html"
    if arquivo.exists():
        return FileResponse(arquivo, media_type="text/html")
    return JSONResponse({"error": "frontend/index.html não encontrado"}, status_code=404)


if FRONTEND.is_dir():
    app.mount("/static", StaticFiles(directory=str(FRONTEND)), name="static")


@app.get("/favicon.ico")
async def favicon():
    return Response(status_code=204)


# ---------------------------------------------------------------- ambiente

class LoginRequest(BaseModel):
    token: str = Field(default="", max_length=400)


@app.post("/api/login")
async def login(req: LoginRequest, request: Request):
    """Troca o token de acesso por um cookie de sessão (só existe com token definido)."""
    esperado = auth.auth_token()
    if not esperado:
        return {"ok": True, "auth_required": False}
    cliente = request.client.host if request.client else "?"
    agora = time.time()
    recentes = [t for t in _falhas_login.get(cliente, []) if agora - t < 60]
    if len(recentes) >= 5:
        return JSONResponse({"error": "Muitas tentativas. Aguarde um minuto."},
                            status_code=429)
    if not hmac.compare_digest(req.token.encode(), esperado.encode()):
        _falhas_login[cliente] = recentes + [agora]
        await asyncio.sleep(0.5)
        return JSONResponse({"error": "Token incorreto."}, status_code=401)
    _falhas_login.pop(cliente, None)
    resp = JSONResponse({"ok": True, "auth_required": True})
    resp.set_cookie("openklock_token", esperado, httponly=True, samesite="strict",
                    secure=request.url.scheme == "https", max_age=12 * 3600, path="/")
    return resp


@app.post("/api/logout")
async def logout():
    resp = JSONResponse({"ok": True})
    resp.delete_cookie("openklock_token", path="/")
    return resp


@app.get("/api/health")
async def health(request: Request):
    exige = auth.auth_token() is not None
    if exige and not auth.check(request):
        return {"status": "ok", "version": __version__, "auth_required": True,
                "authenticated": False}
    cfg = await ai_config.resolve()
    return {
        "status": "ok", "version": __version__, "auth_required": exige,
        "authenticated": True,
        "docker": Path("/.dockerenv").exists(),
        "history": storage._db_path() is not None,
        "ai": ai_config.public_view(cfg),
        "depths": {k: {"label": v["label"], "max_files": selection.max_files(k),
                       "engine": v["engine"]} for k, v in selection.DEPTHS.items()},
        "review": {
            "engine": ocr_engine.available(),
            "secrets_tool": secrets_mod.available() or "",
            "semantic_tool": Path(analisadores.opengrep_bin() or "").name,
            "config_tool": "trivy" if analisadores.trivy_bin() else "",
            "git": shutil.which("git") is not None,
            "formats": report.formats_available(),
            "workspace": str(workspace.workspace_root()),
            "upload_max_mb": _limite_envio() // (1024 * 1024),
            # O navegador usa estas listas ao compactar uma pasta arrastada, para não
            # enviar o que a auditoria ignoraria de qualquer forma.
            "ignored_dirs": sorted(workspace.IGNORED_DIRS),
            "binary_ext": sorted(workspace.BINARY_EXT),
        },
        "running": _active_runs(), "max_runs": _max_runs(),
    }


@app.get("/api/meta")
async def meta():
    """Dados fixos que a interface usa: catálogo, profundidades e endereço do projeto."""
    return {
        "version": __version__, "repo": REPO_URL,
        "categories": [{"number": c.number, "name": c.name, "typical": c.typical,
                        "description": c.description, "beginner": c.beginner,
                        "rules": len(c.rules)} for c in catalog.CATALOG],
        "rules_total": len(catalog.ALL_RULES),
        "providers": ai_config.providers_view(),
    }


# ----------------------------------------------------------------- IA

class AISettings(BaseModel):
    provider: str = Field(max_length=20)
    api_key: str = Field(default="", max_length=600)
    model: str = Field(default="", max_length=120)
    base_url: str = Field(default="", max_length=300)


class ModelRequest(BaseModel):
    model: str = Field(max_length=120)


@app.get("/api/settings/ai")
async def get_ai():
    cfg = await ai_config.resolve()
    return {"current": ai_config.public_view(cfg), "providers": ai_config.providers_view()}


@app.post("/api/settings/ai")
async def set_ai(req: AISettings):
    """Conecta a IA: guarda a chave em memória e valida com uma chamada mínima."""
    anterior = ai_config.get_runtime()
    try:
        cfg = ai_config.set_runtime(req.provider, req.api_key, req.model, req.base_url)
    except ValueError as e:
        return JSONResponse({"error": str(e)}, status_code=400)
    try:
        resultado = await LLM(cfg).test()
    except LLMError as e:
        ai_config.restore_runtime(anterior)
        return JSONResponse({"error": str(e)}, status_code=400)
    except Exception as e:
        ai_config.restore_runtime(anterior)
        return JSONResponse({"error": f"Falha ao validar a IA ({type(e).__name__})."},
                            status_code=400)
    ai_config.update_runtime_model(resultado["model"])
    return {"ok": True, "current": ai_config.public_view(cfg),
            "models": resultado.get("models", [])}


@app.post("/api/settings/ai/model")
async def set_ai_model(req: ModelRequest):
    if ai_config.get_runtime() is None:
        return JSONResponse({"error": "A IA em uso vem do ambiente (.env). Para trocar o "
                                      "modelo, conecte pela interface ou ajuste "
                                      "OPENKLOCK_AI_MODEL."}, status_code=400)
    ai_config.update_runtime_model(req.model)
    return {"ok": True, "current": ai_config.public_view(await ai_config.resolve())}


@app.get("/api/settings/ai/models")
async def list_ai_models():
    cfg = await ai_config.resolve()
    if not cfg.enabled:
        return {"models": []}
    try:
        return {"models": await LLM(cfg).list_models()}
    except LLMError as e:
        return JSONResponse({"error": str(e)}, status_code=400)


@app.delete("/api/settings/ai")
async def clear_ai():
    """Esquece a chave informada pela interface."""
    ai_config.clear_runtime()
    return {"ok": True, "current": ai_config.public_view(await ai_config.resolve())}


# ------------------------------------------------------- auditoria de código

class ReviewSource(BaseModel):
    kind: str = Field(max_length=10)                 # git | local | upload
    url: str = Field(default="", max_length=500)
    ref: str = Field(default="", max_length=200)
    token: str = Field(default="", max_length=400)
    path: str = Field(default="", max_length=400)
    upload_id: str = Field(default="", max_length=40)


class ReviewRequest(BaseModel):
    source: ReviewSource
    diff_base: str = Field(default="", max_length=200)
    owner: str = Field(default="", max_length=120)
    authorized: bool = False
    depth: str = Field(default=selection.DEFAULT_DEPTH, max_length=20)
    engine: str = Field(default="auto", max_length=10)   # auto | off
    history: bool = False


class PreviewRequest(BaseModel):
    source: ReviewSource
    depth: str = Field(default=selection.DEFAULT_DEPTH, max_length=20)


@app.get("/api/workspace")
async def get_workspace():
    return await asyncio.to_thread(workspace.list_workspace)


def _limite_envio() -> int:
    try:
        return max(1, int(os.getenv("OPENKLOCK_UPLOAD_MAX_MB", "100"))) * 1024 * 1024
    except ValueError:
        return 100 * 1024 * 1024


def _msg_limite_envio(limite: int) -> str:
    return (f"O arquivo passa de {limite // (1024 * 1024)} MB, que é o limite de envio. "
            "Antes de compactar, apague pastas que não são código, como node_modules, "
            "dist, build e .git.")


@app.post("/api/review/upload")
async def upload_review(request: Request):
    """Recebe um .zip no corpo da requisição (sem multipart) e extrai com proteção."""
    limite = _limite_envio()
    declarado = request.headers.get("content-length", "")
    if declarado.isdigit() and int(declarado) > limite:
        return JSONResponse({"error": _msg_limite_envio(limite)}, status_code=413)
    uid, caminho = workspace.new_upload_path()
    total = 0
    try:
        with open(caminho, "wb") as fh:
            async for bloco in request.stream():
                total += len(bloco)
                if total > limite:
                    raise WorkspaceError(_msg_limite_envio(limite))
                fh.write(bloco)
        if total == 0:
            raise WorkspaceError("Nenhum arquivo recebido.")
        nome = unquote(request.headers.get("x-filename", "codigo.zip"))[:200]
        info = await asyncio.to_thread(workspace.register_upload, uid, nome, caminho)
    except WorkspaceError as e:
        try:
            caminho.unlink()
        except OSError:
            pass
        return JSONResponse({"error": str(e)},
                            status_code=413 if "limite" in str(e) else 400)
    except Exception:
        log.exception("falha ao receber o envio")
        try:
            caminho.unlink()
        except OSError:
            pass
        return JSONResponse({"error": "Não foi possível abrir o arquivo enviado. Gere o .zip "
                                      "de novo e envie outra vez."}, status_code=400)
    return {"upload_id": info["id"], "name": info["name"], "files": info["files"],
            "skipped": info["skipped"], "bytes": info["bytes"]}


@app.post("/api/review/preview")
async def preview_review(req: PreviewRequest):
    try:
        return await review_preview(req.source.model_dump(), req.depth)
    except WorkspaceError as e:
        return JSONResponse({"error": str(e)}, status_code=400)


@app.post("/api/review")
async def start_review(req: ReviewRequest):
    if not req.authorized:
        return JSONResponse({"error": "Confirme que o código é seu ou que há autorização "
                                      "para auditá-lo."}, status_code=400)
    if req.source.kind not in ("git", "local", "upload"):
        return JSONResponse({"error": "Origem do código inválida."}, status_code=400)
    if _active_runs() >= _max_runs():
        return JSONResponse({"error": "Já há execuções em andamento. Aguarde a conclusão "
                                      "ou cancele uma delas."}, status_code=429)
    origem = req.source.model_dump()
    try:
        if req.source.kind == "git":
            workspace.parse_git_url(req.source.url)
            workspace.validate_ref(req.source.ref)
        elif req.source.kind == "local":
            workspace.resolve_local(req.source.path)
        elif req.source.kind == "upload":
            workspace.open_upload(req.source.upload_id)
        workspace.validate_ref(req.diff_base)
    except WorkspaceError as e:
        return JSONResponse({"error": str(e)}, status_code=400)
    profundidade = req.depth if req.depth in selection.DEPTHS else selection.DEFAULT_DEPTH
    scan = Scan(target=describe_target(origem), mode="review", profile=profundidade)
    _launch(scan, run_review, {
        "source": origem, "diff_base": req.diff_base, "owner": req.owner,
        "authorized": True, "depth": profundidade, "engine": req.engine,
        "history": req.history})
    return {"scan_id": scan.id, "target": scan.target, "mode": "review"}


# -------------------------------------------------------------- execuções

class ChatRequest(BaseModel):
    scan_id: str = Field(max_length=40)
    question: str = Field(max_length=2000)


class FindingRequest(BaseModel):
    finding_id: str = Field(max_length=40)


@app.get("/api/scans")
async def list_scans():
    return storage.list_summaries()


@app.get("/api/scan/{scan_id}")
async def get_scan(scan_id: str):
    scan = storage.get(scan_id)
    if not scan:
        return _not_found()
    return scan.model_dump() | {"plan": plano.montar(scan.findings)}


@app.delete("/api/scan/{scan_id}")
async def delete_scan(scan_id: str):
    run = _runs.get(scan_id)
    if run and not run.finished:
        return JSONResponse({"error": "A execução ainda está em andamento."},
                            status_code=409)
    _runs.pop(scan_id, None)
    return {"removed": storage.delete(scan_id)}


@app.post("/api/scan/{scan_id}/cancel")
async def cancel_scan(scan_id: str):
    run = _runs.get(scan_id)
    if not run:
        return _not_found()
    if run.task and not run.task.done():
        run.task.cancel()
        return {"cancelled": True}
    return {"cancelled": False}


def _filename(scan: Scan, ext: str) -> str:
    alvo = re.sub(r"[^a-z0-9]+", "-", scan.target.lower()).strip("-")[:40] or "codigo"
    data = time.strftime("%Y%m%d", time.localtime(scan.created_at))
    return f"openklock-{alvo}-{data}.{ext}"


def _erro_relatorio(msg: str, status: int) -> Response:
    """O relatório abre em outra aba: o erro vem como página legível, não como JSON."""
    import html as _html
    corpo = ("<!doctype html><html lang=\"pt-BR\"><meta charset=\"utf-8\">"
             "<title>Relatório indisponível</title><body>"
             "<h1>Relatório indisponível</h1><p>" + _html.escape(msg) + "</p>"
             "<p>Feche esta aba e escolha outro formato na seção Relatório.</p></body></html>")
    return Response(corpo, status_code=status, media_type="text/html; charset=utf-8")


@app.get("/api/scan/{scan_id}/report")
async def scan_report(scan_id: str, format: str = "html", download: int = 0):
    scan = storage.get(scan_id)
    if not scan:
        return _not_found()
    if getattr(scan.status, "value", scan.status) in ("queued", "running"):
        return _erro_relatorio("A auditoria ainda está em andamento. O relatório fica "
                               "disponível quando ela terminar.", 409)
    fmt = format.lower()

    def anexo(ext: str, sempre: bool = False) -> dict:
        modo = "attachment" if (download or sempre) else "inline"
        return {"Content-Disposition": f'{modo}; filename="{_filename(scan, ext)}"'}

    try:
        if fmt == "pdf":
            return Response(await report.to_pdf(scan), media_type="application/pdf",
                            headers=anexo("pdf"))
        if fmt == "executivo":
            return Response(await report.to_pdf(scan, resumo=True),
                            media_type="application/pdf",
                            headers=anexo("resumo-executivo.pdf"))
        if fmt == "docx":
            dados = await asyncio.to_thread(report.to_docx, scan)
            return Response(dados, headers=anexo("docx", True), media_type=(
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document"))
    except RuntimeError as e:
        return _erro_relatorio(str(e), 501)
    except Exception:
        log.exception("falha ao gerar o relatório")
        return _erro_relatorio("Não foi possível gerar o relatório neste formato. Tente o "
                               "HTML ou outro formato.", 500)
    if fmt in ("md", "markdown"):
        return Response(report.to_markdown(scan), media_type="text/markdown; charset=utf-8",
                        headers=anexo("md", True))
    if fmt == "json":
        return Response(report.to_json(scan), media_type="application/json",
                        headers=anexo("findings.json", bool(download)))
    if fmt == "sarif":
        return Response(report.to_sarif(scan), media_type="application/json",
                        headers=anexo("sarif", True))
    if fmt == "csv":
        return Response(report.to_csv(scan), media_type="text/csv; charset=utf-8",
                        headers=anexo("csv", True))
    if fmt in ("ameacas", "threat-model"):
        from .review import ameacas
        texto = ameacas.para_markdown(scan.target, scan.threat_model)
        if not texto:
            return _erro_relatorio("Esta auditoria não tem modelo de ameaças.", 404)
        return Response(texto, media_type="text/markdown; charset=utf-8",
                        headers=anexo("modelo-de-ameacas.md", True))
    return Response(report.to_html(scan), media_type="text/html; charset=utf-8",
                    headers=anexo("html"))


@app.post("/api/scan/{scan_id}/baseline")
async def mark_baseline(scan_id: str, req: FindingRequest):
    scan = storage.get(scan_id)
    if not scan:
        return _not_found()
    for f in scan.findings:
        if f.id == req.finding_id:
            baseline.add(scan.target, f)
            return {"suppressed": baseline.fingerprint(f)}
    return JSONResponse({"error": "Achado não encontrado."}, status_code=404)


class TriageRequest(BaseModel):
    finding_id: str = Field(max_length=40)
    status: str = Field(default="", max_length=12)      # "" | corrigido | falso


@app.post("/api/scan/{scan_id}/triage")
async def set_triage(scan_id: str, req: TriageRequest):
    """Guarda a situação de um achado informada por quem usa a ferramenta.

    O alarme falso também entra na lista do projeto e não volta nas próximas auditorias.
    """
    scan = storage.get(scan_id)
    if not scan:
        return _not_found()
    if req.status not in ("", "corrigido", "falso"):
        return JSONResponse({"error": "Situação inválida."}, status_code=400)
    if getattr(scan.status, "value", scan.status) in ("queued", "running"):
        return JSONResponse({"error": "A auditoria ainda está em andamento."},
                            status_code=409)
    achado = next((f for f in scan.findings if f.id == req.finding_id), None)
    if achado is None:
        return JSONResponse({"error": "Achado não encontrado."}, status_code=404)
    if req.status == "falso":
        baseline.add(scan.target, achado)
    elif achado.triage == "falso":
        baseline.remove(scan.target, baseline.fingerprint(achado))
    achado.triage = req.status
    storage.put(scan)
    storage.persist(scan, storage.load_events(scan_id))
    return {"finding_id": achado.id, "status": achado.triage,
            "plan": plano.montar(scan.findings)}


@app.post("/api/ai/chat")
async def ai_chat(req: ChatRequest):
    scan = storage.get(req.scan_id)
    if not scan:
        return _not_found()
    ai = await AI.create()
    answer = await ai.chat(req.question, scan.findings, scan.target)
    return {"answer": answer, "provider": ai.provider}


# -------------------------------------------------------------- WebSocket

@app.websocket("/ws/scan/{scan_id}")
async def ws_scan(ws: WebSocket, scan_id: str):
    host = ws.headers.get("host", "")
    if not _host_ok(host) or not _origin_ok(ws.headers.get("origin")):
        await ws.close(code=1008)
        return
    token = ws.query_params.get("token") or ws.cookies.get("openklock_token")
    if not auth.ws_check(token):
        await ws.close(code=1008)
        return
    await ws.accept()
    run = _runs.get(scan_id)
    try:
        if run is None:
            scan = storage.get(scan_id)
            if scan is None:
                await ws.send_json(ev_log("openklock", "execução não encontrada", "erro"))
            else:
                for ev in _events_from_scan(scan, storage.load_events(scan_id)):
                    await ws.send_json(ev)
            await ws.send_json({"type": "end"})
            await ws.close()
            return
        fila: asyncio.Queue = asyncio.Queue()
        # Inscreve antes de reenviar o histórico, para não perder evento no intervalo.
        run.subscribers.add(fila)
        ja_enviados = len(run.events)
        try:
            for ev in run.events[:ja_enviados]:
                await ws.send_json(ev)
            if run.finished and fila.empty():
                await ws.send_json({"type": "end"})
                return
            while True:
                ev = await fila.get()
                await ws.send_json(ev)
                if ev.get("type") == "end":
                    break
        finally:
            run.subscribers.discard(fila)
    except (WebSocketDisconnect, RuntimeError):
        pass
