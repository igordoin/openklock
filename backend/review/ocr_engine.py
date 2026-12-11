"""Integração com o motor open-code-review (Fase 1 da metodologia).

O motor (binário `ocr`, projeto de código aberto sob licença Apache-2.0) revisa os
arquivos com um agente próprio e devolve comentários no nível de linha. Ele é opcional: se
não estiver instalado, ou se não houver IA conectada, a etapa é pulada e as demais camadas
continuam valendo.

Como o motor é um programa de terceiros que envia código a um modelo, ele nunca roda
direto sobre o código do usuário:

  - recebe uma cópia temporária, só com os arquivos que valem revisão, em um repositório
    git criado na hora;
  - nessa cópia os segredos já estão censurados, de modo que nenhuma credencial do projeto
    auditado é enviada ao provedor de IA;
  - a chave de API vai em um arquivo de configuração dentro de uma pasta HOME temporária,
    com permissão restrita, apagada ao final;
  - a telemetria do motor é desligada e o gasto de tokens tem teto.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from .. import ai_config
from .patterns import Hit, redact
from .selection import reviewable
from .workspace import Checkout, SourceFile, git_show, merge_base, read_text

BINARY = "ocr"


def available() -> bool:
    return shutil.which(os.getenv("OPENKLOCK_OCR_BIN") or BINARY) is not None


def _bin() -> str:
    return shutil.which(os.getenv("OPENKLOCK_OCR_BIN") or BINARY) or BINARY


async def version() -> str:
    if not available():
        return ""
    try:
        proc = await asyncio.create_subprocess_exec(
            _bin(), "--version", stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL, stdin=asyncio.subprocess.DEVNULL)
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=15)
    except (OSError, asyncio.TimeoutError):
        return ""
    m = re.search(r"v(\d+\.\d+\.\d+)", out.decode(errors="replace"))
    return m.group(1) if m else ""


@dataclass
class EngineResult:
    ok: bool = False
    hits: list[Hit] = field(default_factory=list)
    total_comments: int = 0
    files_reviewed: int = 0
    tokens: dict = field(default_factory=dict)
    error: str = ""


def build_config(cfg: ai_config.AIConfig) -> tuple[dict | None, dict]:
    """Traduz a configuração de IA do OpenKlock para o motor: (config.json, variáveis)."""
    modelo = cfg.effective_model()
    if cfg.provider == "anthropic":
        if cfg.base_url:
            # Endereço próprio (gateway ou proxy): o motor recebe por variável de ambiente.
            base = cfg.effective_base()
            base = base[:-3] if base.endswith("/v1") else base
            return None, {"OCR_LLM_URL": base, "OCR_LLM_TOKEN": cfg.api_key,
                          "OCR_LLM_MODEL": modelo}
        return {"provider": "anthropic",
                "providers": {"anthropic": {"api_key": cfg.api_key, "model": modelo}},
                "llm": {}}, {}
    if cfg.provider == "openai" and not cfg.base_url:
        return {"provider": "openai",
                "providers": {"openai": {"api_key": cfg.api_key, "model": modelo}},
                "llm": {}}, {}
    if cfg.provider in ("openai", "ollama"):
        base = cfg.effective_base()
        if cfg.provider == "ollama":
            base = base.rstrip("/") + "/v1"
        return {"provider": "openklock",
                "custom_providers": {"openklock": {
                    "api_key": cfg.api_key or "ollama", "url": base, "protocol": "openai",
                    "model": modelo}},
                "llm": {}}, {}
    return None, {}


def _fundo(stack_resumo: str) -> str:
    return (
        "Revisão com foco em segurança de aplicação web. Priorizar: segredos e credenciais "
        "expostos; controle de acesso (autenticação, autorização, acesso a recurso de outro "
        "usuário); injeção (SQL, NoSQL, comando, caminho de arquivo); XSS; CORS e CSRF; SSRF "
        "e redirecionamento aberto; upload de arquivos; exposição de dados e de erros; uso "
        "inseguro de modelos de linguagem; lógica de negócio (valores e papéis recebidos do "
        "cliente); configuração de build e deploy. Valores no formato ****(N caracteres) são "
        "segredos reais censurados pela ferramenta. Classificar como security apenas o que "
        "estiver confirmado no código. Responder em português do Brasil, em registro formal "
        f"e impessoal, sem travessão. Stack do projeto: {stack_resumo}.")


async def _git(args: list[str], cwd: Path, env: dict) -> int:
    proc = await asyncio.create_subprocess_exec(
        "git", *args, cwd=str(cwd), env=env, stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
    return await proc.wait()


async def prepare_snapshot(co: Checkout, files: list[SourceFile],
                           secrets: dict[str, list[str]], home: Path
                           ) -> tuple[Path, bool]:
    """Monta o repositório temporário com o código censurado.

    Devolve (pasta, tem_diff). Com `co.changed`, o repositório tem dois commits (a versão
    da base e a atual dos arquivos alterados), para o motor revisar só as mudanças.
    """
    repo = home / "repo"
    repo.mkdir(parents=True)
    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(home),
           "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0",
           "GIT_AUTHOR_NAME": "OpenKlock", "GIT_AUTHOR_EMAIL": "openklock@localhost",
           "GIT_COMMITTER_NAME": "OpenKlock", "GIT_COMMITTER_EMAIL": "openklock@localhost"}
    await _git(["init", "-q", "-b", "main"], repo, env)
    await _git(["config", "core.hooksPath", "/dev/null"], repo, env)
    await _git(["config", "commit.gpgsign", "false"], repo, env)

    def gravar(rel: str, texto: str) -> None:
        alvo = repo / rel
        alvo.parent.mkdir(parents=True, exist_ok=True)
        alvo.write_text(redact(texto, secrets.get(rel, [])), encoding="utf-8")

    escolhidos = [f for f in files if reviewable(f) and f.size <= 400_000]
    tem_diff = False
    if co.changed is not None and co.base_ref:
        alterados = set(co.changed)
        escolhidos = [f for f in escolhidos if f.path in alterados]
        base = await merge_base(co.root, co.base_ref)
        if base:
            for f in escolhidos:
                antigo = await git_show(co.root, base, f.path)
                if antigo is not None:
                    gravar(f.path, antigo)
            (repo / ".openklock").write_text("base\n")
            await _git(["add", "-A"], repo, env)
            await _git(["commit", "-q", "--allow-empty", "-m", "base"], repo, env)
            tem_diff = True
    for f in escolhidos:
        texto = read_text(f)
        if texto is not None:
            gravar(f.path, texto)
    (repo / ".openklock").write_text("atual\n")
    await _git(["add", "-A"], repo, env)
    await _git(["commit", "-q", "--allow-empty", "-m", "codigo a revisar"], repo, env)
    return repo, tem_diff


_SEV = {"critical": "critical", "high": "high", "medium": "medium", "low": "low"}
_PALAVRAS = [
    (r"sql|nosql|inje[cç][aã]o|command|comando|traversal|eval|template", 4),
    (r"xss|innerhtml|sanitiz|script", 5),
    (r"segredo|secret|credencial|credential|api.?key|token|chave|password|senha", 1),
    (r"rls|supabase|firebase|firestore|bucket|pol[ií]tica", 2),
    (r"autentic|autoriz|auth|session|sess[aã]o|idor|jwt|permiss|papel|role", 3),
    (r"cors|csrf|header|cabe[cç]alho", 6),
    (r"ssrf|redirect|redirecion", 7),
    (r"upload|arquivo enviado|multipart", 8),
    (r"stack trace|erro detalhado|log|debug|exposi", 9),
    (r"depend[eê]ncia|package|lockfile|cve", 10),
    (r"prompt|llm|modelo|openai|anthropic", 11),
    (r"rate.?limit|limite de requisi|brute", 12),
    (r"pre[cç]o|price|total|desconto|mass assignment|race", 13),
    (r"source.?map|build|deploy|env", 14),
]


def _categoria(texto: str) -> int:
    t = texto.lower()
    for rx, n in _PALAVRAS:
        if re.search(rx, t):
            return n
    return 0


def parse(data: dict) -> EngineResult:
    """Converte a saída JSON do motor em indícios. Só entram os comentários de segurança."""
    res = EngineResult()
    if not isinstance(data, dict):
        res.error = "saída do motor em formato inesperado"
        return res
    resumo = data.get("summary") or {}
    comentarios = data.get("comments") or []
    res.ok = data.get("status") == "success" or bool(comentarios)
    res.total_comments = len(comentarios)
    res.files_reviewed = int(resumo.get("files_reviewed") or 0)
    res.tokens = {"input_tokens": int(resumo.get("input_tokens") or 0),
                  "output_tokens": int(resumo.get("output_tokens") or 0),
                  "total_tokens": int(resumo.get("total_tokens") or 0)}
    if not res.ok:
        res.error = str(data.get("error") or data.get("status") or "falha no motor")[:200]
    for c in comentarios:
        if not isinstance(c, dict) or not c.get("path"):
            continue
        categoria = str(c.get("category") or "").lower()
        sev = _SEV.get(str(c.get("severity") or "").lower(), "medium")
        if categoria != "security" and not (categoria == "bug" and sev in ("critical",
                                                                           "high")):
            continue
        conteudo = " ".join(str(c.get("content") or "").split())
        if not conteudo:
            continue
        primeira = re.split(r"(?<=[.!?])\s", conteudo, maxsplit=1)[0]
        ini = int(c.get("start_line") or 1)
        fim = int(c.get("end_line") or ini)
        hit = Hit(rule_id="motor", category=_categoria(conteudo),
                  title=(primeira[:110].rstrip(" .,;:") or "Apontamento do motor de revisão"),
                  severity=sev, file=str(c["path"]).lstrip("./"), line=max(1, ini),
                  line_end=max(ini, fim),
                  match=str(c.get("existing_code") or "").strip()[:200],
                  confirmed=False, detail=conteudo, source="motor",
                  fix=("Correção sugerida pelo motor: "
                       + str(c.get("suggestion_code")).strip()[:600])
                  if c.get("suggestion_code") else "")
        res.hits.append(hit)
    return res


async def run(co: Checkout, files: list[SourceFile], secrets: dict[str, list[str]],
              cfg: ai_config.AIConfig, stack_resumo: str, log=None) -> EngineResult:
    """Executa o motor sobre a cópia censurada do código e devolve os indícios."""
    async def diga(msg: str, tipo: str = "info") -> None:
        if log:
            await log(msg, tipo)

    if not available():
        return EngineResult(error="motor não instalado")
    conf, extra_env = build_config(cfg)
    if conf is None and not extra_env:
        return EngineResult(error="sem IA configurada para o motor")

    def _int(nome: str, padrao: int) -> int:
        try:
            return int(os.getenv(nome, "") or padrao)
        except ValueError:
            return padrao

    minutos = _int("OPENKLOCK_OCR_TIMEOUT", 20)
    teto = _int("OPENKLOCK_OCR_TOKEN_BUDGET", 600_000)
    home = Path(tempfile.mkdtemp(prefix="openklock-ocr-"))
    os.chmod(home, 0o700)
    try:
        repo, tem_diff = await prepare_snapshot(co, files, secrets, home)
        if conf is not None:
            pasta = home / ".opencodereview"
            pasta.mkdir(mode=0o700)
            arq = pasta / "config.json"
            arq.touch(mode=0o600)
            arq.write_text(json.dumps(conf))
        saida = home / "resultado.json"
        env = {k: v for k, v in os.environ.items()
               if k in ("PATH", "LANG", "LC_ALL", "TMPDIR", "HTTPS_PROXY", "https_proxy",
                        "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy", "SSL_CERT_FILE",
                        "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS", "SYSTEMROOT")}
        env.update({"HOME": str(home), "OCR_ENABLE_TELEMETRY": "false",
                    "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0", **extra_env})
        comum = ["--repo", str(repo), "--format", "json", "--output", str(saida),
                 "--audience", "agent", "--timeout", str(minutos),
                 "--concurrency", str(_int("OPENKLOCK_OCR_CONCURRENCY", 4)),
                 "--background", _fundo(stack_resumo)]
        if tem_diff:
            args = [_bin(), "review", "--from", "HEAD~1", "--to", "HEAD"] + comum
        else:
            args = [_bin(), "scan"] + comum
            if teto > 0:
                args += ["--max-tokens-budget", str(teto)]
        await diga("motor iniciado sobre cópia censurada do código"
                   + (" (somente as mudanças)" if tem_diff else ""))
        proc = await asyncio.create_subprocess_exec(
            *args, cwd=str(repo), env=env, stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.PIPE)
        try:
            _out, err = await asyncio.wait_for(proc.communicate(),
                                               timeout=minutos * 60 + 120)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            return EngineResult(error="tempo limite do motor atingido")
        except asyncio.CancelledError:
            proc.kill()
            raise
        # O motor sai com código 0 mesmo quando falha: vale o arquivo de saída.
        if not saida.exists():
            msg = " ".join(err.decode(errors="replace").split())
            if cfg.api_key:
                msg = msg.replace(cfg.api_key, "****")
            return EngineResult(error=msg[-240:] or "o motor não gerou resultado")
        try:
            data = json.loads(saida.read_text(errors="replace"))
        except ValueError:
            return EngineResult(error="saída do motor ilegível")
        res = parse(data)
        conhecidos = {f.path for f in files}
        res.hits = [h for h in res.hits if h.file in conhecidos]
        return res
    finally:
        shutil.rmtree(home, ignore_errors=True)
