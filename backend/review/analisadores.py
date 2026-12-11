"""Analisadores estáticos externos: Opengrep e Trivy (Fase 3 da metodologia).

Opengrep
    Motor de análise de código aberto (LGPL 2.1), compatível com o formato de regras do
    Semgrep. Roda com o pacote de regras próprio do OpenKlock, em `regras/`, que cobre
    Python, JavaScript, TypeScript, PHP, Java, Go, C# e Ruby. Se o Opengrep não estiver
    instalado e o Semgrep Community Edition estiver, ele é usado com as mesmas regras.
    `OPENKLOCK_OPENGREP_RULES` acrescenta regras do usuário (pasta ou arquivo).

Trivy
    Verificador de configuração de código aberto (Apache 2.0). Lê Dockerfile, Terraform,
    Kubernetes, Helm, CloudFormation e docker-compose em busca de configurações inseguras.
    Roda só com as verificações embutidas no próprio executável, sem baixar nada.

Os dois são opcionais: sem eles, a etapa é pulada e a auditoria segue. A imagem Docker do
OpenKlock já traz os dois.

Cuidados:
  - nenhum dos dois envia o código para fora; o Semgrep roda com a telemetria desligada;
  - os resultados passam pelos mesmos filtros da auditoria (arquivos ignorados, pastas de
    teste, .openklockignore);
  - quando a busca por padrões já apontou a mesma falha no mesmo ponto, o achado não é
    duplicado: ele ganha a segunda fonte.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from . import catalog
from .patterns import Hit, _TEST_PATH
from .workspace import IGNORED_DIRS

REGRAS = Path(__file__).resolve().parent / "regras"

_SEV_OPENGREP = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
_SEV_TRIVY = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
_GRAVIDADE = {"critica": "critical", "alta": "high", "media": "medium", "baixa": "low"}


@dataclass
class Resultado:
    ferramenta: str = ""           # nome e versão, para o relatório
    hits: list[Hit] = field(default_factory=list)
    erro: str = ""                 # por que não concluiu (vazio se concluiu)


# ------------------------------------------------------------------ execução

def _env(home: str) -> dict:
    base = {k: v for k, v in os.environ.items()
            if k in ("PATH", "LANG", "LC_ALL", "TMPDIR", "SYSTEMROOT")}
    return base | {"HOME": home, "SEMGREP_SEND_METRICS": "off",
                   "SEMGREP_ENABLE_VERSION_CHECK": "0", "TRIVY_NO_PROGRESS": "true",
                   "XDG_CACHE_HOME": home}


async def _exec(args: list[str], cwd: Path, home: str, timeout: int
                ) -> tuple[int, bytes, bytes]:
    proc = await asyncio.create_subprocess_exec(
        *args, cwd=str(cwd), env=_env(home), stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        return 124, b"", b"tempo limite"
    except asyncio.CancelledError:
        proc.kill()
        raise
    return proc.returncode or 0, out, err


def _limite(nome: str, padrao: int) -> int:
    try:
        return max(30, int(os.getenv(nome, str(padrao))))
    except ValueError:
        return padrao


async def _versao(binario: str) -> str:
    try:
        code, out, _ = await _exec([binario, "--version"], Path.cwd(),
                                   tempfile.gettempdir(), 20)
    except OSError:
        return ""
    linha = out.decode(errors="replace").strip().splitlines()
    return linha[0].split()[-1][:30] if code == 0 and linha else ""


def _relativo(caminho: str) -> str:
    rel = caminho.replace("\\", "/").lstrip("./")
    while rel.startswith("/"):
        rel = rel[1:]
    return rel


def _ignorado(rel: str) -> bool:
    return (not rel or ".." in rel.split("/")
            or any(p in IGNORED_DIRS for p in rel.split("/")) or bool(_TEST_PATH.search(rel)))


# ------------------------------------------------------------------ Opengrep

def opengrep_bin() -> str | None:
    """O executável do Opengrep, ou do Semgrep CE como reserva."""
    escolhido = os.getenv("OPENKLOCK_OPENGREP_BIN", "").strip()
    if escolhido:
        return escolhido if shutil.which(escolhido) else None
    return shutil.which("opengrep") or shutil.which("semgrep")


def _configs() -> list[str]:
    args = ["--config", str(REGRAS)]
    extra = os.getenv("OPENKLOCK_OPENGREP_RULES", "").strip()
    if extra and Path(extra).exists():
        args += ["--config", extra]
    return args


def parse_opengrep(data: dict, arquivos: set[str] | None = None) -> list[Hit]:
    """Converte o JSON do Opengrep (formato do Semgrep) em indícios do catálogo."""
    hits: list[Hit] = []
    for r in (data or {}).get("results") or []:
        extra = r.get("extra") or {}
        meta = extra.get("metadata") or {}
        rel = _relativo(str(r.get("path") or ""))
        if _ignorado(rel) or (arquivos is not None and rel not in arquivos):
            continue
        regra = str(r.get("check_id") or "").rsplit(".", 1)[-1][:80]
        try:
            numero = int(meta.get("categoria") or 0)
        except (TypeError, ValueError):
            numero = 0
        cat = catalog.category(numero)
        gravidade = _GRAVIDADE.get(str(meta.get("gravidade") or "").lower()) or \
            _SEV_OPENGREP.get(str(extra.get("severity") or "").upper(), "medium")
        cwe = meta.get("cwe")
        if isinstance(cwe, list):
            cwe = cwe[0] if cwe else ""
        owasp = meta.get("owasp")
        if isinstance(owasp, list):
            owasp = owasp[0] if owasp else ""
        ini = int((r.get("start") or {}).get("line") or 1)
        fim = int((r.get("end") or {}).get("line") or ini)
        hits.append(Hit(
            rule_id=f"og-{regra}", category=cat.number if cat else 0,
            title=str(meta.get("titulo") or extra.get("message") or regra)[:140],
            severity=gravidade, file=rel, line=max(1, ini), line_end=max(ini, fim),
            match=str(extra.get("lines") or "")[:200],
            confirmed=str(meta.get("confianca") or "").lower() == "alta",
            detail=str(extra.get("message") or ""), fix=str(meta.get("correcao") or ""),
            cwe=str(cwe or (cat.cwe if cat else "")),
            owasp=str(owasp or (cat.owasp if cat else "")), source="opengrep"))
    return hits


async def opengrep(root: Path, arquivos: set[str] | None = None) -> Resultado:
    binario = opengrep_bin()
    if not binario:
        return Resultado(erro="não instalado")
    nome = "semgrep" if "semgrep" in Path(binario).name else "opengrep"
    home = tempfile.mkdtemp(prefix="openklock-og-")
    try:
        args = [binario, "scan", "--json", "--quiet", "--timeout", "20",
                "--max-target-bytes", "1500000", "--jobs", "2", *_configs()]
        if nome == "semgrep":
            args += ["--metrics=off", "--disable-version-check"]
        code, out, err = await _exec(args + ["."], root, home,
                                     _limite("OPENKLOCK_OPENGREP_TIMEOUT", 300))
        # 0 = sem achados, 1 = com achados; acima disso, erro do motor.
        try:
            data = json.loads(out.decode(errors="replace") or "{}")
        except ValueError:
            data = {}
        if code not in (0, 1) and not data.get("results"):
            msg = err.decode(errors="replace").strip().splitlines()
            return Resultado(erro=(msg[-1][:160] if msg else f"código {code}"))
        versao = await _versao(binario)
        rotulo = ("Opengrep" if nome == "opengrep" else "Semgrep CE") + \
            (f" {versao}" if versao else "") + " com as regras do OpenKlock"
        return Resultado(ferramenta=rotulo, hits=parse_opengrep(data, arquivos))
    except OSError as e:
        return Resultado(erro=str(e)[:160])
    finally:
        shutil.rmtree(home, ignore_errors=True)


# ------------------------------------------------------------------ Trivy

# Títulos em português das verificações mais comuns. As demais ficam com o título
# original da ferramenta.
_TITULOS_TRIVY = {
    "DS001": "Imagem base com a tag latest",
    "DS002": "Contêiner executado como root",
    "DS004": "Porta 22 (SSH) exposta no contêiner",
    "DS005": "ADD usado no lugar de COPY",
    "DS013": "RUN com cd no lugar de WORKDIR",
    "DS016": "Mais de uma instrução CMD no Dockerfile",
    "DS017": "apt-get update sem install na mesma instrução",
    "DS026": "Dockerfile sem HEALTHCHECK",
    "DS029": "apt-get install sem --no-install-recommends",
    "KSV001": "Contêiner permite escalar privilégios",
    "KSV003": "Contêiner mantém capacidades padrão do Linux",
    "KSV012": "Contêiner executado como root",
    "KSV017": "Contêiner privilegiado",
    "AWS-0086": "Bucket S3 sem bloqueio de ACL pública",
    "AWS-0087": "Bucket S3 sem bloqueio de política pública",
    "AWS-0088": "Bucket S3 sem criptografia",
    "AWS-0107": "Grupo de segurança aberto para a internet na entrada",
    "AWS-0104": "Grupo de segurança aberto para a internet na saída",
    "AWS-0080": "Banco RDS sem criptografia",
}


def _titulo_trivy(m: dict) -> str:
    ident = str(m.get("ID") or "")
    avd = str(m.get("AVDID") or "")
    for chave in (ident, avd.replace("AVD-", "")):
        if chave in _TITULOS_TRIVY:
            return _TITULOS_TRIVY[chave]
    titulo = str(m.get("Title") or m.get("Message") or ident or "Configuração insegura")
    return f"Configuração insegura: {titulo}"[:140]


def parse_trivy(data: dict) -> list[Hit]:
    """Converte o JSON do `trivy config` em indícios da categoria 14."""
    cat = catalog.category(14)
    hits: list[Hit] = []
    for res in (data or {}).get("Results") or []:
        rel = _relativo(str(res.get("Target") or ""))
        if _ignorado(rel):
            continue
        for m in res.get("Misconfigurations") or []:
            if str(m.get("Status") or "FAIL").upper() != "FAIL":
                continue
            sev = _SEV_TRIVY.get(str(m.get("Severity") or "").upper())
            if sev is None or sev == "low":
                continue      # as de gravidade baixa são em geral boas práticas
            causa = m.get("CauseMetadata") or {}
            ini = int(causa.get("StartLine") or 1)
            fim = int(causa.get("EndLine") or ini)
            ident = str(m.get("AVDID") or m.get("ID") or "")
            descricao = " ".join(x for x in (str(m.get("Description") or ""),
                                             str(m.get("Message") or "")) if x)
            hits.append(Hit(
                rule_id=f"trivy-{ident}"[:80], category=14,
                title=_titulo_trivy(m), severity=sev, file=rel, line=max(1, ini),
                line_end=max(ini, fim), confirmed=True,
                detail=(descricao or "Configuração insegura identificada.")[:900]
                + (f" Referência: {ident}." if ident else ""),
                fix=str(m.get("Resolution") or ""),
                cwe="CWE-16: Configuration",
                owasp=cat.owasp if cat else "A05:2021 - Security Misconfiguration",
                source="trivy"))
    return hits


def trivy_bin() -> str | None:
    escolhido = os.getenv("OPENKLOCK_TRIVY_BIN", "").strip()
    if escolhido:
        return escolhido if shutil.which(escolhido) else None
    return shutil.which("trivy")


async def trivy(root: Path) -> Resultado:
    binario = trivy_bin()
    if not binario:
        return Resultado(erro="não instalado")
    home = tempfile.mkdtemp(prefix="openklock-tv-")
    comum = [binario, "config", "--format", "json", "--quiet", "--cache-dir", home,
             "--severity", "CRITICAL,HIGH,MEDIUM"]
    # Versões novas usam as verificações embutidas com --skip-check-update; as antigas,
    # com --skip-policy-update. Nenhuma das duas baixa nada.
    tentativas = [comum + ["--skip-check-update", "."],
                  comum + ["--skip-policy-update", "."], comum + ["."]]
    try:
        erro = ""
        for args in tentativas:
            code, out, err = await _exec(args, root, home,
                                         _limite("OPENKLOCK_TRIVY_TIMEOUT", 240))
            if code == 0:
                try:
                    data = json.loads(out.decode(errors="replace") or "{}")
                except ValueError:
                    data = {}
                versao = await _versao(binario)
                return Resultado(ferramenta="Trivy" + (f" {versao}" if versao else ""),
                                 hits=parse_trivy(data))
            msg = err.decode(errors="replace").strip().splitlines()
            erro = msg[-1][:160] if msg else f"código {code}"
            if code == 124:
                break
        return Resultado(erro=erro)
    except OSError as e:
        return Resultado(erro=str(e)[:160])
    finally:
        shutil.rmtree(home, ignore_errors=True)


# ------------------------------------------------------------------ consolidação

def mesclar(novos: list[Hit], existentes: list[Hit]) -> list[Hit]:
    """Devolve só os indícios novos que ainda não estavam apontados.

    Quando a mesma falha já foi apontada no mesmo arquivo, na mesma categoria e a até três
    linhas de distância, o indício existente ganha a nova fonte e não é duplicado. Se a
    regra nova é de precisão alta, o indício passa a contar como confirmado.
    """
    restantes = []
    for h in novos:
        par = next((e for e in existentes if e.file == h.file and e.category
                    and e.category == h.category and abs(e.line - h.line) <= 3), None)
        if par is None:
            restantes.append(h)
            continue
        if h.source not in par.source.split("+"):
            par.source = f"{par.source}+{h.source}"
        par.confirmed = par.confirmed or h.confirmed
        if not par.fix and h.fix:
            par.fix = h.fix
    return restantes
