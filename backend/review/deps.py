"""Análise de dependências (Fase 3 da metodologia).

Lê os lockfiles e manifestos do projeto, monta a lista de pacotes com versão e consulta a
base pública de vulnerabilidades OSV (a mesma usada pelo osv-scanner). Se a base não puder
ser alcançada e houver npm instalado, usa o `npm audit` como alternativa para o
ecossistema npm. Os formatos do Bun, do Java, do .NET e do Dart ficam em `leitores.py`.

Cuidados:
  - nada do projeto é instalado nem executado. O `npm audit` roda em uma pasta temporária
    que contém apenas o package.json e o package-lock.json, com scripts desligados e com
    o registro oficial fixado (o .npmrc do projeto não é lido);
  - só saem da máquina nomes e versões de pacotes públicos;
  - dependências usadas apenas em desenvolvimento ficam fora por padrão
    (OPENKLOCK_REVIEW_DEV_DEPS=1 inclui).
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path

import httpx

from .. import cvss
from . import catalog, leitores
from .patterns import Hit
from .workspace import SourceFile, read_text

OSV_API = "https://api.osv.dev/v1"
MAX_PACKAGES = 4000
MAX_DETAILS = 150
MAX_FINDINGS = 25


@dataclass(frozen=True)
class Dep:
    name: str
    version: str
    ecosystem: str        # npm | PyPI | Packagist | RubyGems | Go | crates.io | Maven |
                          # NuGet | Pub
    file: str
    dev: bool = False
    declared: bool = False    # versão mínima declarada no manifesto (sem lockfile)


# ------------------------------------------------------------------- leitores

def _npm_lock(path: str, text: str) -> list[Dep]:
    try:
        data = json.loads(text)
    except ValueError:
        return []
    deps: list[Dep] = []
    pacotes = data.get("packages")
    if isinstance(pacotes, dict):
        for chave, info in pacotes.items():
            if not chave or not isinstance(info, dict) or info.get("link"):
                continue
            nome = info.get("name") or chave.split("node_modules/")[-1]
            versao = info.get("version")
            if nome and isinstance(versao, str):
                deps.append(Dep(nome, versao, "npm", path, dev=bool(info.get("dev"))))
        return deps

    def descer(arvore: dict) -> None:
        for nome, info in (arvore or {}).items():
            if isinstance(info, dict):
                if isinstance(info.get("version"), str):
                    deps.append(Dep(nome, info["version"], "npm", path,
                                    dev=bool(info.get("dev"))))
                descer(info.get("dependencies") or {})
    descer(data.get("dependencies") or {})
    return deps


def _yarn_lock(path: str, text: str) -> list[Dep]:
    deps: list[Dep] = []
    nome = None
    for linha in text.splitlines():
        if linha and not linha[0].isspace() and linha.rstrip().endswith(":") \
                and not linha.startswith("#"):
            spec = linha.rstrip()[:-1].split(",")[0].strip().strip('"')
            corte = spec.rfind("@")
            nome = spec[:corte] if corte > 0 else None
        elif nome:
            m = re.match(r"^\s+version:?\s+\"?([^\"\s]+)\"?\s*$", linha)
            if m:
                deps.append(Dep(nome, m.group(1), "npm", path))
                nome = None
    return deps


_PNPM = re.compile(r"^\s{2}['\"]?/?((?:@[^/@\s'\"]+/)?[^/@\s'\"]+)[@/]"
                   r"(\d[^:'\"(\s]*)(?:\([^)]*\))*['\"]?:\s*$")


def _pnpm_lock(path: str, text: str) -> list[Dep]:
    return [Dep(m.group(1), m.group(2), "npm", path)
            for m in (_PNPM.match(l) for l in text.splitlines()) if m]


def _requirements(path: str, text: str) -> list[Dep]:
    deps = []
    for linha in text.splitlines():
        m = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9_.\-]*)(?:\[[^\]]*\])?\s*==\s*"
                     r"([A-Za-z0-9_.\-+!]+)", linha)
        if m:
            deps.append(Dep(m.group(1), m.group(2), "PyPI", path))
    return deps


def _toml_lock(path: str, text: str, eco: str) -> list[Dep]:
    try:
        import tomllib
        data = tomllib.loads(text)
    except Exception:
        return []
    return [Dep(p["name"], str(p["version"]), eco, path)
            for p in data.get("package", [])
            if isinstance(p, dict) and p.get("name") and p.get("version")]


def _pipfile_lock(path: str, text: str) -> list[Dep]:
    try:
        data = json.loads(text)
    except ValueError:
        return []
    deps = []
    for secao, dev in (("default", False), ("develop", True)):
        for nome, info in (data.get(secao) or {}).items():
            versao = (info or {}).get("version", "") if isinstance(info, dict) else ""
            if versao.startswith("=="):
                deps.append(Dep(nome, versao[2:], "PyPI", path, dev=dev))
    return deps


def _composer_lock(path: str, text: str) -> list[Dep]:
    try:
        data = json.loads(text)
    except ValueError:
        return []
    deps = []
    for secao, dev in (("packages", False), ("packages-dev", True)):
        for p in data.get(secao) or []:
            if isinstance(p, dict) and p.get("name") and p.get("version"):
                deps.append(Dep(p["name"], str(p["version"]).lstrip("v"), "Packagist",
                                path, dev=dev))
    return deps


def _gemfile_lock(path: str, text: str) -> list[Dep]:
    return [Dep(m.group(1), m.group(2), "RubyGems", path)
            for m in re.finditer(r"(?m)^ {4}([A-Za-z0-9_.\-]+) \(([0-9][^)\s]*)\)$", text)]


def _go_mod(path: str, text: str) -> list[Dep]:
    return [Dep(m.group(1), m.group(2), "Go", path)
            for m in re.finditer(r"(?m)^\s*(?:require\s+)?([\w.\-]+\.[\w.\-]+/[\w./\-]+)\s+"
                                 r"v(\d[\w.\-+]*)", text)]


def _package_json(path: str, text: str) -> list[Dep]:
    """Sem lockfile: usa a versão mínima declarada (o resultado pede confirmação)."""
    try:
        data = json.loads(text)
    except ValueError:
        return []
    deps = []
    for nome, faixa in (data.get("dependencies") or {}).items():
        m = re.match(r"^[\^~>=<\s]*v?(\d+\.\d+\.\d+[\w.\-+]*)$", str(faixa))
        if m:
            deps.append(Dep(nome, m.group(1), "npm", path, declared=True))
    return deps


def _extra(leitor, eco: str):
    """Adapta um leitor de `leitores.py`, que não conhece o caminho nem o ecossistema."""
    return lambda path, text: [Dep(p.nome, p.versao, eco, path, dev=p.dev,
                                   declared=not p.exato) for p in leitor(text)]


_LEITORES = {
    "package-lock.json": _npm_lock, "npm-shrinkwrap.json": _npm_lock,
    "yarn.lock": _yarn_lock, "pnpm-lock.yaml": _pnpm_lock,
    "requirements.txt": _requirements, "Pipfile.lock": _pipfile_lock,
    "composer.lock": _composer_lock, "Gemfile.lock": _gemfile_lock, "go.mod": _go_mod,
    "poetry.lock": lambda p, t: _toml_lock(p, t, "PyPI"),
    "uv.lock": lambda p, t: _toml_lock(p, t, "PyPI"),
    "Cargo.lock": lambda p, t: _toml_lock(p, t, "crates.io"),
    "bun.lock": _extra(leitores.bun_lock, "npm"),
    "gradle.lockfile": _extra(leitores.gradle_lock, "Maven"),
    "build.gradle": _extra(leitores.gradle_build, "Maven"),
    "build.gradle.kts": _extra(leitores.gradle_build, "Maven"),
    "libs.versions.toml": _extra(leitores.catalogo_gradle, "Maven"),
    "packages.lock.json": _extra(leitores.nuget_lock, "NuGet"),
    "packages.config": _extra(leitores.packages_config, "NuGet"),
    "pubspec.lock": _extra(leitores.pubspec_lock, "Pub"),
}
_NPM_LOCKS = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
              "bun.lock")
_PROJETO_NET = (".csproj", ".fsproj", ".vbproj")
_CENTRAIS_NET = ("Directory.Build.props", "Directory.Packages.props")
# Manifesto que só é lido quando a pasta não tem o arquivo de versões travadas.
_COBERTO_POR = {"build.gradle": "gradle.lockfile", "build.gradle.kts": "gradle.lockfile"}


def _acima(por_caminho: dict[str, SourceFile], pasta: str, nomes: tuple[str, ...],
           incluir_propria: bool) -> list[str]:
    """Texto dos arquivos com esses nomes nas pastas acima, da raiz para baixo."""
    partes = pasta.split("/") if pasta else []
    textos = []
    for n in range(len(partes) + (1 if incluir_propria else 0)):
        base = "/".join(partes[:n])
        for nome in nomes:
            f = por_caminho.get(f"{base}/{nome}" if base else nome)
            texto = read_text(f) if f else None
            if texto:
                textos.append(texto)
    return textos


def collect(files: list[SourceFile]) -> tuple[list[Dep], dict]:
    """Lê os lockfiles e manifestos e devolve os pacotes únicos."""
    incluir_dev = os.getenv("OPENKLOCK_REVIEW_DEV_DEPS") == "1"
    por_pasta: dict[str, set[str]] = {}
    for f in files:
        pasta = f.path.rsplit("/", 1)[0] if "/" in f.path else ""
        por_pasta.setdefault(pasta, set()).add(f.name)
    por_caminho = {f.path: f for f in files}
    vistos: dict[tuple, Dep] = {}
    stats = {"files": [], "dev_skipped": 0, "declared": 0, "no_version": 0,
             "direct_only": False,
             "bun_binary": any("bun.lockb" in n and not n & set(_NPM_LOCKS)
                               for n in por_pasta.values())}
    for f in files:
        leitor = _LEITORES.get(f.name)
        pasta = f.path.rsplit("/", 1)[0] if "/" in f.path else ""
        if f.name == "package.json":
            if any(n in por_pasta.get(pasta, ()) for n in _NPM_LOCKS) \
                    or any(n in por_pasta.get("", ()) for n in _NPM_LOCKS):
                continue
            leitor = _package_json
        elif _COBERTO_POR.get(f.name) in por_pasta.get(pasta, ()):
            continue
        maven = f.name == "pom.xml"
        net = f.ext in _PROJETO_NET and "packages.lock.json" not in por_pasta.get(pasta, ())
        if not (leitor or maven or net) or f.path.count("/") > (8 if maven or net else 4):
            continue
        texto = read_text(f)
        if not texto:
            continue
        if maven or net:
            lidos, faltam = (
                leitores.pom_xml(texto, _acima(por_caminho, pasta, ("pom.xml",), False))
                if maven else
                leitores.projeto_net(texto, _acima(por_caminho, pasta, _CENTRAIS_NET, True)))
            achados = _extra(lambda _t: lidos, "Maven" if maven else "NuGet")(f.path, texto)
            stats["no_version"] += faltam
            stats["direct_only"] = stats["direct_only"] or bool(lidos or faltam)
        else:
            achados = leitor(f.path, texto)
            if achados and (f.name in _COBERTO_POR or f.name == "libs.versions.toml"):
                stats["direct_only"] = True
        if achados:
            stats["files"].append(f.path)
        for d in achados:
            if d.dev and not incluir_dev:
                stats["dev_skipped"] += 1
                continue
            if d.declared:
                stats["declared"] += 1
            vistos.setdefault((d.ecosystem, d.name.lower(), d.version), d)
            if len(vistos) >= MAX_PACKAGES:
                stats["truncated"] = True
                return list(vistos.values()), stats
    return list(vistos.values()), stats


# ------------------------------------------------------------------------ OSV

_SEV_TEXTO = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium",
              "MEDIUM": "medium", "LOW": "low"}
_ORDEM = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _resumo_vuln(v: dict, dep: Dep) -> dict:
    """Extrai de um registro OSV o que o relatório usa."""
    vetor, nota = "", None
    for s in v.get("severity") or []:
        if s.get("type") == "CVSS_V3" and cvss.normalizar(s.get("score", "")):
            vetor = cvss.normalizar(s["score"]) or ""
            nota = cvss.pontuar(vetor)
            break
    banco = v.get("database_specific") or {}
    if nota is not None:
        sev = cvss.severidade(nota)
    else:
        sev = _SEV_TEXTO.get(str(banco.get("severity", "")).upper(), "medium")
    corrigidas: list[str] = []
    for af in v.get("affected") or []:
        if (af.get("package") or {}).get("name", "").lower() != dep.name.lower():
            continue
        for faixa in af.get("ranges") or []:
            for ev in faixa.get("events") or []:
                if ev.get("fixed") and ev["fixed"] not in corrigidas:
                    corrigidas.append(ev["fixed"])
    cve = next((a for a in v.get("aliases") or [] if a.startswith("CVE-")), "")
    if not cve and str(v.get("id", "")).startswith("CVE-"):
        cve = v["id"]
    cwes = banco.get("cwe_ids") or []
    return {"id": v.get("id", ""), "cve": cve, "severity": sev, "vector": vetor,
            "score": nota, "summary": " ".join(str(v.get("summary") or "").split())[:220],
            "fixed": corrigidas[:4], "cwe": cwes[0] if cwes else ""}


async def query_osv(deps: list[Dep], transport: httpx.AsyncBaseTransport | None = None
                    ) -> dict[Dep, list[dict]]:
    """Consulta a OSV em lote. Levanta httpx.HTTPError se a base estiver inalcançável."""
    resultado: dict[Dep, list[dict]] = {}
    async with httpx.AsyncClient(timeout=30, transport=transport) as client:
        ids_por_dep: dict[Dep, list[str]] = {}
        for i in range(0, len(deps), 500):
            lote = deps[i:i + 500]
            r = await client.post(f"{OSV_API}/querybatch", json={"queries": [
                {"package": {"name": d.name, "ecosystem": d.ecosystem},
                 "version": d.version} for d in lote]})
            r.raise_for_status()
            for d, res in zip(lote, r.json().get("results", [])):
                ids = [v["id"] for v in (res or {}).get("vulns", []) if v.get("id")]
                if ids:
                    ids_por_dep[d] = ids
        unicos = list(dict.fromkeys(i for ids in ids_por_dep.values() for i in ids))
        detalhes: dict[str, dict] = {}
        sem = asyncio.Semaphore(8)

        async def baixar(vid: str) -> None:
            async with sem:
                try:
                    r = await client.get(f"{OSV_API}/vulns/{vid}")
                    if r.status_code == 200:
                        detalhes[vid] = r.json()
                except httpx.HTTPError:
                    pass
        await asyncio.gather(*(baixar(v) for v in unicos[:MAX_DETAILS]))
        for d, ids in ids_por_dep.items():
            resultado[d] = [_resumo_vuln(detalhes[i], d) if i in detalhes
                            else {"id": i, "cve": i if i.startswith("CVE-") else "",
                                  "severity": "medium", "vector": "", "score": None,
                                  "summary": "", "fixed": [], "cwe": ""} for i in ids]
    return resultado


# ------------------------------------------------------------------ npm audit

async def npm_audit(lock: SourceFile, files: list[SourceFile]) -> dict[Dep, list[dict]] | None:
    """Alternativa quando a OSV não responde: `npm audit` em pasta isolada."""
    npm = shutil.which("npm")
    if not npm or lock.name not in ("package-lock.json", "npm-shrinkwrap.json"):
        return None
    pasta = lock.path.rsplit("/", 1)[0] + "/" if "/" in lock.path else ""
    manifesto = next((f for f in files if f.path == pasta + "package.json"), None)
    if not manifesto:
        return None
    texto_lock = read_text(lock) or ""
    versoes = {d.name: d for d in _npm_lock(lock.path, texto_lock)}
    tmp = Path(tempfile.mkdtemp(prefix="openklock-audit-"))
    try:
        (tmp / "package.json").write_text(read_text(manifesto) or "{}")
        (tmp / lock.name).write_text(texto_lock)
        env = {k: v for k, v in os.environ.items()
               if k in ("PATH", "LANG", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY",
                        "http_proxy", "NO_PROXY", "no_proxy", "SSL_CERT_FILE",
                        "NODE_EXTRA_CA_CERTS", "SYSTEMROOT")}
        env.update({"HOME": str(tmp), "npm_config_update_notifier": "false",
                    "npm_config_fund": "false"})
        args = [npm, "audit", "--json", "--package-lock-only", "--ignore-scripts",
                "--registry=https://registry.npmjs.org/", f"--userconfig={tmp / 'npmrc'}"]
        if os.getenv("OPENKLOCK_REVIEW_DEV_DEPS") != "1":
            args.append("--omit=dev")
        proc = await asyncio.create_subprocess_exec(
            *args, cwd=str(tmp), env=env, stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
        try:
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=120)
        except asyncio.TimeoutError:
            proc.kill()
            return None
        try:
            data = json.loads(out.decode(errors="replace") or "{}")
        except ValueError:
            return None
        if "vulnerabilities" not in data:
            return None
        resultado: dict[Dep, list[dict]] = {}
        for nome, info in (data.get("vulnerabilities") or {}).items():
            avisos = [v for v in info.get("via") or [] if isinstance(v, dict)]
            if not avisos:
                continue      # vulnerável apenas por depender de outro pacote da lista
            dep = versoes.get(nome) or Dep(nome, str(info.get("range", "")), "npm", lock.path)
            fix = info.get("fixAvailable")
            itens = []
            for a in avisos:
                vetor = cvss.normalizar((a.get("cvss") or {}).get("vectorString") or "") or ""
                nota = cvss.pontuar(vetor) if vetor else None
                ident = str(a.get("url") or "").rsplit("/", 1)[-1] or str(a.get("source", ""))
                itens.append({
                    "id": ident, "cve": "", "vector": vetor, "score": nota,
                    "severity": cvss.severidade(nota) if nota is not None
                    else _SEV_TEXTO.get(str(a.get("severity", "")).upper(), "medium"),
                    "summary": " ".join(str(a.get("title") or "").split())[:220],
                    "fixed": [fix["version"]] if isinstance(fix, dict) and fix.get("version")
                    and fix.get("name") == nome else [],
                    "cwe": (a.get("cwe") or [""])[0]})
            resultado[dep] = itens
        return resultado
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# --------------------------------------------------------------------- achados

def _linha_no_arquivo(texto: str, dep: Dep) -> int:
    curto = dep.name.rsplit(":", 1)[-1]
    for agulha in (f'"{dep.name}"' if ":" in dep.name else "\0", f"<artifactId>{curto}</artifactId>", f'Include="{dep.name}"',
                   f'id="{dep.name}"', f'["{dep.name}@{dep.version}"', f'"node_modules/{dep.name}"', f'"{dep.name}"', f"{dep.name}@",
                   f"/{dep.name}@", f"name = \"{dep.name}\"", dep.name):
        pos = texto.find(agulha)
        if pos != -1:
            return texto.count("\n", 0, pos) + 1
    return 1


def to_hits(vulns: dict[Dep, list[dict]], files: list[SourceFile]) -> list[Hit]:
    """Um achado por pacote vulnerável, com os avisos mais graves resumidos."""
    cat, regra = catalog.ALL_RULES["dep-vulneravel"]
    textos: dict[str, str] = {}
    por_caminho = {f.path: f for f in files}
    hits: list[Hit] = []
    for dep, avisos in vulns.items():
        if not avisos:
            continue
        avisos = sorted(avisos, key=lambda a: (_ORDEM.get(a["severity"], 0),
                                               a.get("score") or 0), reverse=True)
        pior = avisos[0]
        if dep.file not in textos and dep.file in por_caminho:
            textos[dep.file] = read_text(por_caminho[dep.file]) or ""
        linha = _linha_no_arquivo(textos.get(dep.file, ""), dep)
        n = len(avisos)
        titulo = (f"Dependência {dep.name} {dep.version} com "
                  + ("vulnerabilidade conhecida" if n == 1
                     else f"{n} vulnerabilidades conhecidas"))
        itens = []
        for a in avisos[:4]:
            ident = a["cve"] or a["id"]
            itens.append(f"{ident}: {a['summary']}" if a["summary"] else ident)
        detalhe = (f"O projeto usa {dep.name} na versão {dep.version}, afetada por "
                   + ("vulnerabilidade publicada" if n == 1 else
                      f"{n} vulnerabilidades publicadas") + ". " + " ".join(
                          f"({i + 1}) {t.rstrip('.')}." for i, t in enumerate(itens)))
        if n > 4:
            detalhe += f" Há mais {n - 4} avisos para o mesmo pacote."
        if dep.declared:
            detalhe += (" A versão considerada é a declarada no manifesto, porque não há um "
                        "arquivo de versões travadas que possa ser lido; a versão instalada "
                        "pode ser outra.")
        corrigidas = [c for a in avisos for c in a["fixed"]]
        if corrigidas:
            alvo = sorted(set(corrigidas), key=_chave_versao)[-1]
            correcao = (f"Recomenda-se atualizar {dep.name} para a versão {alvo} ou "
                        "superior e repetir a análise.")
        else:
            correcao = (f"Recomenda-se atualizar {dep.name} para a versão mais recente "
                        "ou substituir o pacote, e repetir a análise.")
        cwe = pior.get("cwe") or ""
        hits.append(Hit(
            rule_id="dep-vulneravel", category=cat.number, title=titulo,
            severity=pior["severity"], file=dep.file, line=linha, line_end=linha,
            match=f"{dep.name}@{dep.version}", confirmed=not dep.declared, detail=detalhe,
            fix=correcao, cwe=(cwe if ":" in cwe else (f"{cwe}" if cwe else cat.cwe)),
            owasp=cat.owasp, vector=pior.get("vector") or "", source="dependencias",
            cve=pior.get("cve") or "", note=""))
    hits.sort(key=lambda h: _ORDEM.get(h.severity, 0), reverse=True)
    return hits[:MAX_FINDINGS]


def _chave_versao(v: str) -> tuple:
    return tuple(int(p) if p.isdigit() else 0 for p in re.split(r"[.\-+]", v)[:4])


async def analyze(files: list[SourceFile], log=None,
                  transport: httpx.AsyncBaseTransport | None = None) -> tuple[list[Hit], dict]:
    """Roda a análise completa. `log` é uma corrotina (mensagem, tipo) para o progresso."""
    async def diga(msg: str, tipo: str = "info") -> None:
        if log:
            await log(msg, tipo)

    deps, stats = collect(files)
    stats.update({"packages": len(deps), "vulnerable": 0, "source": "", "complete": True})
    if not deps:
        stats["source"] = "sem pacotes com versão fixa"
        return [], stats
    await diga(f"{len(deps)} pacotes com versão identificada em "
               f"{len(stats['files'])} arquivo(s)", "ok")
    if stats["dev_skipped"]:
        await diga(f"{stats['dev_skipped']} dependências de desenvolvimento fora da análise")

    vulns: dict[Dep, list[dict]] | None = None
    try:
        vulns = await query_osv(deps, transport)
        stats["source"] = "OSV"
    except (httpx.HTTPError, ValueError) as e:
        await diga(f"base OSV inalcançável ({type(e).__name__}); tentando npm audit")
        vulns = None
    if vulns is None:
        for f in files:
            if f.name in ("package-lock.json", "npm-shrinkwrap.json") \
                    and f.path.count("/") <= 2:
                try:
                    parcial = await npm_audit(f, files)
                except OSError:
                    parcial = None
                if parcial is not None:
                    vulns = {**(vulns or {}), **parcial}
                    stats["source"] = "npm audit"
        if vulns is None:
            stats["complete"] = False
            stats["source"] = "não concluída (sem acesso à base de vulnerabilidades)"
            await diga("análise de dependências não concluída: sem acesso à rede", "info")
            return [], stats

    hits = to_hits(vulns, files)
    stats["vulnerable"] = len(vulns)
    return hits, stats
