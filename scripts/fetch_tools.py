#!/usr/bin/env python3
"""Baixa as ferramentas externas opcionais a partir das releases oficiais no GitHub.

São elas: gitleaks (senhas e chaves, inclusive no histórico do git), Trivy (configuração de
Dockerfile, Terraform e Kubernetes) e Opengrep (análise semântica do código).

Usado na construção da imagem Docker. Para cada ferramenta: descobre a release mais
recente, escolhe o arquivo do sistema e da arquitetura, confere o SHA-256 quando a release
publica a lista de checksums, e instala só o executável.

Nenhuma ferramenta é obrigatória. Se uma falhar (rede, limite da API, mudança de nome do
arquivo), o script avisa e segue: o OpenKlock pula as etapas cuja ferramenta não existe.

Uso:
  python scripts/fetch_tools.py --dest /usr/local/bin
  python scripts/fetch_tools.py --dest ./bin --only gitleaks
  GITHUB_TOKEN=... python scripts/fetch_tools.py --dest ./bin     (evita o limite da API)
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import platform
import re
import sys
import tarfile
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

# nome do executável, repositório, nome de instalação e modelos de nome de arquivo usados
# quando a API do GitHub não responde ({v} = versão sem o "v", {a} = arquitetura).
TOOLS = [
    {"name": "gitleaks", "repo": "gitleaks/gitleaks",
     "templates": ["gitleaks_{v}_linux_{x}.tar.gz"]},
    # Verificação de configuração (Dockerfile, Terraform, Kubernetes). Apache 2.0.
    {"name": "trivy", "repo": "aquasecurity/trivy",
     "templates": ["trivy_{v}_Linux-{t}.tar.gz"],
     "nomes_arq": {"amd64": "64bit", "arm64": "ARM64"}},
    # Análise semântica de código, com as regras do OpenKlock. LGPL 2.1. O arquivo da
    # release já é o próprio executável.
    {"name": "opengrep", "repo": "opengrep/opengrep",
     "templates": ["opengrep_linux_{t}", "opengrep_manylinux_{t}"],
     "nomes_arq": {"amd64": "x86", "arm64": "aarch64"}},
]

ARCH = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}
ARCH_RX = {"amd64": r"(?:amd64|x86_64|x64|-64bit|_x86$)", "arm64": r"(?:arm64|aarch64)"}
NAO_E_BINARIO = re.compile(r"\.(?:txt|json|sig|pem|sbom|sha256|sha512|asc|deb|rpm|apk|msi|"
                           r"exe|dmg|pkg|cert|crt|pem|bundle|intoto\.jsonl)$|checksums?|sbom|\.sig$|osx|macos|darwin|"
                           r"windows", re.I)


def baixar(url: str, limite: int = 200 * 1024 * 1024) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "openklock-fetch-tools"})
    token = os.getenv("GITHUB_TOKEN")
    if token and "api.github.com" in url:
        req.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(req, timeout=60) as r:
        dados = r.read(limite + 1)
    if len(dados) > limite:
        raise RuntimeError("arquivo maior que o esperado")
    return dados


def tag_mais_recente(repo: str) -> str:
    """Descobre a tag da release mais recente pelo redirecionamento da página."""
    req = urllib.request.Request(f"https://github.com/{repo}/releases/latest", method="HEAD",
                                 headers={"User-Agent": "openklock-fetch-tools"})
    with urllib.request.urlopen(req, timeout=30) as r:
        final = r.geturl()
    tag = final.rstrip("/").rsplit("/", 1)[-1]
    if not tag or tag == "latest":
        raise RuntimeError("não foi possível descobrir a release")
    return tag


def escolher(assets: list[dict], arch: str) -> dict | None:
    """Escolhe o arquivo de Linux da arquitetura pedida entre os da release."""
    rx = re.compile(ARCH_RX[arch], re.I)
    candidatos = [a for a in assets
                  if "linux" in a["name"].lower() and rx.search(a["name"])
                  and not NAO_E_BINARIO.search(a["name"])]
    # prefere o pacote comum ao musl e os formatos que sabemos abrir
    candidatos.sort(key=lambda a: ("musl" in a["name"].lower(),
                                   not a["name"].lower().endswith((".zip", ".tar.gz", ".tgz")),
                                   len(a["name"])))
    return candidatos[0] if candidatos else None


def checksum_esperado(assets: list[dict], nome: str) -> str | None:
    lista = next((a for a in assets if re.search(r"checksums?(?:\.txt)?$|sha256sums", a["name"],
                                                 re.I)), None)
    if not lista:
        return None
    try:
        texto = baixar(lista["browser_download_url"], 2 * 1024 * 1024).decode("utf-8", "replace")
    except Exception:
        return None
    for linha in texto.splitlines():
        partes = linha.split()
        if len(partes) >= 2 and partes[-1].lstrip("*") == nome and re.fullmatch(
                r"[0-9a-fA-F]{64}", partes[0]):
            return partes[0].lower()
    return None


def extrair(dados: bytes, nome_arquivo: str, binario: str) -> bytes:
    """Tira só o executável de dentro do pacote (nunca extrai o pacote inteiro)."""
    baixo = nome_arquivo.lower()
    if baixo.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(dados)) as z:
            for info in z.infolist():
                if Path(info.filename).name == binario and not info.is_dir():
                    return z.read(info)
    elif baixo.endswith((".tar.gz", ".tgz")):
        with tarfile.open(fileobj=io.BytesIO(dados), mode="r:gz") as t:
            for membro in t.getmembers():
                if Path(membro.name).name == binario and membro.isfile():
                    arquivo = t.extractfile(membro)
                    if arquivo:
                        return arquivo.read()
    else:
        return dados       # o próprio arquivo é o executável
    raise RuntimeError(f"executável {binario} não encontrado no pacote")


def instalar(tool: dict, dest: Path, arch: str) -> str:
    repo, nome = tool["repo"], tool["name"]
    assets: list[dict] = []
    try:
        release = json.loads(baixar(f"https://api.github.com/repos/{repo}/releases/latest",
                                    5 * 1024 * 1024))
        tag = release.get("tag_name", "")
        assets = [{"name": a["name"], "browser_download_url": a["browser_download_url"]}
                  for a in release.get("assets", [])]
    except (urllib.error.URLError, ValueError, KeyError, RuntimeError):
        tag = tag_mais_recente(repo)      # API indisponível ou com limite: usa os modelos
    escolhido = escolher(assets, arch) if assets else None
    if escolhido is None:
        versao = tag.lstrip("v")
        erro: Exception | None = None
        for modelo in tool["templates"]:
            arquivo = modelo.format(v=versao, a=arch, x="x64" if arch == "amd64" else arch,
                                    t=tool.get("nomes_arq", {}).get(arch, arch))
            url = f"https://github.com/{repo}/releases/download/{tag}/{arquivo}"
            try:
                dados = baixar(url)
                escolhido = {"name": arquivo, "browser_download_url": url, "dados": dados}
                break
            except Exception as e:      # tenta o próximo modelo de nome
                erro = e
        if escolhido is None:
            raise RuntimeError(f"arquivo da release não encontrado ({erro})")
    dados = escolhido.get("dados") or baixar(escolhido["browser_download_url"])
    esperado = checksum_esperado(assets, escolhido["name"])
    obtido = hashlib.sha256(dados).hexdigest()
    if esperado and esperado != obtido:
        raise RuntimeError("SHA-256 diferente do publicado na release")
    binario = extrair(dados, escolhido["name"], nome)
    if binario[:4] not in (b"\x7fELF",):
        raise RuntimeError("o arquivo obtido não é um executável de Linux")
    alvo = dest / tool.get("install_as", nome)
    alvo.write_bytes(binario)
    alvo.chmod(0o755)
    return f"{tag} ({'checksum conferido' if esperado else 'sem checksum publicado'})"


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--dest", default="/usr/local/bin")
    p.add_argument("--only", default="", help="nomes separados por vírgula")
    args = p.parse_args()
    arch = ARCH.get(platform.machine().lower())
    if not arch or platform.system().lower() != "linux":
        print("fetch_tools: só Linux amd64 ou arm64. Nada instalado.")
        return 0
    dest = Path(args.dest)
    dest.mkdir(parents=True, exist_ok=True)
    apenas = {n.strip() for n in args.only.split(",") if n.strip()}
    falhas = 0
    for tool in TOOLS:
        if apenas and tool["name"] not in apenas:
            continue
        try:
            print(f"ok     {tool['name']:<10} {instalar(tool, dest, arch)}")
        except Exception as e:
            falhas += 1
            print(f"falhou {tool['name']:<10} {type(e).__name__}: {e}")
    print(f"fetch_tools: {len(TOOLS) - falhas if not apenas else len(apenas) - falhas} "
          f"instalada(s), {falhas} com falha. Etapas sem ferramenta são puladas.")
    return 0        # nunca derruba a construção da imagem


if __name__ == "__main__":
    sys.exit(main())
