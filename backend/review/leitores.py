"""Leitores de arquivos de bibliotecas do Bun, do Java, do .NET e do Dart.

Cada leitor recebe o texto do arquivo e devolve pacotes no formato `Pacote`. Nada é
executado nem baixado: são arquivos do projeto auditado, lidos como texto. Arquivo com
formato inesperado devolve lista vazia, sem interromper a auditoria.

`exato=False` indica versão lida de um manifesto, que pode não ser a instalada.
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from typing import NamedTuple


class Pacote(NamedTuple):
    nome: str
    versao: str
    dev: bool = False
    exato: bool = True


# ------------------------------------------------------------------------- Bun

_JSONC = re.compile(r'"(?:\\.|[^"\\])*"|//[^\n]*|/\*.*?\*/|,(?=\s*[}\]])', re.S)


def _jsonc(texto: str):
    """JSON com comentários e vírgula no fim da lista, como o Bun grava."""
    return json.loads(_JSONC.sub(lambda m: m[0] if m[0][0] == '"' else "", texto))


def _partes(chave: str) -> list[str]:
    """"a/@s/b/c" vira ["a", "@s/b", "c"]: o caminho de quem instalou o pacote."""
    saida, itens = [], chave.split("/")
    i = 0
    while i < len(itens):
        if itens[i].startswith("@") and i + 1 < len(itens):
            saida.append(itens[i] + "/" + itens[i + 1])
            i += 2
        else:
            saida.append(itens[i])
            i += 1
    return saida


def _nomes(info: dict, *grupos: str) -> list[str]:
    return [n for g in grupos if isinstance(info.get(g), dict) for n in info[g]]


def bun_lock(texto: str) -> list[Pacote]:
    """O bun.lock não marca o que é só de desenvolvimento. Segue-se o caminho a partir das
    dependências de produção: o que não é alcançado fica marcado como desenvolvimento."""
    try:
        dados = _jsonc(texto)
    except (ValueError, RecursionError):
        return []
    if not isinstance(dados, dict) or not isinstance(dados.get("packages"), dict):
        return []
    itens: dict[str, tuple[str, dict]] = {}
    for chave, v in dados["packages"].items():
        if isinstance(v, list) and v and isinstance(v[0], str):
            itens[chave] = (v[0], next((x for x in v[1:] if isinstance(x, dict)), {}))

    areas = [a for a in (dados.get("workspaces") or {}).values() if isinstance(a, dict)]
    producao = ("dependencies", "optionalDependencies", "peerDependencies")
    fila = []
    for a in areas:
        # Em um monorepo, o pacote da área pode ter a própria cópia: "nome-da-area/pacote".
        base = _partes(str(a.get("name") or ""))
        fila += [(base, n) for n in _nomes(a, *producao)]
    alcancados: set[str] = set()
    while fila:
        base, nome = fila.pop()
        for n in range(len(base), -1, -1):
            chave = "/".join(base[:n] + [nome])
            if chave in itens:
                break
        else:
            continue
        if chave in alcancados:
            continue
        alcancados.add(chave)
        fila += [(_partes(chave), x) for x in _nomes(itens[chave][1], *producao)]

    pacotes = []
    for chave, (ident, _info) in itens.items():
        corte = ident.rfind("@")
        nome, versao = ident[:corte], ident[corte + 1:]
        if corte > 0 and re.match(r"\d+\.\d+\.\d+", versao):   # fora: workspace, git e pasta
            pacotes.append(Pacote(nome, versao, dev=chave not in alcancados))
    return pacotes


# ------------------------------------------------------------------------ Java

_VERSAO = re.compile(r"^\d[\w.\-+]*$")


def _xml(texto: str) -> ET.Element | None:
    """XML de projeto não precisa de DTD: recusar evita entidades maliciosas."""
    if re.search(r"<!(?:DOCTYPE|ENTITY)", texto, re.I):
        return None
    try:
        raiz = ET.fromstring(texto.lstrip("\ufeff").strip())
    except (ET.ParseError, ValueError):
        return None
    for el in raiz.iter():
        if isinstance(el.tag, str) and "}" in el.tag:
            el.tag = el.tag.split("}", 1)[1]
    return raiz


def _campo(el: ET.Element | None, nome: str) -> str:
    return (el.findtext(nome) or "").strip() if el is not None else ""


def pom_xml(texto: str, pais: list[str] = ()) -> tuple[list[Pacote], int]:
    """Dependências diretas do pom.xml. `pais` são os pom.xml das pastas acima, de onde vêm
    propriedades e versões. Devolve também quantas ficaram sem versão identificada."""
    raiz = _xml(texto)
    if raiz is None or raiz.tag != "project":
        return [], 0
    projetos = [p for p in (_xml(t) for t in pais) if p is not None] + [raiz]
    props: dict[str, str] = {}
    geridas: dict[str, str] = {}
    boot = ""
    for p in projetos:                 # do mais distante ao próprio: o mais próximo vale
        for el in p.findall("properties/*"):
            if isinstance(el.tag, str):
                props[el.tag] = (el.text or "").strip()
        versao = _campo(p, "version") or _campo(p.find("parent"), "version")
        if versao:
            props["project.version"] = props["version"] = versao
        if _campo(p.find("parent"), "groupId") == "org.springframework.boot":
            boot = _campo(p.find("parent"), "version")
        for d in p.findall("dependencyManagement/dependencies/dependency"):
            geridas[f"{_campo(d, 'groupId')}:{_campo(d, 'artifactId')}"] = _campo(d, "version")

    def resolver(v: str) -> str:
        for _ in range(5):
            novo = re.sub(r"\$\{([^}]+)\}", lambda m: props.get(m[1], m[0]), v)
            if novo == v:
                break
            v = novo
        return v.strip("[]") if re.fullmatch(r"\[[^,\]]+\]", v) else v

    pacotes, sem_versao = [], 0
    for d in raiz.findall("dependencies/dependency"):
        grupo, artefato = resolver(_campo(d, "groupId")), resolver(_campo(d, "artifactId"))
        nome = f"{grupo}:{artefato}"
        versao = resolver(_campo(d, "version") or geridas.get(nome, ""))
        if not versao and grupo == "org.springframework.boot":
            versao = resolver(boot)    # o parent do Spring Boot fixa a versão dos starters
        if grupo and artefato and _VERSAO.match(versao):
            pacotes.append(Pacote(nome, versao, dev=_campo(d, "scope") == "test"))
        else:
            sem_versao += 1
    return pacotes, sem_versao


def gradle_lock(texto: str) -> list[Pacote]:
    pacotes = []
    for m in re.finditer(r"(?m)^([\w.\-]+:[\w.\-]+):([\w.\-+]+)=(.*)$", texto):
        usos = [u for u in m[3].strip().split(",") if u]
        pacotes.append(Pacote(m[1], m[2], dev=bool(usos) and all(
            u.lower().startswith(("test", "androidtest")) for u in usos)))
    return pacotes


def gradle_build(texto: str) -> list[Pacote]:
    """build.gradle e build.gradle.kts, quando não há gradle.lockfile."""
    return [Pacote(m[2], m[3], dev=m[1].lower().startswith(("test", "androidtest")),
                   exato=False)
            for m in re.finditer(r"(?m)^\s*(\w*(?:[iI]mplementation|[aA]pi|[cC]ompile|"
                                 r"[rR]untimeOnly|[cC]ompileOnly))[\s(]+(?:platform\()?"
                                 r"[\"']([\w.\-]+:[\w.\-]+):(\d[\w.\-+]*)[\"'@:]", texto)]


def catalogo_gradle(texto: str) -> list[Pacote]:
    """gradle/libs.versions.toml, onde projetos Gradle novos guardam as versões."""
    try:
        import tomllib
        dados = tomllib.loads(texto)
    except Exception:
        return []

    def valor(v) -> str:
        if isinstance(v, dict) and "ref" in v:
            v = (dados.get("versions") or {}).get(v["ref"], "")
        if isinstance(v, dict):
            v = v.get("strictly") or v.get("require") or v.get("prefer") or ""
        return v if isinstance(v, str) else ""

    pacotes = []
    itens = dados.get("libraries")
    for lib in itens.values() if isinstance(itens, dict) else ():
        if isinstance(lib, str) and lib.count(":") == 2:
            nome, versao = lib.rsplit(":", 1)
        elif isinstance(lib, dict):
            nome = lib.get("module") or f"{lib.get('group')}:{lib.get('name')}"
            versao = valor(lib.get("version"))
        else:
            continue
        if _VERSAO.match(versao):
            pacotes.append(Pacote(str(nome), versao, exato=False))
    return pacotes


# ------------------------------------------------------------------------ .NET

def nuget_lock(texto: str) -> list[Pacote]:
    try:
        dados = json.loads(texto.lstrip("\ufeff"))
    except (ValueError, RecursionError):
        return []
    pacotes = []
    grupos = dados.get("dependencies") if isinstance(dados, dict) else None
    for grupo in (grupos or {}).values() if isinstance(grupos, dict) else ():
        for nome, info in (grupo.items() if isinstance(grupo, dict) else ()):
            if isinstance(info, dict) and isinstance(info.get("resolved"), str) \
                    and str(info.get("type")).lower() != "project":
                pacotes.append(Pacote(nome, info["resolved"]))
    return pacotes


def packages_config(texto: str) -> list[Pacote]:
    raiz = _xml(texto)
    if raiz is None or raiz.tag != "packages":
        return []
    return [Pacote(p.get("id"), p.get("version"),
                   dev=str(p.get("developmentDependency")).lower() == "true")
            for p in raiz.findall("package")
            if p.get("id") and _VERSAO.match(p.get("version") or "")]


def projeto_net(texto: str, centrais: list[str] = ()) -> tuple[list[Pacote], int]:
    """.csproj, .fsproj e .vbproj. `centrais` são os Directory.Packages.props e
    Directory.Build.props das pastas acima, que podem guardar as versões."""
    raiz = _xml(texto)
    if raiz is None or raiz.tag != "Project":
        return [], 0
    props: dict[str, str] = {}
    versoes: dict[str, str] = {}
    arquivos = [p for p in (_xml(t) for t in centrais) if p is not None] + [raiz]
    for p in arquivos:
        for el in p.findall("PropertyGroup/*"):
            if isinstance(el.tag, str):
                props[el.tag.lower()] = (el.text or "").strip()
        for el in p.iter("PackageVersion"):
            versoes[(el.get("Include") or "").lower()] = el.get("Version") or \
                _campo(el, "Version")

    pacotes, sem_versao = [], 0
    for el in raiz.iter("PackageReference"):
        nome = el.get("Include") or ""
        if not nome:
            continue
        v = (el.get("VersionOverride") or el.get("Version") or _campo(el, "Version")
             or versoes.get(nome.lower(), ""))
        v = re.sub(r"\$\(([^)]+)\)", lambda m: props.get(m[1].lower(), m[0]), v)
        m = re.match(r"^\s*\[?\s*(\d[\w.\-+]*)\s*(?:,[^\])]*)?[\])]?\s*$", v)
        if m:                          # em faixa, o NuGet instala a menor versão aceita
            privado = (el.get("PrivateAssets") or _campo(el, "PrivateAssets")).lower()
            pacotes.append(Pacote(nome, m[1], dev=privado == "all", exato=False))
        else:
            sem_versao += 1
    return pacotes, sem_versao


# ------------------------------------------------------------------------ Dart

def pubspec_lock(texto: str) -> list[Pacote]:
    pacotes, nome, campos = [], "", {}

    def fechar() -> None:
        if nome and campos.get("source") == "hosted" and _VERSAO.match(
                campos.get("version", "")):
            pacotes.append(Pacote(nome, campos["version"],
                                  dev=campos.get("dependency") == "direct dev"))
    dentro = False
    for linha in texto.splitlines():
        if re.match(r"^\S", linha):
            dentro = linha.startswith("packages:")
        elif dentro:
            m = re.match(r"^ {2}([A-Za-z_]\w*):\s*$", linha)
            c = re.match(r"^ {4}(dependency|source|version):\s*\"?([^\"]*?)\"?\s*$", linha)
            if m:
                fechar()
                nome, campos = m[1], {}
            elif c:
                campos[c[1]] = c[2]
    fechar()
    return pacotes
