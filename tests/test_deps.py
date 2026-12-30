"""Análise de dependências: leitura de lockfiles e consulta à base de vulnerabilidades."""

import asyncio
import json

import httpx

from backend.review import deps, workspace

from .conftest import QUERY_OSV

LOCK_V3 = json.dumps({"lockfileVersion": 3, "packages": {
    "": {"name": "app"},
    "node_modules/lodash": {"version": "4.17.15"},
    "node_modules/@escopo/pacote": {"version": "1.0.0"},
    "node_modules/so-dev": {"version": "2.0.0", "dev": True}}})


def _arquivos(pasta, itens):
    for nome, conteudo in itens.items():
        (pasta / nome).parent.mkdir(parents=True, exist_ok=True)
        (pasta / nome).write_text(conteudo)
    co = workspace.Checkout(root=pasta, label="t", kind="git", source="t")
    return workspace.walk(co)[0]


def test_leitores_de_lockfile():
    npm = {(d.name, d.version, d.dev) for d in deps._npm_lock("package-lock.json", LOCK_V3)}
    assert ("lodash", "4.17.15", False) in npm and ("@escopo/pacote", "1.0.0", False) in npm
    assert ("so-dev", "2.0.0", True) in npm

    yarn = deps._yarn_lock("yarn.lock", (
        '"@babel/core@^7.0.0", "@babel/core@^7.1.0":\n  version "7.22.0"\n\n'
        'lodash@^4.17.0:\n  version "4.17.21"\n\n'
        '"left-pad@npm:^1.3.0":\n  version: 1.3.0\n'))
    assert {(d.name, d.version) for d in yarn} == {
        ("@babel/core", "7.22.0"), ("lodash", "4.17.21"), ("left-pad", "1.3.0")}

    pnpm = deps._pnpm_lock("pnpm-lock.yaml", (
        "packages:\n\n  /@babel/core@7.22.0:\n    resolution: {}\n"
        "  'lodash@4.17.21':\n    resolution: {}\n  /express/4.18.2:\n    dev: false\n"))
    assert {(d.name, d.version) for d in pnpm} == {
        ("@babel/core", "7.22.0"), ("lodash", "4.17.21"), ("express", "4.18.2")}

    req = deps._requirements("requirements.txt", "flask==2.0.1\nrequests>=2.0\n# x\ndjango[argon2]==3.2\n")
    assert {(d.name, d.version) for d in req} == {("flask", "2.0.1"), ("django", "3.2")}

    gem = deps._gemfile_lock("Gemfile.lock", "GEM\n  specs:\n    rails (6.1.0)\n      actionpack (= 6.1.0)\n")
    assert [(d.name, d.version) for d in gem] == [("rails", "6.1.0")]


def test_dev_fica_fora_e_manifesto_sem_lock_usa_a_versao_minima(tmp_path, monkeypatch):
    arquivos = _arquivos(tmp_path, {"package-lock.json": LOCK_V3,
                                    "package.json": '{"dependencies": {"lodash": "^4"}}'})
    lista, stats = deps.collect(arquivos)
    assert {d.name for d in lista} == {"lodash", "@escopo/pacote"}
    assert stats["dev_skipped"] == 1 and stats["declared"] == 0

    monkeypatch.setenv("OPENKLOCK_REVIEW_DEV_DEPS", "1")
    assert "so-dev" in {d.name for d in deps.collect(arquivos)[0]}

    sem_lock = _arquivos(tmp_path / "outro", {
        "package.json": '{"dependencies": {"axios": "^0.21.1", "local": "file:../x"}}'})
    lista, stats = deps.collect(sem_lock)
    assert [(d.name, d.version, d.declared) for d in lista] == [("axios", "0.21.1", True)]


def _osv(request: httpx.Request) -> httpx.Response:
    if request.url.path.endswith("/querybatch"):
        consultas = json.loads(request.content)["queries"]
        return httpx.Response(200, json={"results": [
            {"vulns": [{"id": "GHSA-aaaa-bbbb-cccc"}, {"id": "GHSA-dddd-eeee-ffff"}]}
            if q["package"]["name"] == "lodash" else {} for q in consultas]})
    vid = request.url.path.rsplit("/", 1)[-1]
    base = {"affected": [{"package": {"name": "lodash", "ecosystem": "npm"},
                          "ranges": [{"events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}]}
    if vid == "GHSA-aaaa-bbbb-cccc":
        return httpx.Response(200, json={
            **base, "id": vid, "summary": "Command Injection in lodash",
            "aliases": ["CVE-2021-23337"],
            "severity": [{"type": "CVSS_V3",
                          "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
            "database_specific": {"cwe_ids": ["CWE-94"]}})
    return httpx.Response(200, json={**base, "id": vid, "summary": "Prototype Pollution",
                                     "database_specific": {"severity": "MODERATE"}})


def test_consulta_osv_gera_um_achado_por_pacote(tmp_path, monkeypatch):
    monkeypatch.setattr(deps, "query_osv", QUERY_OSV)
    arquivos = _arquivos(tmp_path, {"package-lock.json": LOCK_V3})
    hits, stats = asyncio.run(deps.analyze(arquivos, transport=httpx.MockTransport(_osv)))
    assert stats["source"] == "OSV" and stats["complete"] and stats["vulnerable"] == 1
    assert len(hits) == 1
    h = hits[0]
    assert h.category == 10 and h.severity == "critical" and h.cve == "CVE-2021-23337"
    assert "lodash 4.17.15" in h.title and "2 vulnerabilidades" in h.title
    assert "4.17.21" in h.fix and h.file == "package-lock.json" and h.line >= 1
    assert h.confirmed


def test_sem_rede_a_etapa_fica_registrada_como_nao_concluida(tmp_path):
    arquivos = _arquivos(tmp_path, {"package-lock.json": LOCK_V3})
    hits, stats = asyncio.run(deps.analyze(arquivos))
    assert hits == [] and stats["complete"] is False


# ------------------------------------------------------- Bun, Java, .NET e Dart

BUN = '''{
  "lockfileVersion": 1,
  // comentário e vírgula sobrando: o Bun grava assim
  "workspaces": {
    "": {"name": "loja", "dependencies": {"express": "4.17.1", "apelido": "npm:minimist@1.2.0"},
         "devDependencies": {"vite": "4.0.0"},},
    "pacotes/api": {"name": "@loja/api", "dependencies": {"debug": "4.3.1"}},
  },
  "packages": {
    "@loja/api": ["@loja/api@workspace:pacotes/api"],
    "apelido": ["minimist@1.2.0", "", {}, "sha512-a//b=="],
    "debug": ["debug@2.6.9", "", {"dependencies": {"ms": "2.0.0"}}, "sha512-x"],
    "@loja/api/debug": ["debug@4.3.1", "", {"dependencies": {"ms": "2.1.2"}}, "sha512-x"],
    "@loja/api/debug/ms": ["ms@2.1.2", "", {}, "sha512-x"],
    "express": ["express@4.17.1", "", {"dependencies": {"debug": "2.6.9"}}, "sha512-x"],
    "ms": ["ms@2.0.0", "", {}, "sha512-x"],
    "vite": ["vite@4.0.0", "", {"dependencies": {"rollup": "3.7.0"}}, "sha512-x"],
    "rollup": ["rollup@3.7.0", "", {}, "sha512-x"],
    "do-git": ["do-git@github:a/b#abc", {}, "a-b-abc"],
  }
}'''


def test_bun_lock_separa_producao_de_desenvolvimento(tmp_path):
    arquivos = _arquivos(tmp_path, {
        "bun.lock": BUN, "package.json": '{"dependencies": {"express": "^4.0.0"}}'})
    lista, stats = deps.collect(arquivos)
    assert {(d.name, d.version, d.ecosystem, d.declared) for d in lista} == {
        (n, v, "npm", False) for n, v in (("express", "4.17.1"), ("minimist", "1.2.0"),
                                          ("debug", "2.6.9"), ("debug", "4.3.1"),
                                          ("ms", "2.0.0"), ("ms", "2.1.2"))}
    assert stats["dev_skipped"] == 2 and stats["files"] == ["bun.lock"]


def test_bun_lockb_binario_avisa_e_nao_conta_como_falta_de_lockfile(tmp_path):
    (tmp_path / "bun.lockb").write_bytes(b"#!/usr/bin/env bun\nbun-lockfile-format-v0\n\x00\x01")
    arquivos = _arquivos(tmp_path, {"package.json": '{"dependencies": {"lodash": "^4.17.15"}}'})
    lista, stats = deps.collect(arquivos)
    assert stats["bun_binary"] and [d.declared for d in lista] == [True]
    from backend.review import patterns, stack
    co = workspace.Checkout(root=tmp_path, label="t", kind="git", source="t")
    regras = {h.rule_id for h in
              patterns.scan_project(arquivos, stack.detect(arquivos), co).hits}
    assert "dep-sem-lockfile" not in regras


POM_PAI = """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <groupId>br.loja</groupId><artifactId>pai</artifactId><version>1.0</version>
  <properties><log4j.version>2.14.1</log4j.version></properties>
  <dependencyManagement><dependencies><dependency>
    <groupId>com.h2database</groupId><artifactId>h2</artifactId><version>1.4.200</version>
  </dependency></dependencies></dependencyManagement>
</project>"""
POM = """<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <parent><groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-parent</artifactId><version>2.5.0</version></parent>
  <artifactId>api</artifactId>
  <dependencies>
    <dependency><groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId><version>${log4j.version}</version></dependency>
    <dependency><groupId>com.h2database</groupId><artifactId>h2</artifactId></dependency>
    <dependency><groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-web</artifactId></dependency>
    <dependency><groupId>junit</groupId><artifactId>junit</artifactId>
      <version>4.12</version><scope>test</scope></dependency>
    <dependency><groupId>x</groupId><artifactId>sem-versao</artifactId></dependency>
  </dependencies>
</project>"""


def test_java_maven_e_gradle(tmp_path):
    lista, stats = deps.collect(_arquivos(tmp_path / "m", {"pom.xml": POM_PAI,
                                                           "api/pom.xml": POM}))
    assert {(d.name, d.version, d.ecosystem) for d in lista} == {
        ("org.apache.logging.log4j:log4j-core", "2.14.1", "Maven"),
        ("com.h2database:h2", "1.4.200", "Maven"),
        ("org.springframework.boot:spring-boot-starter-web", "2.5.0", "Maven")}
    assert stats["dev_skipped"] == 1 and stats["no_version"] == 1 and stats["direct_only"]

    build = ('dependencies {\n  implementation "com.google.guava:guava:29.0-jre"\n'
             '  testImplementation("junit:junit:4.12")\n}\n')
    lista, stats = deps.collect(_arquivos(tmp_path / "g", {"build.gradle": build}))
    assert [(d.name, d.version, d.declared) for d in lista] == [
        ("com.google.guava:guava", "29.0-jre", True)]
    trava = ("# comentário\ncom.google.guava:guava:30.0-jre=compileClasspath,runtimeClasspath\n"
             "junit:junit:4.13=testCompileClasspath\nempty=annotationProcessor\n")
    lista, stats = deps.collect(_arquivos(tmp_path / "t", {"build.gradle": build,
                                                           "gradle.lockfile": trava}))
    assert [(d.name, d.version, d.declared) for d in lista] == [
        ("com.google.guava:guava", "30.0-jre", False)] and not stats["direct_only"]
    catalogo = ('[versions]\nokhttp = "4.9.0"\n[libraries]\n'
                'a = { module = "com.squareup.okhttp3:okhttp", version.ref = "okhttp" }\n'
                'b = "com.google.code.gson:gson:2.8.5"\nc = { module = "x:y" }\n')
    lista, _ = deps.collect(_arquivos(tmp_path / "c", {"gradle/libs.versions.toml": catalogo}))
    assert {(d.name, d.version) for d in lista} == {
        ("com.squareup.okhttp3:okhttp", "4.9.0"), ("com.google.code.gson:gson", "2.8.5")}


def test_dotnet(tmp_path):
    projeto = """<Project Sdk="Microsoft.NET.Sdk"><ItemGroup>
      <PackageReference Include="Newtonsoft.Json" />
      <PackageReference Include="Dapper"><Version>[2.0.4, 3.0)</Version></PackageReference>
      <PackageReference Include="Efe" Version="$(EfeVersion)" />
      <PackageReference Include="Analisador" Version="1.0.0" PrivateAssets="all" />
      <PackageReference Include="Flutuante" Version="1.*" />
    </ItemGroup></Project>"""
    centrais = """<Project><PropertyGroup><EfeVersion>5.0.1</EfeVersion></PropertyGroup>
      <ItemGroup><PackageVersion Include="Newtonsoft.Json" Version="12.0.1" /></ItemGroup>
    </Project>"""
    base = {"src/Api/Api.csproj": projeto, "Directory.Packages.props": centrais}
    lista, stats = deps.collect(_arquivos(tmp_path / "a", base))
    assert {(d.name, d.version, d.ecosystem, d.declared) for d in lista} == {
        ("Newtonsoft.Json", "12.0.1", "NuGet", True), ("Dapper", "2.0.4", "NuGet", True),
        ("Efe", "5.0.1", "NuGet", True)}
    assert stats["dev_skipped"] == 1 and stats["no_version"] == 1

    trava = json.dumps({"version": 1, "dependencies": {"net8.0": {
        "Newtonsoft.Json": {"type": "Direct", "resolved": "12.0.3"},
        "System.Text.Json": {"type": "Transitive", "resolved": "6.0.0"},
        "comum": {"type": "Project"}}}})
    lista, stats = deps.collect(_arquivos(tmp_path / "b", {
        **base, "src/Api/packages.lock.json": trava}))
    assert {(d.name, d.version, d.declared) for d in lista} == {
        ("Newtonsoft.Json", "12.0.3", False), ("System.Text.Json", "6.0.0", False)}

    antigo = ('<?xml version="1.0" encoding="utf-8"?><packages>'
              '<package id="jQuery" version="1.10.2" targetFramework="net45" /></packages>')
    lista, _ = deps.collect(_arquivos(tmp_path / "c", {"packages.config": antigo}))
    assert [(d.name, d.version) for d in lista] == [("jQuery", "1.10.2")]


def test_dart(tmp_path):
    lock = ('packages:\n  http:\n    dependency: "direct main"\n    description:\n'
            '      name: http\n      url: "https://pub.dev"\n    source: hosted\n'
            '    version: "0.13.0"\n  lints:\n    dependency: "direct dev"\n'
            '    source: hosted\n    version: "2.0.0"\n  flutter:\n'
            '    dependency: "direct main"\n    description: flutter\n    source: sdk\n'
            '    version: "0.0.0"\nsdks:\n  dart: ">=3.0.0"\n')
    lista, stats = deps.collect(_arquivos(tmp_path, {"pubspec.lock": lock}))
    assert [(d.name, d.version, d.ecosystem) for d in lista] == [("http", "0.13.0", "Pub")]
    assert stats["dev_skipped"] == 1


def test_arquivo_malformado_ou_com_dtd_nao_interrompe():
    from backend.review import leitores
    dtd = '<!DOCTYPE x [<!ENTITY a "b">]><project><artifactId>&a;</artifactId></project>'
    assert leitores.pom_xml(dtd) == ([], 0) and leitores.pom_xml("<project>") == ([], 0)
    for leitor in (leitores.bun_lock, leitores.nuget_lock, leitores.packages_config,
                   leitores.gradle_lock, leitores.pubspec_lock, leitores.catalogo_gradle):
        for texto in ("", "[]", "{", "null", '{"packages": [], "dependencies": []}'):
            assert leitor(texto) == []


def test_achado_do_maven_aponta_a_linha_do_pacote(tmp_path):
    arquivos = _arquivos(tmp_path, {"pom.xml": POM_PAI, "api/pom.xml": POM})
    dep = next(d for d in deps.collect(arquivos)[0] if "log4j" in d.name)
    aviso = {"id": "GHSA-x", "cve": "CVE-2021-44228", "severity": "critical", "vector": "",
             "score": 10.0, "summary": "RCE", "fixed": ["2.15.0"], "cwe": "CWE-502"}
    h = deps.to_hits({dep: [aviso]}, arquivos)[0]
    assert h.confirmed and h.file == "api/pom.xml"
    assert "log4j-core" in POM.splitlines()[h.line - 1]
