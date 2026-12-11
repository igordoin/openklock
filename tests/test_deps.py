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
