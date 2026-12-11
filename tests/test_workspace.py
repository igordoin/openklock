"""Obtenção do código: validações e proteções de entrada."""

import asyncio
import os
import shutil
import zipfile
from pathlib import Path

import pytest

from backend.review import workspace
from backend.review.workspace import WorkspaceError


@pytest.mark.parametrize("url", [
    "https://github.com/empresa/projeto",
    "https://github.com/empresa/projeto.git",
    "https://gitlab.com/grupo/subgrupo/projeto",
])
def test_urls_validas(url):
    normalizada, host, rotulo = workspace.parse_git_url(url)
    assert normalizada.startswith("https://") and host and rotulo


def test_url_copiada_do_navegador_aponta_para_o_repositorio():
    url, _host, rotulo = workspace.parse_git_url(
        "https://github.com/empresa/projeto/tree/main/src")
    assert url == "https://github.com/empresa/projeto" and rotulo == "empresa/projeto"


@pytest.mark.parametrize("url", [
    "http://github.com/a/b",                       # sem TLS
    "git@github.com:a/b.git",                      # SSH
    "https://usuario:senha@github.com/a/b",        # credencial na URL
    "file:///etc/passwd",
    "https://github.com/a/../b",
    "https://github.com/a/b --upload-pack=x",      # injeção de opção
    "https://-oProxyCommand=x/a/b",
    "https://github.com",
    "",
])
def test_urls_recusadas(url):
    with pytest.raises(WorkspaceError):
        workspace.parse_git_url(url)


@pytest.mark.parametrize("ref", ["-x", "a..b", "x@{1}", "a b", "ref;rm", "a.lock"])
def test_referencias_recusadas(ref):
    with pytest.raises(WorkspaceError):
        workspace.validate_ref(ref)


def test_referencias_validas():
    for ref in ("main", "feature/login", "v1.2.3", "a1b2c3d"):
        assert workspace.validate_ref(ref) == ref


def test_token_nao_vai_para_a_linha_de_comando():
    env = workspace._git_env("github.com", "token-secreto-123")
    valores = [v for k, v in env.items() if k.startswith("GIT_CONFIG_VALUE")]
    chaves = [v for k, v in env.items() if k.startswith("GIT_CONFIG_KEY")]
    assert any("Authorization: Basic" in v for v in valores)
    assert all("github.com" in c for c in chaves)      # a credencial fica presa ao host
    assert "token-secreto-123" not in " ".join(workspace._GIT_BASE)
    assert env["GIT_TERMINAL_PROMPT"] == "0"


def test_host_interno_e_bloqueado(monkeypatch):
    monkeypatch.delenv("OPENKLOCK_ALLOW_PRIVATE", raising=False)
    monkeypatch.delenv("HTTPS_PROXY", raising=False)
    monkeypatch.delenv("https_proxy", raising=False)
    with pytest.raises(WorkspaceError):
        workspace._check_host("localhost")


def _zip(caminho, itens):
    with zipfile.ZipFile(caminho, "w") as z:
        for nome, conteudo in itens.items():
            z.writestr(nome, conteudo)
    return caminho


def test_zip_com_caminho_malicioso_e_recusado(tmp_path):
    for nome in ("../fora.txt", "/etc/cron.d/x", "a/../../fora.txt"):
        z = _zip(tmp_path / "m.zip", {nome: "x", "ok.js": "1"})
        with pytest.raises(WorkspaceError):
            workspace.extract_zip(z, tmp_path / "saida")
    assert not (tmp_path / "fora.txt").exists()


def test_zip_ignora_link_simbolico_dependencias_e_binarios(tmp_path):
    caminho = tmp_path / "p.zip"
    with zipfile.ZipFile(caminho, "w") as z:
        z.writestr("src/app.js", "console.log(1)")
        z.writestr("node_modules/lib/index.js", "x")
        z.writestr("logo.png", "binario")
        link = zipfile.ZipInfo("atalho")
        link.external_attr = 0o120777 << 16
        z.writestr(link, "/etc/passwd")
    info = workspace.extract_zip(caminho, tmp_path / "saida")
    assert info["files"] == 1 and info["skipped"] == 3
    assert (tmp_path / "saida" / "src" / "app.js").exists()
    assert not (tmp_path / "saida" / "atalho").exists()


def test_zip_que_expande_alem_do_limite_e_recusado(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENKLOCK_ZIP_MAX_MB", "1")
    caminho = tmp_path / "bomba.zip"
    with zipfile.ZipFile(caminho, "w", zipfile.ZIP_DEFLATED) as z:
        for i in range(4):
            z.writestr(f"a{i}.js", "0" * 600_000)
    with pytest.raises(WorkspaceError):
        workspace.extract_zip(caminho, tmp_path / "saida")


def test_arquivo_que_nao_e_zip(tmp_path):
    falso = tmp_path / "x.zip"
    falso.write_text("não é zip")
    with pytest.raises(WorkspaceError):
        workspace.extract_zip(falso, tmp_path / "saida")


def test_pasta_local_nao_sai_da_area_de_trabalho(tmp_path):
    base = workspace.workspace_root()
    (base / "projeto").mkdir()
    assert workspace.resolve_local("projeto") == base / "projeto"
    for fuga in ("../", "../../etc", "/etc", "projeto/../../"):
        with pytest.raises(WorkspaceError):
            caminho = workspace.resolve_local(fuga)
            assert caminho == base or base in caminho.parents   # nunca fora da base
            raise WorkspaceError("dentro da base")


def test_inventario_pula_dependencias_binarios_e_links(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.ts").write_text("export const a = 1;")
    (tmp_path / "node_modules" / "x").mkdir(parents=True)
    (tmp_path / "node_modules" / "x" / "i.js").write_text("x")
    (tmp_path / "foto.png").write_bytes(b"\x89PNG")
    os.symlink("/etc/passwd", tmp_path / "atalho")
    co = workspace.Checkout(root=tmp_path, label="t", kind="git", source="t")
    arquivos, stats = workspace.walk(co)
    assert [f.path for f in arquivos] == ["src/a.ts"]
    assert stats["binary"] == 1


def test_gitignore_tira_o_env_local_da_auditoria(tmp_path):
    (tmp_path / ".gitignore").write_text(".env\nbuild/\n*.log\n!importante.log\n")
    (tmp_path / ".env").write_text("SEGREDO=abc")
    (tmp_path / "app.js").write_text("1")
    (tmp_path / "x.log").write_text("1")
    (tmp_path / "importante.log").write_text("1")
    co = workspace.Checkout(root=tmp_path, label="t", kind="local", source="t",
                            versioned=False)
    nomes = {f.path for f in workspace.walk(co)[0]}
    assert ".env" not in nomes and "x.log" not in nomes
    assert {"app.js", "importante.log", ".gitignore"} <= nomes


def test_pasta_fora_da_area_e_limpeza_segura(tmp_path):
    with pytest.raises(WorkspaceError):
        asyncio.run(workspace.open_local("../../etc"))
    # cleanup nunca apaga pasta que não é temporária
    pasta = tmp_path / "meu-projeto"
    pasta.mkdir()
    workspace.cleanup(workspace.Checkout(root=pasta, label="t", kind="local", source="t",
                                         temporary=False))
    assert pasta.exists()
    # e mesmo marcada como temporária, só apaga dentro da área de execuções
    workspace.cleanup(workspace.Checkout(root=pasta, label="t", kind="upload", source="t",
                                         temporary=True))
    assert pasta.exists()


def test_envio_registrado_e_apagado_ao_final(tmp_path):
    uid, caminho = workspace.new_upload_path()
    _zip(caminho, {"projeto-main/src/a.js": "eval(req.body.x)", "projeto-main/README.md": "x"})
    meta = workspace.register_upload(uid, "projeto main.zip", caminho)
    assert meta["files"] == 2 and not caminho.exists()
    co = workspace.open_upload(uid)
    assert co.root.name == "projeto-main" and co.temporary
    workspace.cleanup(co)
    assert not (workspace.uploads_dir() / uid).exists()
    with pytest.raises(WorkspaceError):
        workspace.open_upload(uid)


def test_openklockignore_tira_caminhos_e_conta_o_que_saiu(tmp_path):
    (tmp_path / ".openklockignore").write_text(
        "# exemplos vulneráveis de propósito\nexemplos/\ntestes/fixtures/**\n*.snap\n")
    for caminho in ("src/app.ts", "exemplos/loja/rota.ts", "exemplos/loja/.env",
                    "testes/fixtures/a.ts", "testes/unidade.ts", "tela.snap"):
        arq = tmp_path / caminho
        arq.parent.mkdir(parents=True, exist_ok=True)
        arq.write_text("x")
    co = workspace.Checkout(root=tmp_path, label="t", kind="git", source="t")
    arquivos, stats = workspace.walk(co)
    assert {f.path for f in arquivos} == {".openklockignore", "src/app.ts",
                                          "testes/unidade.ts"}
    assert stats["excluded_count"] == 3
    # "pasta/" tira a pasta inteira de uma vez; "pasta/**" tira arquivo por arquivo.
    assert sorted(stats["excluded"]) == ["exemplos/", "tela.snap", "testes/fixtures/a.ts"]
    regras = stats["exclude_rules"]
    assert regras.covers("exemplos/loja/rota.ts") and regras.covers("tela.snap")
    assert not regras.covers("src/app.ts")


def test_arquivo_de_regras_por_link_simbolico_e_ignorado(tmp_path):
    fora = tmp_path / "fora.txt"
    fora.write_text("src/\n")
    projeto = tmp_path / "projeto"
    (projeto / "src").mkdir(parents=True)
    (projeto / "src" / "a.ts").write_text("x")
    os.symlink(fora, projeto / ".openklockignore")
    co = workspace.Checkout(root=projeto, label="t", kind="git", source="t")
    arquivos, stats = workspace.walk(co)
    assert [f.path for f in arquivos] == ["src/a.ts"] and stats["excluded_count"] == 0


@pytest.mark.parametrize("padrao,caminho,esperado", [
    ("*.log", "x.log", True), ("*.log", "x.log.txt", False),
    ("build", "build/saida/app.js", True), ("build", "rebuild", False),
    ("**/tmp", "a/b/tmp", True), ("**/tmp", "tmp", True), ("**/tmp", "xtmp", False),
    ("src/**/teste_*.py", "src/a/b/teste_x.py", True),
    ("src/**/teste_*.py", "src/teste_x.py", True),
    ("src/**/teste_*.py", "lib/teste_x.py", False),
    ("a*b*c", "aXbYc", True), ("a*b*c", "aXb/Yc", False), ("a?c", "abc", True),
    ("a?c", "a/c", False), ("docs/**", "docs/a/b.md", True), ("*a*a*b", "aaab", True),
])
def test_padroes_de_ignore(padrao, caminho, esperado):
    from backend.review.workspace import _Glob, _glob_to_regex
    assert _Glob(padrao).match(caminho) is esperado
    # as duas formas de comparar (expressão regular e autômato) dão a mesma resposta
    automato = _Glob(padrao)
    automato.rx = None
    assert automato.match(caminho) is esperado
    assert (_glob_to_regex(padrao).match(caminho) is not None) is esperado


def test_padrao_feito_para_travar_nao_trava():
    """O .gitignore vem do repositório auditado. Um padrão cheio de curingas contra um
    nome longo não pode consumir tempo explosivo."""
    import time
    regras = workspace.IgnoreRules("*a" * 30 + "*b\n" + "**/" * 12 + "**x" * 12 + "y\n")
    inicio = time.monotonic()
    for nome in ("a" * 250, "a/" * 300 + "x" * 200):
        assert regras.match(nome, False) is False
    assert time.monotonic() - inicio < 2
    # limites de tamanho: regra enorme é descartada e a quantidade de regras tem teto
    muitas = workspace.IgnoreRules("\n".join(f"pasta{i}/" for i in range(5000))
                                   + "\n" + "x" * 5000)
    assert len(muitas.rules) == workspace.MAX_IGNORE_RULES


@pytest.mark.skipif(shutil.which("git") is None, reason="exige git")
def test_pasta_com_git_inclui_arquivo_novo_e_respeita_o_gitignore(tmp_path):
    """Arquivo que ainda não entrou em commit também é auditado. O que o .gitignore cobre,
    não."""
    import asyncio
    import subprocess
    projeto = Path(os.environ["OPENKLOCK_WORKSPACE"]) / "app"
    (projeto / "src").mkdir(parents=True)
    (projeto / ".gitignore").write_text(".env\n")
    (projeto / "src" / "antigo.ts").write_text("export const a = 1;\n")
    git = ["git", "-c", "user.email=t@example.com", "-c", "user.name=Teste",
           "-c", "commit.gpgsign=false"]
    subprocess.run(git + ["init", "-q", "-b", "main", "."], cwd=projeto, check=True)
    subprocess.run(git + ["add", "-A"], cwd=projeto, check=True)
    subprocess.run(git + ["commit", "-q", "-m", "inicio"], cwd=projeto, check=True)
    (projeto / "src" / "novo.ts").write_text("export const b = 2;\n")        # sem commit
    (projeto / ".env").write_text("API_KEY=valor-local\n")                    # ignorado
    (projeto / ".env.producao").write_text("STRIPE_SECRET_KEY=sk_live_" + "a1B2" * 8 + "\n")
    co = asyncio.run(workspace.open_local("app"))
    nomes = {f.path for f in workspace.walk(co)[0]}
    assert {"src/antigo.ts", "src/novo.ts", ".env.producao"} <= nomes
    assert ".env" not in nomes
    assert co.committed == {".gitignore", "src/antigo.ts"}
