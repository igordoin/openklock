"""Leitura do arquivo .env para quem roda sem Docker."""

import os

from backend import envfile


def test_carrega_sem_sobrescrever_o_ambiente(tmp_path, monkeypatch):
    arq = tmp_path / ".env"
    arq.write_text(
        "# comentário\n"
        "\n"
        "OK_NOVA=valor\n"
        "export OK_EXPORT = \"com aspas\"\n"
        "OK_SIMPLES='aspas simples'\n"
        "OK_VAZIA=\n"
        "OK_EXISTENTE=do-arquivo\n"
        "1INVALIDA=x\n"
        "COM ESPACO=x\n"
        "linha sem sinal de igual\n"
        "OK_URL=https://exemplo.com.br/v1?a=b\n", encoding="utf-8")
    for nome in ("OK_NOVA", "OK_EXPORT", "OK_SIMPLES", "OK_VAZIA", "OK_URL"):
        monkeypatch.delenv(nome, raising=False)
    monkeypatch.setenv("OK_EXISTENTE", "do-ambiente")

    carregadas = envfile.load(arq)
    try:
        assert carregadas == ["OK_NOVA", "OK_EXPORT", "OK_SIMPLES", "OK_URL"]
        assert os.environ["OK_NOVA"] == "valor"
        assert os.environ["OK_EXPORT"] == "com aspas"
        assert os.environ["OK_SIMPLES"] == "aspas simples"
        assert os.environ["OK_URL"] == "https://exemplo.com.br/v1?a=b"
        assert os.environ["OK_EXISTENTE"] == "do-ambiente"      # o ambiente tem prioridade
        assert "OK_VAZIA" not in os.environ                      # vazio não muda o padrão
    finally:
        for nome in carregadas:
            os.environ.pop(nome, None)


def test_arquivo_ausente_nao_e_erro(tmp_path):
    assert envfile.load(tmp_path / "nao-existe.env") == []


def test_exemplo_copiado_sem_preencher_so_define_padroes(tmp_path, monkeypatch):
    """O .env.example copiado como está não pode ligar nada sensível."""
    from pathlib import Path
    exemplo = Path(__file__).resolve().parents[1] / ".env.example"
    pares = {}
    for linha in exemplo.read_text(encoding="utf-8").splitlines():
        if linha and not linha.startswith("#") and "=" in linha:
            chave, valor = linha.split("=", 1)
            pares[chave.strip()] = valor.strip()
    assert pares, "o exemplo precisa listar as variáveis"
    for chave in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "OPENKLOCK_AUTH_TOKEN",
                  "OPENKLOCK_GIT_TOKEN"):
        assert pares.get(chave) == "", f"{chave} deve vir vazia no exemplo"
    for chave in ("OPENKLOCK_ALLOW_PRIVATE",):
        assert pares.get(chave) == "0", f"{chave} deve vir desligada no exemplo"
    assert pares.get("OPENKLOCK_AI_PROVIDER") == "auto"


def test_sem_docker_o_historico_e_gravado_por_padrao(monkeypatch):
    import backend.__main__ as inicio
    monkeypatch.setattr(envfile, "load", lambda caminho=None: [])
    monkeypatch.delenv("OPENKLOCK_DB", raising=False)
    monkeypatch.setenv("PORT", "8123")
    assert inicio.preparar() == 8123
    assert os.environ["OPENKLOCK_DB"].endswith("openklock.sqlite")
    monkeypatch.setenv("PORT", "não é número")
    assert inicio.preparar() == 8000
    # Quem já definiu o banco mantém a própria escolha.
    monkeypatch.setenv("OPENKLOCK_DB", "/tmp/outro.sqlite")
    inicio.preparar()
    assert os.environ["OPENKLOCK_DB"] == "/tmp/outro.sqlite"
