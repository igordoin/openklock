"""Gravação de uma auditoria real em página estática: uma página só, sem servidor e sem
requisição externa."""

import importlib.util
import json
import re
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent


def _modulo():
    spec = importlib.util.spec_from_file_location("gravar_auditoria",
                                                  RAIZ / "scripts" / "gravar_auditoria.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_dados_embutidos_nao_conseguem_fechar_o_script():
    mod = _modulo()
    hostil = {"titulo": "</script><script>alert(1)</script>", "comentario": "<!-- x -->",
              "linha": "a" + chr(0x2028) + "b" + chr(0x2029) + "c"}
    texto = mod.json_para_script(hostil)
    assert "<" not in texto and chr(0x2028) not in texto and chr(0x2029) not in texto
    # continua sendo JSON válido e volta ao valor original
    assert json.loads(texto) == hostil


def test_grava_auditoria_real_da_pasta_indicada(monkeypatch, projeto_versionado):
    # gravar() ajusta o ambiente do processo; o monkeypatch devolve tudo ao final
    for nome in ("OPENKLOCK_AI_PROVIDER", "OPENKLOCK_RUNS", "OPENKLOCK_WORKSPACE"):
        monkeypatch.setenv(nome, "")
    for nome in ("OPENKLOCK_DB", "OPENKLOCK_AUTH_TOKEN"):
        monkeypatch.delenv(nome, raising=False)
    mod = _modulo()
    dados = mod.gravar(projeto_versionado, "Responsável")
    dados.pop("pasta_pai")
    pagina = mod.montar(dados)

    # uma execução só, a auditoria da pasta indicada, com os eventos como aconteceram
    assert list(dados["execucoes"]) == [dados["gravacao"]]
    ex = dados["execucoes"][dados["gravacao"]]
    assert ex["scan"]["mode"] == "review" and ex["scan"]["findings"]
    assert ex["eventos"][0]["type"] == "meta" and ex["eventos"][-1]["type"] == "done"
    assert ex["resumo"]["id"] == ex["scan"]["id"] and "demo" not in ex["scan"]
    assert dados["saude"]["review"]["workspace"] == ""

    # nada é buscado fora da página
    assert 'href="/static/' not in pagina and 'src="/static/' not in pagina
    assert not re.search(r'<(?:script|link|img)[^>]+(?:src|href)=["\']https?://', pagina)
    assert "url(fonts/" not in pagina and "url(data:font/woff2;base64," in pagina
    assert "Content-Security-Policy" in pagina and "default-src 'none'" in pagina
    assert pagina.count("</script>") == 2 and "window.OPENKLOCK_ESTATICO" in pagina
    # caminhos desta máquina não vão para a página
    assert str(RAIZ) not in pagina


def test_sem_pasta_mostra_o_uso(capsys):
    assert _modulo().main([]) == 1
    assert "gravar_auditoria.py PASTA" in capsys.readouterr().out
