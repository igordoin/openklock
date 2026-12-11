"""Regras de redação garantidas por código e cálculo do CVSS."""

from backend import cvss
from backend.textutil import limpar, mascarar, sem_travessao, tem_travessao

LONGO, CURTO = chr(0x2014), chr(0x2013)


def test_travessao_no_meio_da_frase_vira_virgula():
    assert sem_travessao(f"a falha {LONGO} grave {LONGO} permite acesso") == \
        "a falha, grave, permite acesso"


def test_intervalo_numerico_vira_hifen():
    assert sem_travessao(f"linhas 10{CURTO}20") == "linhas 10-20"


def test_travessao_no_inicio_da_linha_some():
    assert sem_travessao(f"{LONGO} item um\n{LONGO} item dois") == "item um\nitem dois"


def test_depois_de_pontuacao_nao_sobra_virgula():
    assert sem_travessao(f"rotas. {LONGO} item") == "rotas. item"


def test_limpar_percorre_listas_e_dicionarios():
    sujo = {"a": [f"x {LONGO} y", {"b": f"1{CURTO}2"}], "n": 3}
    limpo = limpar(sujo)
    assert not tem_travessao(str(limpo)) and limpo["n"] == 3


def test_mascarar_nao_revela_o_segredo():
    segredo = "sk-" + "a1b2c3d4e5f6g7h8i9j0"
    m = mascarar(segredo)
    assert segredo not in m and m.startswith("sk-a") and "23 caracteres" in m
    assert mascarar("curto") == "****"


def test_cvss_pontuacoes_conhecidas():
    casos = {
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N": 8.1,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0.0,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N": 7.5,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N": 5.3,
    }
    for vetor, nota in casos.items():
        assert cvss.pontuar(vetor) == nota, vetor


def test_cvss_vetor_invalido_e_formatacao():
    assert cvss.pontuar("qualquer coisa") is None
    assert cvss.normalizar("av:n/ac:l/pr:n/ui:n/s:u/c:h/i:h/a:h") == \
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert cvss.formatar("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").endswith("(9.8)")
    assert cvss.severidade(9.8) == "critical" and cvss.severidade(5.3) == "medium"
