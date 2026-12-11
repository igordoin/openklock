"""Guardas de redação e de marca para tudo que vai ao repositório.

O padrão editorial do projeto não usa travessão (nem o longo nem o curto). Como é um
caractere que aparece sem ninguém perceber, o teste varre os arquivos versionados.
"""

import subprocess
from pathlib import Path

import pytest

RAIZ = Path(__file__).resolve().parent.parent
TRAVESSOES = (chr(0x2014), chr(0x2013))
BINARIOS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".woff2", ".ico", ".pdf", ".docx",
            ".zip", ".db"}
# Formas escritas com concatenação para o próprio teste não se acusar.
PROIBIDAS = ["Acad" + "emy", "Synth" + "ropic", "imd-" + "collab", "Scan" + "View",
             "crav" + "ada", "crav" + "ar "]


def _arquivos():
    try:
        saida = subprocess.run(["git", "ls-files", "-co", "--exclude-standard"], cwd=RAIZ,
                               capture_output=True, text=True, check=True).stdout
        nomes = [n for n in saida.splitlines() if n]
    except (OSError, subprocess.CalledProcessError):
        nomes = [str(p.relative_to(RAIZ)) for p in RAIZ.rglob("*") if p.is_file()
                 and ".git/" not in str(p) and "__pycache__" not in str(p)]
    return [RAIZ / n for n in nomes
            if Path(n).suffix.lower() not in BINARIOS and (RAIZ / n).is_file()]


def _texto(caminho: Path) -> str:
    try:
        return caminho.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError):
        return ""


def test_ha_arquivos_para_conferir():
    assert len(_arquivos()) > 60


def test_nenhum_travessao_nos_arquivos_do_projeto():
    achados = []
    for arq in _arquivos():
        for n, linha in enumerate(_texto(arq).splitlines(), 1):
            if any(t in linha for t in TRAVESSOES):
                achados.append(f"{arq.relative_to(RAIZ)}:{n}: {linha.strip()[:80]}")
    assert not achados, "travessão encontrado:\n" + "\n".join(achados[:40])


def test_nomes_antigos_e_termos_fora_da_marca_nao_aparecem():
    achados = []
    for arq in _arquivos():
        texto = _texto(arq)
        for termo in PROIBIDAS:
            if termo.lower() in texto.lower():
                achados.append(f"{arq.relative_to(RAIZ)}: {termo}")
    assert not achados, "\n".join(achados)


def test_interface_sem_requisicao_externa_e_sem_script_inline():
    html = (RAIZ / "frontend" / "index.html").read_text(encoding="utf-8")
    css = (RAIZ / "frontend" / "app.css").read_text(encoding="utf-8")
    js = (RAIZ / "frontend" / "app.js").read_text(encoding="utf-8")
    for texto in (html, css):
        assert "https://" not in texto and "http://" not in texto and "//fonts." not in texto
    assert "<script>" not in html and " onclick=" not in html and "style=" not in html
    # a interface monta a tela por DOM: nada de HTML montado com dados
    for proibido in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write",
                     "eval(", "new Function"):
        assert proibido not in js, proibido


def test_arquivos_de_fonte_tem_licenca():
    fontes = RAIZ / "frontend" / "fonts"
    assert (fontes / "OFL.txt").exists() and (fontes / "OFL-JetBrainsMono.txt").exists()
    assert len(list(fontes.glob("*.woff2"))) == 6


@pytest.mark.parametrize("arquivo", ["README.md", "SECURITY.md", "CONTRIBUTING.md",
                                     "CHANGELOG.md", "docs/metodologia.md", "docs/ci.md",
                                     "Dockerfile", "docker-compose.yml", ".env.example"])
def test_arquivos_esperados_existem(arquivo):
    assert (RAIZ / arquivo).is_file(), arquivo
