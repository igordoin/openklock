"""A skill publicada no repositório acompanha o catálogo e os guias da ferramenta."""

import re
import sys
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ / "scripts"))

import gerar_skill  # noqa: E402

SKILL = RAIZ / "skills" / "openklock"


def test_skill_tem_cabecalho_valido():
    texto = (SKILL / "SKILL.md").read_text(encoding="utf-8")
    cab = re.match(r"^---\nname: (.+)\ndescription: (.+)\n---\n", texto)
    assert cab and cab.group(1) == "openklock" and len(cab.group(2)) <= 1024
    for fase in ("Fase 1", "Fase 2", "Fase 3", "Fase 4", "Fase 5"):
        assert fase in texto


def test_referencias_da_skill_estao_atualizadas():
    """Se falhar, rode: python scripts/gerar_skill.py"""
    for rel, esperado in gerar_skill.gerar().items():
        arq = SKILL / "referencias" / rel
        assert arq.exists() and arq.read_text(encoding="utf-8") == esperado, rel


def test_skill_sem_travessao():
    for arq in SKILL.rglob("*.md"):
        texto = arq.read_text(encoding="utf-8")
        assert "\u2014" not in texto and "\u2013" not in texto, arq
