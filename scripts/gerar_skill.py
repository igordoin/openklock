"""Monta as referências da skill do OpenKlock (skills/openklock/referencias).

A skill usa o mesmo catálogo e os mesmos guias da ferramenta. Para não manter duas
cópias à mão, este script gera as referências a partir do código:

  referencias/catalogo.md            as 14 categorias, as verificações e o mapa de severidade
  referencias/guias/<id>.md          os guias por tecnologia (cópia de backend/review/guias)
  referencias/esquema-findings.md    os campos do findings.json

Uso: python scripts/gerar_skill.py   (o teste test_skill confere se está atualizado)
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))
DESTINO = RAIZ / "skills" / "openklock" / "referencias"

ESQUEMA = """# Esquema do findings.json

O findings.json da ferramenta OpenKlock tem estas chaves no primeiro nível:

- `meta`: empresa, tipo_teste, contratante, data_execucao, ambiente, data_elaboracao,
  tipo_relatorio, versao, classificacao_detalhe.
- `sumario_executivo`: texto.
- `escopo`: texto, repositorio, referencia, infraestrutura (stack), tipo_teste, periodo,
  fora_escopo (lista), autorizacao.
- `metodologia`: descricao, fases (lista de {fase, nome, descricao}), ferramentas.
- `superficie`: texto, fingerprinting (lista de {categoria, detalhe}), arquivos.
- `cadeia_ataque`: lista de {passo, descricao}.
- `vulnerabilidades`: lista, cada uma com
  id (VUL-01), nome, severidade (Crítico, Alto, Médio, Baixo ou Informativo),
  status (Em Aberto ou A Confirmar), cvss (vetor e nota), cwe, owasp,
  endpoint (arquivo:linha), autenticacao, escopo, impacto_resumo, descricao,
  prova_conceito (lista de {passo, descricao, codigo, codigo_rotulo, explicacao}),
  impacto_negocio, recomendacoes (lista), remediacao {prioridade, acao, tempo_estimado},
  categoria, confianca (confirmed ou review), fontes, nota_iniciante e validacao.
- `testes_sem_exploracao`: lista de {vetor, testado, motivo}.
- `conclusao`: texto.
- `openklock`: versao, modo, limitacoes, indicios_descartados, mapa, cobertura, guias e
  modelo_ameacas.
"""


def gerar() -> dict[str, str]:
    """Conteúdo de cada arquivo de referência, por caminho relativo."""
    from backend.review import catalog, guias
    arquivos = {
        "catalogo.md": ("# Catálogo do OpenKlock\n\nAs 14 categorias de falha, com o que é "
                        "verificado em cada uma, e o mapa de severidade.\n\n"
                        + catalog.catalog_text().strip() + "\n\n## Mapa de severidade\n\n"
                        + catalog.MAPA_DE_SEVERIDADE.strip() + "\n"),
        "esquema-findings.md": ESQUEMA,
    }
    for origem in sorted(guias.PASTA.glob("*.md")):
        arquivos[f"guias/{origem.name}"] = origem.read_text(encoding="utf-8")
    return arquivos


def main() -> None:
    if DESTINO.exists():
        shutil.rmtree(DESTINO)
    for rel, texto in gerar().items():
        alvo = DESTINO / rel
        alvo.parent.mkdir(parents=True, exist_ok=True)
        alvo.write_text(texto, encoding="utf-8")
    print(f"[=] referências da skill geradas em {DESTINO}")


if __name__ == "__main__":
    main()
