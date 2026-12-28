# Contribuir com o OpenKlock

Contribuições são aceitas por pull request. O caminho mais curto: abrir uma issue
descrevendo a mudança, criar uma branch, fazer a alteração com teste e abrir o pull request
para `main`.

## Licença das contribuições

O OpenKlock é distribuído sob a licença PolyForm Shield 1.0.0 (arquivo `LICENSE`). Ao
enviar um pull request, você declara que a contribuição é sua e concorda que ela seja
distribuída nos termos dessa licença. Você também autoriza Igor Doin, autor do projeto, a
usar a contribuição e a licenciá-la em outros termos, inclusive comerciais. Essa
autorização mantém o projeto com uma licença única e evita que cada trecho tenha regras
diferentes.

## Ambiente

Com Python 3.11 ou superior:

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
python -m backend            # sobe em http://localhost:8000
pytest                       # roda os testes
```

Os testes não usam rede nem chave de IA. Os provedores são simulados e o projeto
`tests/fixtures/app-vulneravel`, vulnerável de propósito, serve de alvo. Ele existe só para
os testes e não faz parte do produto. Para ver a tela com ele, copie a pasta para
`workspace/` e audite pela opção **Pasta deste computador**.

## Onde fica cada coisa

| Caminho | Conteúdo |
| --- | --- |
| `backend/review/catalog.py` | Catálogo: as 14 categorias e as regras de busca |
| `backend/review/patterns.py` | Busca por padrões e verificações de projeto |
| `backend/review/llm_review.py` | Leitura do código pela IA |
| `backend/review/triage.py` | Consolidação dos achados |
| `backend/review/workspace.py` | Clone, pasta local, arquivo .zip e inventário de arquivos |
| `backend/report.py`, `backend/report_html.py`, `backend/findings_json.py` | Relatório |
| `backend/plano.py` | Plano de correção |
| `backend/main.py` | API e proteções de acesso |
| `frontend/` | Interface |
| `tests/` | Testes |

## Acrescentar uma verificação ao catálogo

1. Inclua a regra na categoria certa, em `backend/review/catalog.py`: identificador, título,
   expressão regular, severidade, vetor CVSS, CWE, descrição e recomendação.
2. Marque `confirmed=True` só se o padrão caracterizar a falha por si só. Na dúvida, deixe
   como indício: com IA ele é confirmado pela leitura, e sem IA aparece como "a revisar".
3. Acrescente ao `tests/fixtures/app-vulneravel` um trecho que a regra deve encontrar e confira com
   `pytest tests/test_catalogo.py tests/test_auditoria.py`.
4. Escreva a descrição e a recomendação no padrão editorial descrito abaixo.

## Padrões do projeto

- **Achados** seguem o modelo `Finding` (`backend/models.py`), com descrição, impacto,
  recomendação e explicação para quem está começando.
- **Texto para o relatório:** português formal e impessoal, sem analogias, sem alarmismo e
  sem travessão. Um teste varre o repositório atrás de travessões.
- **Interface:** HTML, CSS e JavaScript sem dependências. A tela é montada por DOM, sem
  interpretar HTML vindo dos dados, e não carrega nenhum recurso externo. Os testes
  conferem as duas coisas.
- **Entrada não confiável:** repositórios, arquivos .zip e respostas de modelos são
  tratados como dados. Antes de mexer em clone, extração, leitura de arquivos
  ou chamadas de ferramenta externa, leia o [SECURITY.md](SECURITY.md).
- **Segredos:** nenhuma chave vai para log, para o relatório ou para o disco.

## Antes de abrir o pull request

- `pytest` passa.
- `node --check frontend/app.js` passa, se a interface foi alterada.
- A documentação acompanha a mudança.
- O `CHANGELOG.md` registra o que mudou, se a mudança aparece para quem usa.

Para relatar uma falha de segurança no próprio OpenKlock, não abra issue pública: siga o
[SECURITY.md](SECURITY.md).
