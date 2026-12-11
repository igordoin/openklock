# OpenKlock em CI

Há dois caminhos para revisar código automaticamente a cada pull request:

1. **A linha de comando do OpenKlock**, que roda a auditoria completa (catálogo, segredos,
   dependências e, com chave de IA, a leitura do código) e devolve um código de saída que
   bloqueia o pipeline.
2. **O motor open-code-review sozinho**, pela action oficial dele, que comenta o pull
   request linha a linha.

Os dois podem conviver no mesmo repositório.

## Linha de comando do OpenKlock

```bash
python -m backend.cli review <pasta ou URL> [opções]
```

| Opção | O que faz |
| --- | --- |
| `--base <ref>` | Revisa só o que mudou em relação a uma branch, tag ou commit |
| `--depth rapida\|completa\|profunda` | Quantos arquivos a IA lê (15, 40 ou 120). Padrão: completa |
| `--fail-on <severidade>` | Severidade a partir da qual o comando sai com código 2: `critical`, `high`, `medium`, `low` ou `info`. Padrão: `high` |
| `--confirmed-only` | Só achados confirmados contam para o `--fail-on` |
| `--no-engine` | Não usa o motor open-code-review |
| `--history` | Procura segredos também no histórico do git (origem por URL, com gitleaks) |
| `--owner <nome>` | De quem é o código. Vai para a capa do relatório |
| `--json`, `--sarif`, `--html`, `--md`, `--csv`, `--docx`, `--pdf` | Salvam o resultado no caminho indicado |
| `-v` | Mostra todas as etapas |

Códigos de saída:

| Código | Significado |
| --- | --- |
| 0 | Nenhum achado a partir do limite |
| 2 | Há achados a partir do limite |
| 1 | Erro de execução |

Sem chave de IA, a auditoria roda no modo de busca por padrões. Nesse modo, `confirmado`
quer dizer que a regra tem precisão alta e caracteriza a falha por si só. Os demais achados
saem como indício a revisar. Com `--confirmed-only`, só os confirmados bloqueiam.

### GitHub Actions

O exemplo abaixo audita o que mudou no pull request, bloqueia quando há achado confirmado
de severidade alta ou crítica e publica o resumo na página da execução.

```yaml
name: OpenKlock

on:
  pull_request:
    types: [opened, synchronize]

permissions:
  contents: read

jobs:
  auditoria:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0            # a comparação com a base precisa do histórico

      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Instalar o OpenKlock
        run: |
          git clone --depth 1 https://github.com/igordoin/openklock "$RUNNER_TEMP/openklock"
          pip install -r "$RUNNER_TEMP/openklock/requirements.txt"

      - name: Auditar as mudanças
        working-directory: ${{ runner.temp }}/openklock
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}   # opcional
        run: |
          python -m backend.cli review "$GITHUB_WORKSPACE" \
            --base "origin/${{ github.base_ref }}" \
            --fail-on high --confirmed-only \
            --sarif "$GITHUB_WORKSPACE/openklock.sarif" \
            --md "$GITHUB_WORKSPACE/openklock.md"

      - name: Publicar o resumo
        if: always()
        run: cat openklock.md >> "$GITHUB_STEP_SUMMARY"
```

Observações:

- O OpenKlock é clonado para fora da pasta do projeto, para não entrar na própria
  auditoria.
- A chave de IA é opcional. Sem o segredo configurado, a variável chega vazia e a auditoria
  roda sem IA. Também são aceitas `OPENAI_API_KEY` (com `OPENAI_BASE_URL` para serviços
  compatíveis) e as variáveis `OCR_LLM_URL`, `OCR_LLM_TOKEN` e `OCR_LLM_MODEL`.
- O relatório traz trechos do código. Em repositório público, o resumo da execução é
  visível para todos: avalie se é o caso de publicar só o SARIF.

### Enviar o resultado ao code scanning

O SARIF pode alimentar a aba de segurança do GitHub. É preciso dar a permissão
`security-events: write` ao job e acrescentar o passo:

```yaml
      - name: Enviar ao code scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: openklock.sarif
```

O code scanning é gratuito em repositórios públicos. Em repositórios privados, depende do
plano da organização.

### Outros sistemas de CI

A linha de comando não depende do GitHub. Em qualquer pipeline com Python 3.11 ou superior:

```bash
git clone --depth 1 https://github.com/igordoin/openklock /tmp/openklock
pip install -r /tmp/openklock/requirements.txt
cd /tmp/openklock
python -m backend.cli review "$CI_PROJECT_DIR" --base origin/main --fail-on high \
  --md "$CI_PROJECT_DIR/relatorio.md"
```

### Deixar caminhos fora da auditoria

Um arquivo `.openklockignore` na raiz do projeto auditado lista o que não deve entrar, na
sintaxe do `.gitignore`:

```gitignore
# exemplos vulneráveis de propósito
exemplos/
tests/fixtures/
```

É útil para material de treinamento, dados de teste e código de terceiros copiado para o
repositório. Como a exclusão reduz o que é auditado, ela nunca é silenciosa: o relatório
informa, nas limitações, quantos itens ficaram de fora e quais são.

## Motor open-code-review como action

O motor tem uma action própria, que roda em GitHub Actions, GitLab CI e Gerrit e comenta o
pull request. Exemplo de verificação obrigatória em pull request:

```yaml
name: OpenKlock

on:
  pull_request:
    types: [opened, synchronize]

jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 0 }
      - uses: alibaba/open-code-review@v1
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
          OCR_LLM_URL: ${{ secrets.OCR_LLM_URL }}
          OCR_LLM_TOKEN: ${{ secrets.OCR_LLM_TOKEN }}
          OCR_LLM_MODEL: ${{ secrets.OCR_LLM_MODEL }}
```

Os três segredos apontam para o provedor de IA: o endereço, a chave e o modelo. A
documentação do motor está em https://open-codereview.ai.

Esse caminho traz a revisão geral do motor. As 14 categorias do catálogo, a varredura de
segredos, a análise de dependências e o relatório completo vêm da linha de
comando do OpenKlock, descrita acima.
