# Metodologia OpenKlock

A metodologia OpenKlock é uma abordagem de revisão de código com foco em segurança, criada
por Igor Doin. Ela transforma um repositório, ou a diferença entre duas versões dele, em
um conjunto de achados de segurança priorizados e, ao final, em um relatório no formato de
um relatório profissional de teste de intrusão.

A ferramenta OpenKlock implementa essa metodologia de forma que qualquer pessoa possa
rodá-la. Este documento descreve a metodologia inteira e indica, em cada parte, onde ela está
no código.

## As três camadas

| Camada | O que faz | Onde está no OpenKlock |
| --- | --- | --- |
| 1. Motor automatizado | Revisão de diff e scan de repositório pelo open-code-review (binário `ocr`), com comentários no nível de linha | `backend/review/ocr_engine.py` |
| 2. Verificações de segurança web | Catálogo de 14 categorias, percorrido lendo o código e calibrado para o que mais aparece em aplicações criadas com assistentes de IA | `backend/review/catalog.py`, `patterns.py`, `llm_review.py` |
| 3. Relatório | Os achados viram um `findings.json`, de onde sai o relatório em HTML, PDF e DOCX | `backend/findings_json.py`, `backend/report.py` |

A segunda camada é o diferencial. Aplicações geradas por IA costumam repetir o mesmo
conjunto de falhas: controle de acesso no lugar errado, segredo no código que chega ao
navegador e configuração de BaaS aberta.

## Uso ético e legal

A metodologia revisa código do próprio usuário, ou de clientes que autorizaram a avaliação,
para encontrar e corrigir falhas. Ela não ataca sistemas de terceiros. Em toda execução
registra-se de quem é o código e qual é a autorização.

No OpenKlock, a auditoria só começa depois dessa declaração, e o registro vai para a seção
de escopo do relatório.

## Fluxo de trabalho

### Fase 0. Escopo e autorização

Confirma-se de quem é o código, se há autorização e qual é o alvo: o diff de um pull
request, um commit, uma branch ou o repositório inteiro.

Em seguida identifica-se a stack, pela leitura de `package.json`, `requirements.txt` e dos
arquivos de configuração, para saber quais categorias do catálogo se aplicam. Em aplicações
criadas com assistentes de IA, identificam-se também a plataforma de desenvolvimento
(Lovable, v0, Bolt, Cursor, Replit) e o BaaS (Supabase, Firebase).

No OpenKlock: `backend/review/workspace.py` obtém o código (clone, pasta, arquivo .zip) e
`backend/review/stack.py` identifica linguagens, frameworks, BaaS, plataforma, recursos de
IA, autenticação, dados, pagamentos e deploy.

#### Mapa do projeto e guias da stack

Antes de procurar falhas, monta-se o mapa do projeto, só pela leitura dos arquivos:

- **pontos de entrada**: rotas (Express, Fastify, Next.js, SvelteKit, Flask, FastAPI,
  Django, Laravel, Rails, Spring, Go, ASP.NET), ações de servidor, funções de borda do
  Supabase, funções do Firebase e scripts PHP que leem dados da requisição; para cada um,
  um indício de proteção (login citado na rota, pública por natureza ou nenhum sinal);
- **componentes sensíveis**: banco, login e sessão, arquivos, chamadas externas,
  pagamentos, IA, e-mail e área administrativa;
- **fronteiras de confiança**: navegador para servidor, navegador direto para o BaaS,
  servidor para banco, servidor para terceiros, webhooks e usuário para modelo de IA.

O mapa orienta a IA, dá a cobertura do relatório e alimenta o modelo de ameaças. Com a
stack identificada, escolhem-se os guias de revisão por tecnologia, que entram no contexto
da IA junto com o catálogo.

No OpenKlock: `backend/review/mapa.py` e `backend/review/guias.py`, com os guias em
`backend/review/guias/`.

### Fase 1. Revisão automatizada

O motor revisa o diff ou o repositório e devolve comentários por linha. Os comandos, para
quem usa o motor diretamente:

```bash
# diff de um pull request ou entre branches
ocr review --from main --to feature-branch --format json --output ocr_review.json

# scan do repositório inteiro
ocr scan --format json --output ocr_scan.json

# um caminho específico
ocr scan --path src --format json --output ocr_scan.json
```

O motor traz regras próprias (referência nula, concorrência, XSS, SQL injection). O JSON de
saída alimenta a triagem da Fase 4.

No OpenKlock, o motor é opcional e roda quando está instalado e há IA conectada. Ele nunca
recebe o código original: recebe uma cópia temporária, só com os arquivos que valem
revisão e com os segredos já censurados. A chave de IA vai em uma configuração temporária,
apagada ao final, a telemetria do motor é desligada e o gasto de tokens tem teto. Da saída,
entram na triagem os comentários de segurança e os defeitos de severidade alta.

### Fase 2. Verificações de segurança web

É a camada que percorre o catálogo, categoria por categoria. Para cada categoria aplicável:
buscar os padrões, abrir os trechos suspeitos, confirmar o impacto e registrar o achado com
arquivo e linha. O que não foi confirmado no código não é reportado como vulnerabilidade.

No OpenKlock isso acontece em dois passos:

1. **Busca por padrões.** São 75 verificações distribuídas nas 14 categorias. Parte delas
   tem precisão alta e caracteriza a falha por si só (uma política `using (true)`, por
   exemplo). As demais geram indícios.
2. **Leitura pela IA.** Com IA conectada, os arquivos mais relevantes são lidos um a um.
   Cada indício é confirmado ou descartado, e falhas que nenhum padrão apontou podem ser
   registradas. Nas profundidades completa e profunda há ainda uma passagem sobre o projeto
   como um todo, para as falhas que só aparecem na relação entre arquivos, e para montar a
   cadeia de ataque.

Sem IA, os indícios permanecem no relatório marcados como "a revisar". Com IA, os que foram
lidos e não confirmados saem da lista de vulnerabilidades e ficam registrados, com o motivo
do descarte, na interface e no findings.json. As categorias em que nada foi confirmado
aparecem na seção de testes sem exploração confirmada.

A linha informada pela IA é conferida contra o arquivo real, e o trecho de evidência é
sempre extraído do arquivo, nunca do texto devolvido pelo modelo.

### Fase 3. Segredos, dependências, análise semântica e infraestrutura

Para segredos, prefere-se uma ferramenta dedicada. Para dependências, cruzam-se as versões
com bases públicas de vulnerabilidades. Os comandos de referência:

```bash
# segredos
gitleaks detect --source . --report-format json --report-path gitleaks.json 2>/dev/null \
  || trufflehog filesystem . --json > trufflehog.json 2>/dev/null

# dependências com vulnerabilidade publicada
npm audit --json > npm_audit.json 2>/dev/null
osv-scanner --format json --output osv.json . 2>/dev/null
```

Quando nenhuma ferramenta está disponível, varrem-se os padrões de segredo da categoria 1
e conferem-se as versões nos lockfiles.

No OpenKlock: `backend/review/secrets.py` usa o gitleaks ou o trufflehog quando instalados
e a busca interna como reserva. `backend/review/deps.py` lê os lockfiles de npm, yarn,
pnpm, Bun, pip, poetry, uv, Pipenv, Cargo, Composer, Bundler, Go, Maven, Gradle, NuGet e Dart,
consulta a base OSV e usa o `npm audit` como reserva. Em Java e .NET sem arquivo de versões
travadas, só as bibliotecas declaradas pelo projeto são avaliadas, e o relatório registra isso. Com a opção de histórico, os segredos são procurados também nos
commits antigos.

A consulta às dependências é feita no momento de cada auditoria, direto na base OSV, que
reúne os avisos do GitHub Security Advisories, do PyPI, do Go, do RustSec e de outras
fontes, com atualização contínua. Os CVE encontrados são cruzados com a lista de
vulnerabilidades exploradas ativamente da CISA (KEV) e com a probabilidade de exploração do
EPSS, também consultadas a cada execução.

A mesma fase roda duas ferramentas abertas de análise estática, quando instaladas (a imagem
Docker traz as duas):

- **Opengrep** (LGPL 2.1), com o pacote de regras próprio do OpenKlock em
  `backend/review/regras/`: 44 regras para Python, JavaScript, TypeScript, PHP, Java, Go,
  C# e Ruby (SQL montado por concatenação, comando de sistema com dado variável,
  desserialização insegura, eval, SSTI, JWT sem verificação, TLS desligado, cookies sem
  proteção, CORS curinga, hash fraco de senha). O Semgrep Community Edition serve de
  reserva com as mesmas regras.
- **Trivy** (Apache 2.0), com as verificações embutidas, para Dockerfile, Terraform,
  Kubernetes, Helm e CloudFormation.

No OpenKlock: `backend/review/analisadores.py`. Quando a busca por padrões já apontou a
mesma falha no mesmo ponto, o achado não é duplicado: ele ganha a segunda fonte.

### Fase 4. Triagem e montagem do findings.json

Consolidam-se os achados das fases 1 a 3, removem-se as duplicatas e atribuem-se
severidade, CVSS, CWE e OWASP. O resultado é o `findings.json`.

No OpenKlock: `backend/review/triage.py` e `backend/normalizer.py`. Ocorrências da mesma
falha são reunidas em um achado, com os demais pontos listados na evidência. Um achado
apontado pelo motor e pela busca por padrões na mesma linha vira um só.

#### Conferência automática, sem IA

Cada achado é conferido contra o código real: o arquivo existe, a linha existe e tem
código, o trecho exibido é igual ao do arquivo e, em dependências, o pacote aparece no
manifesto. O que não passa sai da lista e fica registrado; trecho que não confere volta a
ser indício. No OpenKlock: `backend/review/conferencia.py`.

#### Segunda leitura que contesta cada achado

Quem confere um achado não é quem o encontrou. Com IA conectada, cada achado produzido ou
confirmado por IA e cada indício ainda sem confirmação vai para uma leitura separada, com
outro prompt e sem acesso ao raciocínio da primeira, que tenta derrubá-lo: segue o dado de
novo, procura a proteção e verifica o contexto. Veredictos: confirmado, precisa validar
(com o fato pendente) ou descartado (com o motivo). Ficam de fora as fontes já
determinísticas (dependências com aviso publicado, configurações do Trivy e segredos de
precisão alta). O limite por execução é `OPENKLOCK_CONTEST_MAX` (padrão 40), aplicado aos
achados de maior risco. No OpenKlock: `backend/review/contestacao.py`.

#### Modelo de ameaças

A partir do mapa, da stack e dos achados, monta-se o rascunho do modelo de ameaças no
formato STRIDE, com ativos, atores, fronteiras e, para cada ameaça, onde pode acontecer,
os achados ligados e o que conferir. Sai na tela, em Markdown e como apêndice do relatório.
No OpenKlock: `backend/review/ameacas.py`.

### Fase 5. Relatório

O `findings.json` gera o relatório nos três formatos principais (HTML, PDF e DOCX), com a
mesma ordem de seções. Quando o acabamento visual não está disponível, entrega-se o
relatório em Markdown com a mesma estrutura.

No OpenKlock, todos os formatos saem do mesmo conteúdo: HTML, PDF, DOCX, Markdown,
findings.json, SARIF e CSV. O PDF tem também uma versão curta, o resumo executivo. Os achados
são reunidos em um plano de correção, com poucas tarefas na ordem de fazer
(`backend/plano.py`), usado na tela e no relatório.

## Catálogo de verificações

Percorrem-se as categorias que se aplicam à stack identificada na Fase 0.

### 1. Segredos e credenciais expostos

Chaves e tokens em código versionado, no pacote entregue ao navegador e em arquivo `.env`
no repositório. Padrões: `sk-`, `AKIA`, `-----BEGIN ... PRIVATE KEY-----`, `service_role`,
`SUPABASE_SERVICE_ROLE_KEY`, `STRIPE_SECRET` e tokens de API em strings literais.

Atenção especial à chave `service_role` do Supabase, ou a qualquer credencial de
administração, em arquivo que chega ao navegador.

Severidade típica: Alto a Crítico.

### 2. BaaS mal configurado (Supabase, Firebase, outros)

- **Supabase:** RLS desabilitado nas tabelas, políticas permissivas (`using (true)`), uso da
  `service_role` no cliente, buckets de Storage públicos sem necessidade.
- **Firebase:** regras abertas (`allow read, write: if true`), configuração que permite
  cadastro ilimitado, Firestore sem validação de propriedade do documento.

Confirma-se pela leitura dos arquivos de políticas e regras e do ponto onde a chave é
usada.

Severidade típica: Alto a Crítico.

### 3. Autenticação e autorização

- Verificação de login feita só no front (rota protegida apenas por renderização
  condicional, sem verificação no servidor).
- Rotas de API ou funções serverless sem verificação de sessão.
- IDOR e BOLA: o endpoint devolve o recurso pelo identificador da URL sem conferir se
  pertence ao usuário ou ao tenant.
- JWT sem verificação de assinatura, sem expiração ou aceitando `alg: none`.
- Falta de verificação de papel (qualquer usuário alcança rota de administração).

Severidade típica: Alto a Crítico.

### 4. Injeção

- SQL injection: consulta montada por concatenação ou template string com entrada do
  usuário. NoSQL injection em filtros do Mongo e do Firestore.
- Command injection: `exec`, `spawn` e `child_process` com entrada do usuário.
- Path traversal: caminho de arquivo derivado de entrada sem normalização.
- SSTI em mecanismos de template.

Severidade típica: Alto a Crítico.

### 5. XSS

`dangerouslySetInnerHTML`, `innerHTML`, `v-html`, `document.write`, saída não escapada
inserida no DOM e Markdown do usuário convertido em HTML sem sanitização.

Severidade típica: Médio a Alto.

### 6. CORS, CSRF e cabeçalhos de segurança

- CORS com `origin: *` combinado com `credentials: true`, ou reflexo do cabeçalho Origin
  sem lista de origens permitidas.
- Mutações baseadas em cookie sem proteção contra CSRF.
- Ausência de cabeçalhos: CSP, HSTS, X-Frame-Options, X-Content-Type-Options.

Severidade típica: Médio a Alto.

### 7. SSRF e open redirect

- `fetch`, `axios` ou `requests` com URL vinda do usuário, sem lista de destinos permitidos
  (SSRF).
- Redirecionamento com destino controlado por parâmetro (open redirect).

Severidade típica: Médio a Alto.

### 8. Upload e manipulação de arquivos

Upload sem validação de tipo e tamanho, armazenamento em bucket público, nome do arquivo
usado direto no caminho (path traversal) e ausência de verificação de conteúdo.

Severidade típica: Médio a Alto.

### 9. Exposição de dados e tratamento de erro

Stack traces e mensagens de erro detalhadas em produção, endpoints de depuração expostos,
`console.log` de segredos ou de dados pessoais e respostas de API com mais campos do que a
tela usa.

Severidade típica: Baixo a Alto, conforme o dado exposto.

### 10. Dependências e cadeia de suprimentos

Pacotes com vulnerabilidade publicada, ausência de lockfile, scripts de `postinstall`
suspeitos e dependências abandonadas.

Severidade típica: conforme a vulnerabilidade.

### 11. Segurança das features de IA

Aplicações criadas com assistentes de IA costumam embutir um modelo de linguagem.
Verifica-se:

- Chave da API do modelo no cliente (é a categoria 1, mas merece destaque).
- Prompt de sistema exposto no pacote do front.
- Prompt injection: entrada do usuário concatenada ao prompt sem separação, e saída do
  modelo usada sem validação (inserida como HTML, usada em consulta ou executada).
- Falta de limite de custo e de requisições nas chamadas ao modelo.

Severidade típica: Médio a Crítico.

### 12. Rate limiting e abuso

Endpoints sensíveis (login, cadastro, recuperação de senha, envio de e-mail ou SMS,
chamadas pagas) sem limite de requisições nem captcha, e funções serverless sem teto de
execução.

Severidade típica: Médio.

### 13. Lógica de negócio

Preço, total ou desconto calculado no cliente e aceito pelo servidor. Mass assignment (o
corpo da requisição aceita campos arbitrários, inclusive `role` ou `isAdmin`). Condição de
corrida em operação de saldo ou estoque. Cupom sem limite de uso.

Severidade típica: Médio a Alto.

### 14. Configuração de build e deploy

Variável `NEXT_PUBLIC_` (ou `VITE_`, `PUBLIC_`) carregando segredo, source maps de produção
expondo o código, modo debug ligado e rota de administração acessível sem restrição de
rede.

Severidade típica: Médio a Alto.

## Mapa de severidade

Ordem: Crítico, Alto, Médio, Baixo, Informativo.

| Severidade | Critério |
| --- | --- |
| Crítico | Comprometimento de dados ou de contas sem autenticação: RLS desligado com dados sensíveis, `service_role` no front, SQL injection explorável, contorno de autenticação |
| Alto | Falha séria que exige uma condição realista: IDOR autenticado, XSS armazenado, CORS curinga com credenciais |
| Médio | Impacto limitado ou que depende de encadeamento: cabeçalhos ausentes, falta de rate limit, open redirect |
| Baixo | Boa prática ou defesa em profundidade |
| Informativo | Observação sem impacto direto |

No OpenKlock, a severidade proposta pela regra ou pela IA é conciliada com o vetor CVSS 3.1
do achado, para que as duas informações não se contradigam no relatório.

## Montagem do findings.json

O `findings.json` segue a estrutura de um relatório profissional de teste de intrusão.
O mapeamento da revisão de código para o relatório:

| Campo | Conteúdo na revisão de código |
| --- | --- |
| `meta.tipo_teste` | "Revisão de Código com Foco em Segurança" |
| `meta.ambiente` | "Desenvolvimento" |
| `escopo` | Repositório, branch ou commit revisado, linguagem e stack |
| `metodologia.fases` | (1) Revisão automatizada, (2) Checagens manuais de segurança web, (3) Varredura de segredos, (4) Análise de dependências. Nomes de ferramentas não entram na prosa |
| `vulnerabilidades[].id` | `VUL-01`, `VUL-02`... |
| `nome`, `severidade`, `cvss`, `cwe`, `owasp` | Classificação do achado |
| `endpoint` | O caminho `arquivo:linha` do trecho vulnerável |
| `descricao` | Mecanismo técnico da falha, em texto impessoal e sem analogia |
| `prova_conceito` | Um passo com `codigo` (o trecho vulnerável), `codigo_rotulo` (por exemplo, "Trecho vulnerável (src/api/user.ts:42)") e `explicacao` (por que o trecho é explorável) |
| `impacto_negocio` | Consequência técnica, sem alarmismo |
| `recomendacoes` | Correção concreta no código, em tom recomendatório |
| `remediacao` | `prioridade` (Alta, Média ou Baixa), `acao` e `tempo_estimado` |

Em revisão de código não há captura de tela. A prova de conceito usa os blocos de texto
(`codigo`, `output`, `explicacao`), apresentados em bloco claro com rótulo em prosa, nunca
como terminal escuro.

As seções 1.1 (resumo por severidade), 4 (resumo das vulnerabilidades) e 8 (plano de
remediação) são montadas a partir da lista de vulnerabilidades.

Ordem das seções do relatório: capa, informações do relatório, (1) sumário executivo,
(2) escopo e metodologia, (3) superfície mapeada, (4) resumo das vulnerabilidades,
(5) cadeia de ataque, (6) evidências e recomendações, (7) testes realizados sem exploração
confirmada, (8) plano de remediação priorizado e (9) conclusão.

## Padrão editorial

Vale para o `findings.json` e para o relatório:

- Sem travessão, longo ou curto. Usam-se vírgula, dois-pontos, parênteses ou ponto.
- Português formal e impessoal, em terceira pessoa, na prosa que vai ao cliente. Sem
  analogias do cotidiano, sem alarmismo e sem imposição.
- LGPD apenas em menção factual ("pode gerar implicações relacionadas à LGPD"), sem prazo,
  sem número de artigo e sem afirmar obrigação.
- Empresas reais não são citadas como exemplo de falha. Para ilustrar, usa-se o próprio
  código revisado ou um exemplo genérico por setor.
- O relatório é entregue sempre em PDF, HTML e DOCX.

No OpenKlock, essas regras fazem parte das instruções enviadas à IA, e o texto devolvido
passa por uma limpeza antes de entrar no relatório (`backend/textutil.py`). Um teste
automatizado varre o repositório inteiro atrás de travessões.

## O motor open-code-review

### Instalação

A imagem Docker do OpenKlock já traz o motor. Para instalar à parte:

```bash
which ocr || npm install -g @alibaba-group/open-code-review
```

Sem npm, usa-se o binário da arquitetura correspondente:

```bash
# Linux x86_64
curl -Lo ocr https://github.com/alibaba/open-code-review/releases/latest/download/opencodereview-linux-amd64
chmod +x ocr && sudo mv ocr /usr/local/bin/ocr

# macOS ARM
curl -Lo ocr https://github.com/alibaba/open-code-review/releases/latest/download/opencodereview-darwin-arm64
chmod +x ocr && sudo mv ocr /usr/local/bin/ocr
```

O motor requer Git 2.41 ou superior. A configuração dele fica em
`~/.opencodereview/config.json`.

### Configuração do modelo

Dentro do OpenKlock não há nada a configurar: o motor recebe o provedor, o modelo e a chave
da IA conectada na tela ou no `.env`.

Para rodar o motor sozinho (em CI, por exemplo), a configuração vai por variáveis de
ambiente. O motor também reconhece `ANTHROPIC_BASE_URL`, `ANTHROPIC_AUTH_TOKEN` e
`ANTHROPIC_MODEL`.

```bash
export OCR_LLM_URL=https://api.anthropic.com/v1/messages
export OCR_LLM_TOKEN=sua-chave
export OCR_LLM_MODEL=claude-sonnet-5-5
export OCR_USE_ANTHROPIC=true
ocr llm test
```

O OpenKlock lê essas mesmas variáveis. Quem já tem `OCR_LLM_URL`, `OCR_LLM_TOKEN` e
`OCR_LLM_MODEL` definidas em um pipeline não precisa configurar mais nada.

### Modo delegate, para agentes de código

Quando a revisão é conduzida por um agente de código (um assistente que já tem acesso ao
repositório), o motor pode apenas selecionar os arquivos e as regras, deixando a leitura
para o próprio agente. Não há chave separada nem custo extra.

```bash
ocr delegate preview                  # mostra os arquivos selecionados
ocr delegate rule src/app.ts src/api  # resolve as regras para os arquivos
```

Esse modo não é usado pelo OpenKlock, que faz a seleção de arquivos por conta própria
(`backend/review/selection.py`).

## Integração com CI

O motor roda em GitHub Actions, GitLab CI e Gerrit, e o OpenKlock tem uma linha de comando
com código de saída próprio para bloquear um pipeline. Os dois caminhos estão em
[ci.md](ci.md).

## Desempenho

A comparação de desempenho fica em `docs/desempenho.md` e é gerada por
`scripts/benchmark.py`, a partir dos casos rotulados em `benchmark/casos` (gabarito em
`benchmark/gabarito.json`) e das falhas documentadas de aplicações vulneráveis de propósito
(`benchmark/apps.json`).

## Referências

As camadas de mapa, cobertura, contestação independente e conferência dos registros se
inspiram na security-audit-skill da Cloudflare (licença MIT). Os guias por tecnologia e o
modelo de ameaças se inspiram no trabalho aberto do time de Product Security da Red Hat.
Nenhum texto desses projetos foi copiado; a metodologia do OpenKlock é escrita em português.

## Notas

- Motor base: open-code-review, sob licença Apache-2.0. Pode ser hospedado pelo próprio
  usuário, e o código só é enviado ao provedor de IA que o usuário configurar.
- Documentação do motor: https://open-codereview.ai
- A metodologia não executa ataques. Ela lê e avalia código cuja revisão foi autorizada.
