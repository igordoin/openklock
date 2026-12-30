# Mudanças

O que mudou em cada versão do OpenKlock.

## 1.4.0

### Bibliotecas

- **Bun:** leitura do `bun.lock`, com as bibliotecas indiretas e sem as que são só de
  desenvolvimento.
- **Java e Kotlin:** `pom.xml` (com propriedades e versões herdadas das pastas acima),
  `gradle.lockfile`, `build.gradle`, `build.gradle.kts` e `libs.versions.toml`.
- **.NET:** `packages.lock.json`, `.csproj`, `.fsproj`, `.vbproj`, `packages.config` e versões
  centralizadas em `Directory.Packages.props`.
- **Dart e Flutter:** `pubspec.lock`.
- O relatório informa, nas limitações, quando as bibliotecas indiretas ficaram de fora ou
  quando alguma versão não pôde ser identificada.

### Correções

- Projeto com `bun.lockb`, o formato binário antigo do Bun, era apontado como sem lockfile.
  Agora a auditoria avisa que o arquivo não pôde ser lido e mostra o comando para gerar o
  `bun.lock`.

## 1.3.0

### Interface nova

- Menu lateral no lugar das nove abas, com as seções da auditoria agrupadas em Resultado e
  Projeto. O botão voltar do navegador funciona entre as seções.
- **Plano de correção** na visão geral: os achados viram poucas tarefas, na ordem de fazer, com
  horas estimadas, prompt por tarefa e um prompt com o plano inteiro.
- **Achados lado a lado:** lista à esquerda e detalhe à direita, com busca, filtros e setas do
  teclado. Bibliotecas ficam em uma tabela própria, com um prompt para atualizar todas.
- **Já corrigi** e **Alarme falso** em cada achado. As marcações atualizam o plano e o
  relatório e podem ser desfeitas.
- **Pasta do projeto:** dá para arrastar ou escolher a pasta, sem compactar antes.
- **Andamento** em poucas fases, com estimativa do tempo restante. As etapas detalhadas ficam em
  Registro da auditoria.
- Versão para celular com barra de navegação própria.
- A troca entre visão executiva e técnica saiu: os números técnicos (CVSS, OWASP, CWE) ficam no
  fim da visão geral.

### Relatório

- PDF e HTML redesenhados: capa de página inteira, conteúdo com links, nota de risco, plano de
  correção e trecho de código com a linha da falha destacada.
- **Resumo executivo** em PDF, de uma ou duas páginas.
- Bibliotecas vulneráveis em uma tabela única. O relatório do OWASP Juice Shop passou de 78
  para 34 páginas.
- Word com capa, plano, larguras de coluna corretas e página A4.
- CSV com a coluna `situacao`.

### Correções

- O corpo de uma chave privada podia aparecer no trecho exibido e no texto enviado à IA quando a
  chave estava no código. Agora só o cabeçalho aparece.
- A falta de lockfile deixou de ser contada como biblioteca vulnerável.
- Numeração das recomendações no Word não continua mais de uma falha para a outra.

## 1.2.0

### Validação em camadas

- **Conferência automática, sem IA:** antes do relatório, cada achado tem o arquivo, a
  linha e o trecho conferidos contra o código. O que não confere sai da lista ou volta a
  ser indício, com o motivo registrado.
- **Segunda leitura que contesta cada achado:** com IA, uma leitura independente, com outro
  prompt, tenta derrubar cada achado. Veredictos: mantido, precisa validar (com o fato que
  falta conferir) ou descartado (com o motivo). Limite por execução em
  `OPENKLOCK_CONTEST_MAX`.
- A ficha de cada achado, na tela e no relatório, mostra como ele foi validado.

### Mapa, cobertura e modelo de ameaças

- **Mapa do projeto:** pontos de entrada de mais de dez frameworks e plataformas, com indício de
  login, componentes sensíveis e fronteiras de confiança. Nova aba **Mapa e cobertura**.
- **Cobertura:** o que cada camada revisou e o que ficou de fora, na tela e na seção 3.5
  do relatório.
- **Modelo de ameaças:** rascunho STRIDE ligado aos achados, na aba **Modelo de ameaças**,
  em Markdown e como apêndice do relatório.
- **Guias por tecnologia:** 11 guias próprios (Supabase, Firebase, Next.js, front sem
  servidor, Node.js, Python, Django, PHP, IA, pagamentos e sessões), escolhidos pela stack e
  usados pela IA na leitura e na segunda leitura. Laravel, Symfony e Slim passam a ser
  identificados.

### Desempenho

- Comparação de desempenho publicada em `docs/desempenho.md`, reproduzível com
  `scripts/benchmark.py`: casos rotulados com par vulnerável e seguro, e falhas documentadas
  do OWASP Juice Shop, OWASP NodeGoat e DVWA.
- A medição levou a 8 regras novas de análise semântica (44 no total): rastreamento do
  dado da requisição em PHP até consulta, comando, página, inclusão de arquivo,
  redirecionamento e upload, sanitização do Angular desligada e escape automático de
  templates desligado.
- Achados agrupados guardam até 200 ocorrências (antes, 30).

### Skill

- A metodologia passa a existir também como skill, em `skills/openklock`, para Claude Code,
  Cursor, Codex e outros assistentes compatíveis com Agent Skills.

## 1.1.1

### Licença

- O OpenKlock passa da licença MIT para a PolyForm Shield 1.0.0: continua gratuito e com o
  código-fonte público, inclusive para uso em empresas, mas não pode ser vendido nem usado
  para oferecer um produto concorrente.

### Erros no uso do dia a dia

- `.zip` protegido por senha, danificado ou com compressão não suportada mostra o motivo
  e como resolver, em vez de um erro interno.
- O tamanho do arquivo é conferido antes do envio, com a dica de tirar `node_modules`,
  `dist`, `build` e `.git` do `.zip`. Pasta arrastada no lugar do `.zip` recebe
  orientação própria. Um arquivo solto fora da área de envio não tira mais da página.
- Link do repositório aceito como vem do navegador: sem `https://`, com `http://`, com
  `www.`, com `?tab=...` ou `#readme` no final.
- Repositório inexistente ou privado sem token, token recusado e servidor inexistente têm
  mensagens diferentes.
- IA fora do ar, lenta, sem crédito ou respondendo fora do formato: a auditoria deixa de
  chamar o provedor depois de poucas falhas seguidas, termina só com as regras e registra
  o motivo nas limitações do relatório (antes, cada arquivo esgotava as tentativas).
- Relatório pedido durante a execução ou sem Chromium para o PDF abre uma página com a
  explicação, e não um JSON.
- Auditoria inexistente ou interrompida ao fechar o OpenKlock aparece como não concluída,
  em vez de ficar em "Carregando".
- `iniciar.sh`, `iniciar.bat` e `iniciar.command` avisam quando o Docker está instalado
  mas fechado e quando a porta está em uso, e no Windows a janela não fecha antes de dar
  para ler o erro.

## 1.1.0

### Instalação

- Imagem pronta no GitHub Container Registry (`ghcr.io/igordoin/openklock`): a instalação
  passa a ser um comando, sem clonar e sem construir. O `iniciar.sh`, o `iniciar.bat` e o
  `docker compose` baixam a imagem pronta e só constroem localmente quando ela não está
  disponível ou com `OPENKLOCK_BUILD=1`.
- `iniciar.command`: no macOS, basta clicar duas vezes no arquivo para subir o OpenKlock.

### Auditoria

- **Prompt de correção.** Cada falha ganha o botão "Copiar prompt de correção", com o
  arquivo, a linha, o trecho, o problema e o que mudar, pronto para colar no Lovable,
  Cursor, v0, Bolt, Claude ou ChatGPT. A lista de achados tem um prompt único para
  corrigir as falhas filtradas, em ordem de prioridade.
- **Comparação com a auditoria anterior** do mesmo projeto: quantas falhas foram
  corrigidas, quantas são novas e quantas continuam, no painel, no filtro "Novas" e no
  sumário do relatório.
- **Opengrep** com um pacote de 36 regras próprias para Python, JavaScript, TypeScript,
  PHP, Java, Go, C# e Ruby (etapa "Análise semântica do código").
- **Trivy** para configuração de Dockerfile, Terraform, Kubernetes, Helm e CloudFormation
  (etapa "Configuração de infraestrutura").
- A imagem Docker passa a trazer o Opengrep e o Trivy.

### Interface

- O nível de risco considera só o que foi confirmado. Indícios da busca por padrões não
  disparam mais "Risco crítico" sozinhos e aparecem com peso visual menor, marcados como
  "provável", com um aviso no detalhe explicando o que falta para confirmar.
- "Corrigir primeiro" mostra no máximo duas bibliotecas e agrupa as demais numa linha só,
  para que as falhas do código do projeto não fiquem escondidas.
- Filtros "No código" e "Bibliotecas" na lista de achados.
- Ao terminar a auditoria, as etapas se recolhem e o painel usa a largura toda.
- As categorias do catálogo nas etapas mostram o total real de achados de cada uma
  (antes, a categoria de dependências podia aparecer com zero).
- Etapas que dependem de IA aparecem como "com IA", e não mais riscadas como "pulada".
- Linhas longas de código quebram em vez de serem cortadas na lateral.
- Dependências confirmadas aparecem como "vulnerabilidade publicada", e não como
  "confirmado no código".
- Filtros e indicador de IA em blocos planos.
- Na tela de uma auditoria, nenhum item do menu fica aceso; o caminho de volta ao histórico
  aparece acima do título.

### Relatório

- A capa separa "Proprietário do código" de "Realizado por". Sem empresa configurada em
  `OPENKLOCK_REPORT_COMPANY`, a avaliação é atribuída ao OpenKlock, e não mais ao dono do
  código.
- Na ficha de cada achado de código, "Endpoint" passa a ser "Arquivo", "Escopo" passa a ser
  "Projeto" e a linha "Autenticação" sai.
- O sumário executivo lista as tecnologias da aplicação sem as ferramentas usadas para
  escrever o código, cita primeiro os pontos confirmados e usa separador de milhar.

## 1.0.0

Primeira versão pública. O OpenKlock audita o código de um projeto em busca de falhas de
segurança, roda no computador de quem usa e é operado pelo navegador.

### Auditoria de código

- Metodologia OpenKlock: 14 categorias de falha e 75 verificações, calibradas para
  aplicações web criadas com assistentes de IA.
- Código enviado por arquivo .zip (com arrastar e soltar), link de repositório Git ou pasta
  do computador.
- Busca de senhas e chaves esquecidas (gitleaks, trufflehog ou busca interna), inclusive
  no histórico do git, e análise de dependências (base OSV, com `npm audit` como reserva).
- Com IA conectada, leitura do código arquivo a arquivo: cada indício é confirmado ou
  descartado, e uma passagem sobre o projeto inteiro monta a cadeia de ataque.
- Integração opcional com o motor open-code-review, que roda sobre uma cópia do código com
  os segredos censurados.
- Auditoria só das mudanças em relação a uma branch, como em um pull request.
- Arquivo `.openklockignore` para deixar caminhos fora da auditoria, sempre informado nas
  limitações do relatório.
- Achados marcados como falso positivo deixam de aparecer nas próximas auditorias do mesmo
  projeto.

### IA

- Opcional. Provedores: Anthropic, OpenAI e serviços compatíveis, e Ollama. A lista de
  modelos vem do próprio provedor.
- A chave informada pela interface fica somente na memória do processo.

### Interface

- Tema claro, pensado para quem não tem familiaridade com tecnologia: a tela inicial já é a
  nova auditoria, em dois passos, com o envio do .zip em destaque.
- Painel de resultados com visão executiva (nível de risco, gravidade, esforço de correção
  e prioridades) e visão técnica (categorias, CVSS, OWASP Top 10, CWE e arquivos).
- Cada falha com arquivo, linha, trecho do código, impacto, recomendação e explicação para
  quem está começando.
- Aba Sobre com o funcionamento, os limites e a responsabilidade de cada parte.

### Relatório

- HTML, PDF, DOCX, Markdown, findings.json, SARIF e CSV, na estrutura de um relatório
  profissional de teste de intrusão.

### Linha de comando e CI

- `python -m backend.cli review` com código de saída para bloquear pipeline e saída em
  SARIF para o GitHub code scanning.

### Segurança da própria ferramenta

- Atende só na própria máquina, recusa requisições de outros sites e nomes de host
  desconhecidos, e não carrega recurso externo.
- Clone apenas por https, sem hooks, sem links simbólicos e sem acesso a endereços
  internos. Extração do .zip protegida contra caminhos fora da pasta e bombas de
  compressão.
- Segredos encontrados no código são censurados antes de ir para a IA e para o relatório.
- Contêiner com usuário sem privilégios.
