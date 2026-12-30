<p align="center">
  <img src="docs/img/banner.png" alt="OpenKlock: encontre as falhas de segurança antes de publicar" width="100%">
</p>

<p align="center">
  <b>Auditoria de segurança do código do seu projeto.</b><br>
  Gratuita, com o código-fonte público, roda no seu computador e explica cada falha em português.
</p>

<p align="center">
  <a href="https://github.com/igordoin/openklock/actions/workflows/ci.yml"><img src="https://github.com/igordoin/openklock/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/igordoin/openklock/actions/workflows/docker.yml"><img src="https://github.com/igordoin/openklock/actions/workflows/docker.yml/badge.svg" alt="Docker"></a>
  <a href="https://github.com/igordoin/openklock/releases"><img src="https://img.shields.io/github/v/release/igordoin/openklock?style=flat-square&color=bf4f3a&label=vers%C3%A3o" alt="Versão"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/licen%C3%A7a-PolyForm%20Shield-1c2029?style=flat-square" alt="Licença PolyForm Shield"></a>
</p>

<p align="center">
  <a href="#instalar">Instalar</a> ·
  <a href="#como-usar">Como usar</a> ·
  <a href="#como-cada-achado-é-validado">Validação</a> ·
  <a href="#corrigir-com-ia">Corrigir com IA</a> ·
  <a href="#o-que-é-verificado">O que é verificado</a> ·
  <a href="#desempenho">Desempenho</a> ·
  <a href="#usar-como-skill">Skill</a> ·
  <a href="#relatório">Relatório</a> ·
  <a href="#privacidade-e-segurança">Privacidade</a> ·
  <a href="README.en.md">English</a>
</p>

<p align="center">
  <img src="docs/img/demo.gif" alt="Auditoria real do OWASP Juice Shop: escolha da pasta, andamento, plano de correção, achados e relatório" width="100%">
</p>

Você envia o código, o OpenKlock aponta as falhas de segurança com arquivo e linha, explica
cada uma em português simples e entrega um relatório pronto para orientar a correção.

Foi pensado para quem não é da área de segurança, incluindo quem cria aplicações com
assistentes de IA, como Lovable, Cursor, v0, Bolt e Replit.

|  |  |
| --- | --- |
| **14 categorias de falha** | 75 verificações calibradas para aplicações web, 44 regras de análise semântica para oito linguagens, configuração de Docker, Terraform e Kubernetes, senhas e chaves esquecidas e bibliotecas com vulnerabilidade conhecida |
| **Validação em camadas** | Cada achado é conferido contra o código (arquivo, linha e trecho) e, com IA, contestado por uma segunda leitura independente que tenta derrubá-lo antes de chegar até você |
| **Plano de correção** | Dezenas de achados viram poucas tarefas, na ordem de fazer, com horas estimadas e um prompt pronto para cada uma |
| **Cada falha explicada** | Trecho do código, impacto, o que fazer e uma explicação para quem está começando |
| **Mapa e modelo de ameaças** | Pontos de entrada, fronteiras de confiança, o que foi revisado por qual camada e um rascunho STRIDE ligado aos achados |
| **Prompt de correção** | Um clique copia o pedido pronto para o Lovable, Cursor, v0, Bolt, Claude ou ChatGPT corrigir a falha |
| **Comparação entre auditorias** | Mostra o que foi corrigido, o que é novo e o que continua desde a última vez |
| **Relatório profissional** | Relatório completo e resumo executivo em PDF, além de Word, HTML, Markdown, SARIF, CSV e findings.json |
| **IA opcional** | Funciona sem IA e sem custo. Com a sua chave, cada indício é confirmado pela leitura do código |
| **Seu código fica com você** | Roda na sua máquina, com a porta aberta só para ela, e o código é apagado ao fim da auditoria |
| **Também como skill** | A mesma metodologia para usar dentro do Claude Code, Cursor, Codex e outros assistentes de código |

## Instalar

São três passos. Você só precisa do Docker.

**1. Instale o Docker Desktop**, se ainda não tiver: [docker.com/get-started](https://www.docker.com/get-started/).
Abra o programa e espere ele indicar que está rodando.

**2. Rode um comando** no terminal (no Windows, no PowerShell):

```bash
docker run -d --name openklock -p 127.0.0.1:8000:8000 -v openklock-data:/data ghcr.io/igordoin/openklock
```

**3. Abra [http://localhost:8000](http://localhost:8000)** no navegador.

Pronto. A imagem já vem com tudo o que a auditoria usa: motor de revisão, busca de segredos
e geração de PDF.

<details>
<summary><b>Parar, iniciar de novo e atualizar</b></summary>

```bash
docker stop openklock          # parar (o histórico fica guardado)
docker start openklock         # iniciar de novo

# atualizar para a versão mais nova
docker pull ghcr.io/igordoin/openklock
docker rm -f openklock
docker run -d --name openklock -p 127.0.0.1:8000:8000 -v openklock-data:/data ghcr.io/igordoin/openklock
```

</details>

<details>
<summary><b>Auditar uma pasta do seu computador</b></summary>

Pela tela, o jeito mais simples é arrastar a pasta do projeto. Para que o OpenKlock leia as
pastas do computador diretamente, sem envio, monte a pasta onde ficam os seus projetos ao criar o contêiner. Ela é
montada somente para leitura: o OpenKlock não altera o seu código.

```bash
# macOS e Linux, a partir da pasta onde ficam os projetos
docker run -d --name openklock -p 127.0.0.1:8000:8000 -v openklock-data:/data \
  -v "$PWD:/workspace:ro" ghcr.io/igordoin/openklock

# Windows (PowerShell)
docker run -d --name openklock -p 127.0.0.1:8000:8000 -v openklock-data:/data `
  -v "${PWD}:/workspace:ro" ghcr.io/igordoin/openklock
```

Depois, na tela de nova auditoria, abra **Mais opções** e marque **Usar um projeto da pasta de
trabalho deste computador**.

</details>

<details>
<summary><b>Instalar a partir do repositório (com scripts prontos)</b></summary>

Com Git e Docker instalados:

```bash
git clone https://github.com/igordoin/openklock.git
cd openklock
./iniciar.sh
```

No Windows, o último comando é `iniciar.bat`. No macOS, também dá para clicar duas vezes
no arquivo `iniciar.command` pelo Finder (se o macOS bloquear a abertura, clique com o
botão direito no arquivo e escolha **Abrir**). O Docker Desktop precisa estar aberto.

O script baixa a imagem pronta, sobe o OpenKlock e abre o navegador. A pasta `workspace/`
do repositório fica disponível em **Mais opções**, na tela inicial. Para atualizar, rode
`git pull` e o script de novo. Para construir a imagem a partir do código, use
`OPENKLOCK_BUILD=1 ./iniciar.sh`.

</details>

<details>
<summary><b>Sem Docker (Python 3.11 ou superior)</b></summary>

```bash
git clone https://github.com/igordoin/openklock.git
cd openklock
pip install -r requirements.txt
python -m backend
```

A auditoria já funciona sem instalar mais nada. O motor open-code-review, o gitleaks e a
geração de PDF (pelo Chrome ou Chromium) entram quando estão instalados na máquina.

</details>

## Como usar

<img src="docs/img/inicio.png" alt="Tela inicial: arrastar a pasta ou o .zip do projeto, ou colar o link do repositório" width="100%">

1. **Envie o código.** Arraste a pasta do projeto ou o arquivo .zip para a tela (até 100 MB)
   ou cole o link do repositório (GitHub, GitLab ou Bitbucket). Ao usar a pasta, o navegador
   deixa de fora bibliotecas, imagens e saída de build antes de enviar ao OpenKlock, que roda
   no seu computador.
2. **Confirme e inicie.** Marque que o código é seu ou que você tem autorização e clique em
   **Iniciar auditoria**. A tela mostra as etapas e o tempo restante.
3. **Corrija na ordem.** A visão geral traz o nível de risco e o plano de correção. O
   relatório sai em **Baixar relatório**.

Sem IA, a auditoria do OWASP Juice Shop, com cerca de 1.200 arquivos, termina em cerca de
20 segundos. As imagens desta página são dessa auditoria, feita sem IA sobre o código
publicado do projeto, uma aplicação vulnerável de propósito mantida pela OWASP para
treinamento.

<details>
<summary><b>Deixar pastas de fora da auditoria</b></summary>

Pastas de teste (`tests/`, `__tests__/`, `e2e/`, `fixtures/`, arquivos `.test.` e `.spec.`)
já recebem tratamento próprio: só segredos confirmados geram achado nelas. Para outras
pastas que não fazem parte da aplicação, como material de treinamento, exemplos ou código
de terceiros copiado para o repositório, crie um arquivo `.openklockignore` na raiz do
projeto, no mesmo formato do `.gitignore`:

```gitignore
# trechos vulneráveis de propósito, usados em exercícios
data/static/codefixes/
# código de terceiros copiado para o repositório
vendor/
```

O relatório informa, nas limitações, quantos itens ficaram de fora e quais são.

</details>

### Visão geral e plano de correção

<img src="docs/img/painel.png" alt="Visão geral: nota de risco, falhas por gravidade e plano de correção em quatro tarefas" width="100%">

A nota de risco, de 0 a 100, considera só o que foi confirmado. Logo abaixo vem o **plano de
correção**: bibliotecas são atualizadas de uma vez, credenciais expostas são trocadas juntas e
os indícios viram uma tarefa de revisão. Cada tarefa tem horas estimadas e o botão de copiar o
prompt. No Juice Shop, 42 achados viram quatro tarefas.

Mais abaixo ficam as categorias, o que foi revisado e, para quem trabalha com segurança, os
números técnicos: CVSS, OWASP Top 10, CWE e arquivos com mais achados. Clicar em uma barra
abre os achados filtrados.

### Achados

<img src="docs/img/achado.png" alt="Achados: lista à esquerda e, à direita, trecho do código, o que acontece e como corrigir" width="100%">

A lista fica à esquerda e o detalhe à direita, com o trecho do código, o que acontece, como
corrigir, o que um atacante consegue e uma explicação para quem está começando. Os dados
técnicos (CVSS 3.1, CWE, OWASP) e o registro de como o achado foi validado ficam no mesmo
lugar. O que ainda é indício aparece separado do que foi confirmado.

- **Já corrigi** tira o achado do plano e registra a informação no relatório. A confirmação vem
  na próxima auditoria.
- **Alarme falso** tira o achado do plano e do relatório, e ele não volta nas próximas
  auditorias do projeto. As duas marcações podem ser desfeitas.

Bibliotecas com vulnerabilidade publicada ficam em uma tabela própria, com a versão para onde
ir e um prompt único para atualizar todas. São lidos os arquivos de npm, yarn, pnpm e Bun,
Python, PHP, Ruby, Go, Rust, Java e Kotlin (Maven e Gradle), .NET e Dart.

<img src="docs/img/bibliotecas.png" alt="Tabela de bibliotecas com versão atual, versão corrigida, gravidade e quantidade de falhas" width="100%">

A interface também funciona no celular:

<img src="docs/img/celular.png" alt="Visão geral, lista de achados e detalhe no celular" width="100%">

## Como cada achado é validado

Ferramenta de segurança que alarma à toa perde a confiança de quem usa. Por isso, antes de
entrar no relatório, cada achado passa por camadas que tentam provar que ele está errado:

1. **Encontrado** por uma das camadas de busca: catálogo, análise semântica, segredos,
   dependências, infraestrutura ou leitura pela IA. Com IA, cada arquivo é lido com os
   **guias da stack** do projeto (Supabase, Firebase, Next.js, Django, PHP e outros).
2. **Conferência automática, sem IA.** O arquivo citado existe? A linha existe e tem
   código? O trecho exibido é igual ao do arquivo? Achado que não passa sai da lista;
   trecho que não confere volta a ser indício.
3. **Segunda leitura, com IA.** Uma leitura separada, com outro prompt e sem acesso ao
   raciocínio da primeira, recebe o achado e o código e tenta derrubá-lo: procura a
   validação, a proteção ou o contexto que tornaria a falha falsa. O veredito é mantido,
   precisa de validação (com o fato que falta conferir) ou descartado (com o motivo).

Tudo fica registrado: a ficha do achado mostra por onde ele passou, e os descartados
aparecem na seção Relatório, com o motivo.

### Mapa do projeto e cobertura

Antes de procurar falhas, o OpenKlock monta o mapa do projeto: pontos de entrada (rotas,
ações de servidor, funções de borda, webhooks), com sinal de login quando há; componentes
sensíveis (banco, login, arquivos, pagamentos, IA); e as fronteiras de confiança entre eles.
A seção **Mapa e cobertura** mostra também o que foi revisado por qual camada e o que ficou de
fora. O relatório deixa de mostrar só o que foi encontrado e passa a dizer o que foi coberto.

<img src="docs/img/mapa.png" alt="Mapa e cobertura: pontos de entrada, fronteiras de confiança e camadas executadas" width="100%">

### Modelo de ameaças

No fim da auditoria, o OpenKlock monta um rascunho do modelo de ameaças no formato STRIDE,
com ativos, atores, fronteiras e, para cada ameaça, onde ela pode acontecer neste projeto,
os achados que a confirmam e o que conferir. Sai em Markdown, para a equipe revisar, e entra
no relatório como apêndice. Serve também como evidência em ISO 27001 e em questionários de
segurança de clientes.

<img src="docs/img/ameacas.png" alt="Modelo de ameaças: ativos, atores e ameaças STRIDE com os achados ligados" width="100%">

## Corrigir com IA

Cada falha tem o botão **Copiar prompt de correção**. Ele monta o pedido com o arquivo, a
linha, o trecho do código, o problema e o que mudar, e acrescenta as regras para a
ferramenta de IA não estragar o resto da aplicação. É só colar no Lovable, Cursor, v0,
Bolt, Claude ou ChatGPT. Senhas e chaves encontradas nunca entram no texto.

No plano de correção, cada tarefa tem o seu prompt, e **Copiar tudo em um prompt** leva o plano
inteiro, na ordem. Na lista de achados, um prompt leva o que estiver filtrado, por exemplo só
os confirmados.

### Auditar de novo depois de corrigir

Quando o mesmo projeto é auditado outra vez, a visão geral compara com a auditoria anterior:
quantas falhas foram corrigidas, quantas são novas e quantas continuam. O filtro **Novos**
mostra só o que apareceu desde a última vez, e o sumário do relatório registra a evolução.

<img src="docs/img/comparacao.png" alt="Comparação com a auditoria anterior: corrigidas, novas e que continuam" width="100%">

## Conectar a IA

A IA é opcional, e a chave é sempre a sua. Em **Configurações**, escolha o provedor,
cole a chave e clique em **Testar e conectar**. A chave fica só na memória do processo: não
é gravada em disco, não aparece em log e some ao reiniciar.

| Provedor | O que informar | Observação |
| --- | --- | --- |
| Anthropic (Claude) | Chave criada em console.anthropic.com | A tela escolhe o modelo e permite trocar |
| OpenAI ou compatível | Chave e, para outros serviços, o endereço base | Serve para OpenRouter, Groq, Gemini, DeepSeek e outros |
| Ollama | Nada | Modelo local e gratuito. O código não sai da máquina |

<details>
<summary><b>O que muda com a IA conectada</b></summary>

| | Sem IA | Com IA |
| --- | --- | --- |
| Busca por padrões nas 14 categorias | sim | sim |
| Varredura de segredos e análise de dependências | sim | sim |
| Leitura do código, arquivo a arquivo | não | sim |
| Indícios da busca por padrões | marcados como "a revisar" | confirmados ou descartados |
| Guias da stack na leitura | não | sim |
| Conferência automática de arquivo, linha e trecho | sim | sim |
| Segunda leitura que contesta cada achado | não | sim |
| Motor open-code-review | não | sim, quando instalado |
| Análise entre arquivos e cadeia de ataque | não | sim, nas profundidades completa e profunda |
| Custo | nenhum | tokens do seu provedor |

Para deixar a chave configurada, crie um arquivo `.env` a partir do
[.env.example](.env.example) e preencha `ANTHROPIC_API_KEY` ou `OPENAI_API_KEY`. Com o
`docker run`, passe o arquivo com `--env-file .env`.

</details>

## O que é verificado

| | Categoria | Exemplos do que é procurado |
| --- | --- | --- |
| 1 | Segredos e credenciais expostos | Chaves e tokens no código, `.env` no repositório, `service_role` em arquivo que chega ao navegador |
| 2 | BaaS mal configurado | Supabase sem RLS, política `using (true)`, bucket público, regras abertas no Firebase |
| 3 | Autenticação e autorização | Controle de acesso só no front, rota de API sem sessão, IDOR, JWT sem verificação de assinatura |
| 4 | Injeção | SQL montado por concatenação, comando de sistema com dado externo, path traversal, SSTI |
| 5 | XSS | `dangerouslySetInnerHTML`, `innerHTML`, `v-html`, Markdown do usuário renderizado sem sanitização |
| 6 | CORS, CSRF e cabeçalhos | Origem curinga com credenciais, mutação por cookie sem proteção, CSP e HSTS ausentes |
| 7 | SSRF e open redirect | Requisição do servidor para URL do usuário, redirecionamento controlado por parâmetro |
| 8 | Upload e arquivos | Upload sem validação de tipo e tamanho, nome do arquivo usado no caminho |
| 9 | Exposição de dados e erros | Stack trace na resposta, endpoint de depuração, log de segredo, resposta com campos demais |
| 10 | Dependências | Pacote com vulnerabilidade publicada, projeto sem lockfile, script de instalação suspeito |
| 11 | Segurança das features de IA | Chave de LLM no navegador, prompt de sistema exposto, prompt injection, saída do modelo sem validação |
| 12 | Rate limiting e abuso | Login, cadastro e chamadas pagas sem limite de requisições |
| 13 | Lógica de negócio | Preço aceito do cliente, mass assignment, cupom sem limite |
| 14 | Build e deploy | Segredo em variável com prefixo público, source maps em produção, modo debug ligado |

### Ferramentas usadas

Tudo roda na sua máquina. A imagem Docker já traz todas; sem Docker, o que não estiver
instalado é pulado e aparece nas limitações do relatório.

| Ferramenta | O que faz | Licença |
| --- | --- | --- |
| Catálogo do OpenKlock | 75 verificações nas 14 categorias, calibradas para aplicações criadas com IA | PolyForm Shield |
| [Opengrep](https://github.com/opengrep/opengrep) | Análise semântica com 44 regras próprias do OpenKlock para Python, JavaScript, TypeScript, PHP, Java, Go, C# e Ruby | LGPL 2.1 |
| [Trivy](https://github.com/aquasecurity/trivy) | Configuração insegura em Dockerfile, Terraform, Kubernetes, Helm e CloudFormation | Apache 2.0 |
| [gitleaks](https://github.com/gitleaks/gitleaks) | Centenas de formatos de senha e chave, inclusive no histórico do git | MIT |
| Base [OSV](https://osv.dev), CISA KEV e EPSS | Vulnerabilidades das bibliotecas, consultadas ao vivo em cada auditoria, com destaque para as exploradas ativamente | dados públicos |
| [open-code-review](https://github.com/alibaba/open-code-review) | Revisão automatizada linha a linha, com a IA conectada | Apache 2.0 |
| Guias por tecnologia | 11 guias próprios (Supabase, Firebase, Next.js, front sem servidor, Node.js, Python, Django, PHP, IA, pagamentos e sessões), usados pela IA na leitura e na segunda leitura | PolyForm Shield |

As vulnerabilidades de bibliotecas não vêm de uma lista gravada na ferramenta: a cada
auditoria, as versões do projeto são consultadas direto na base OSV, que reúne os avisos do
GitHub, do PyPI, do Go, do RustSec e de outras fontes, com atualização contínua. Assim, uma
falha publicada hoje já aparece na auditoria de hoje.

A metodologia completa, com as fases e onde cada parte está no código, está em
[docs/metodologia.md](docs/metodologia.md).

## Relatório

<img src="docs/img/relatorio.png" alt="Relatório em PDF: capa, sumário executivo com o plano de correção e uma falha" width="100%">

| Formato | Para quê |
| --- | --- |
| PDF completo | Capa, sumário com o plano, cada falha com o trecho destacado e uma tabela única de bibliotecas |
| PDF, resumo executivo | Uma ou duas páginas para quem decide: risco, plano com horas e o que a auditoria não cobre |
| DOCX | Editável no Word e no Google Docs |
| HTML | O mesmo relatório completo, abre no navegador e funciona no celular |
| Markdown | Para colar em issue, wiki ou pull request |
| SARIF | Para o GitHub code scanning e pipelines de CI |
| CSV | Para abrir em planilha |
| findings.json | Dados estruturados, na estrutura de um relatório de teste de intrusão |

Todos seguem a mesma ordem: sumário executivo, escopo e metodologia, superfície mapeada,
resumo das vulnerabilidades, cadeia de ataque, evidências e recomendações, testes sem
exploração confirmada, plano de remediação priorizado e conclusão. Para que a sua empresa
apareça na capa como responsável pela avaliação, defina `OPENKLOCK_REPORT_COMPANY`.

## Desempenho

Os números ficam em [docs/desempenho.md](docs/desempenho.md), com o detalhe de cada caso, e
qualquer pessoa reproduz com `python scripts/benchmark.py`. Medição da versão 1.3.0, sem IA:

| Medição | Resultado |
| --- | --- |
| Casos rotulados (par vulnerável e seguro para cada falha) | 14 de 14 falhas encontradas; 2 de 13 arquivos seguros com alarme |
| [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) | 5 de 7 falhas documentadas encontradas |
| [OWASP NodeGoat](https://github.com/OWASP/NodeGoat) | 4 de 5 falhas documentadas encontradas |
| [DVWA](https://github.com/digininja/DVWA) | 5 de 6 falhas documentadas encontradas |

O que não é encontrado fica registrado na página de desempenho, para orientar as próximas
versões.

## Usar como skill

A metodologia do OpenKlock também existe como skill, para rodar dentro do seu assistente
de código (Claude Code, Cursor, Codex, OpenCode e outros que aceitam o formato de Agent
Skills). Está em [skills/openklock](skills/openklock).

```bash
npx skills add https://github.com/igordoin/openklock --skill openklock
```

Ou copie a pasta `skills/openklock` para a pasta de skills do seu assistente (no Claude
Code, `~/.claude/skills/`). Depois, peça: "faça uma auditoria de segurança deste projeto".

| | Ferramenta (Docker) | Skill |
| --- | --- | --- |
| Onde roda | No seu computador, com interface no navegador | Dentro do assistente de código que você já usa |
| Precisa de IA | Não. A IA é opcional e melhora o resultado | Sim, é o próprio assistente que lê o código |
| Ferramentas determinísticas | Opengrep, Trivy, gitleaks, bases OSV, KEV e EPSS | Usa o findings.json da ferramenta, quando existe |
| Resultado | Painel, relatório em PDF, Word, HTML, SARIF e mais | Arquivos Markdown e findings.json no projeto |
| Para quem | Quem quer auditar sem configurar nada | Quem já trabalha com assistente de código |

As duas se completam: rode a ferramenta para as camadas determinísticas e a skill para a
leitura aprofundada no assistente.

## Linha de comando e CI

A mesma auditoria roda sem a interface, com código de saída próprio para bloquear um
pipeline (0 sem achados a partir do limite, 2 com achados, 1 em caso de erro).

```bash
# auditar a pasta atual e falhar se houver achado alto ou crítico
python -m backend.cli review . --fail-on high --sarif openklock.sarif

# só o que mudou em relação a main
python -m backend.cli review . --base main --confirmed-only
```

O passo a passo para GitHub Actions, com envio do SARIF para o code scanning, está em
[docs/ci.md](docs/ci.md). Todas as variáveis de configuração estão descritas no
[.env.example](.env.example).

## Privacidade e segurança

**O que sai da sua máquina**

- Sem IA, o código não sai. A análise de dependências envia somente nomes e versões de
  pacotes à base pública OSV, e os CVE encontrados são consultados nas bases EPSS e CISA KEV.
  O Opengrep e o Trivy rodam na máquina, sem baixar regras nem enviar nada.
- Com IA, os arquivos selecionados vão ao provedor que você escolheu. Chaves e tokens
  encontrados no código são censurados antes do envio.
- Com Ollama, nada é enviado para fora.

**Como a ferramenta se protege**

- Atende somente na própria máquina. A porta é publicada em `127.0.0.1`.
- O conteúdo dos arquivos é tratado como dado: instruções escritas no código auditado não
  mudam o comportamento da análise.
- O clone aceita apenas https, sem hooks, sem links simbólicos e sem acesso a endereços
  internos. O arquivo .zip é extraído com proteção contra caminhos fora da pasta e bombas
  de compressão.
- A interface recusa requisições de outros sites e não carrega nenhum recurso externo.
- O código enviado é apagado ao fim da auditoria, e o contêiner roda sem privilégios.

Para relatar uma falha no próprio OpenKlock, veja [SECURITY.md](SECURITY.md).

<details>
<summary><b>Limites conhecidos</b></summary>

- Sem IA, parte do resultado é indício. A busca por padrões tem falso positivo, e por isso
  o painel e o relatório separam o que foi confirmado do que precisa de revisão.
- A auditoria lê código, não executa a aplicação nem testa o sistema no ar. Falhas que só
  aparecem em execução ficam para um teste de intrusão.
- A IA lê um número limitado de arquivos por execução (15, 40 ou 120, conforme a
  profundidade). Os demais passam só pela busca por padrões.
- A análise de dependências precisa de acesso à internet.
- É uma análise pontual: alterações feitas depois só são verificadas numa nova auditoria.
- Uma ferramenta automatizada reduz o risco e organiza a correção, mas não substitui um
  teste de intrusão conduzido por especialistas.

</details>

## Uso responsável

O OpenKlock existe para encontrar e corrigir falhas em código próprio, ou de quem autorizou
a avaliação. Ele apenas lê o código: não executa o projeto, não altera arquivos e não faz
requisições a sistemas no ar. Toda auditoria exige a confirmação de autorização, que fica
registrada no relatório.

## Contribuir

```bash
pip install -r requirements-dev.txt
pytest
```

Os testes não usam rede nem chave de IA. O guia está em [CONTRIBUTING.md](CONTRIBUTING.md),
e as mudanças de cada versão, em [CHANGELOG.md](CHANGELOG.md).

## Referências e créditos

A metodologia e os textos do OpenKlock são próprios, escritos em português. Duas
referências abertas inspiraram as camadas da versão 1.2, sem cópia de texto:

- [security-audit-skill](https://github.com/cloudflare/security-audit-skill), da
  Cloudflare (licença MIT): a ideia de mapear o projeto antes de caçar falhas, registrar a
  cobertura, contestar cada achado com um agente diferente de quem o encontrou e conferir
  os registros antes do relatório.
- O trabalho aberto do time de Product Security da Red Hat, com a biblioteca prodsec-skills
  e o módulo agentic-threat-modeling: a ideia de guias de revisão por tecnologia e de modelo
  de ameaças feito a partir do código.

## Autoria

Criado e mantido por **Igor Doin**, pesquisador de cibersegurança e autor de livros sobre
cibersegurança e inteligência artificial.
[GitHub](https://github.com/igordoin) · igordoin@gmail.com

Se o OpenKlock ajudou você a encontrar uma falha antes de publicar, uma estrela no
repositório ajuda outras pessoas a encontrá-lo.

## Licença

O OpenKlock é gratuito e tem o código-fonte público, sob a licença
[PolyForm Shield 1.0.0](LICENSE). Em resumo, não é um texto jurídico:

- **Pode:** usar para auditar os seus projetos e os da sua empresa, estudar o código,
  modificar e compartilhar, inclusive dentro de empresas e em projetos comerciais seus.
- **Não pode:** vender o OpenKlock nem oferecer um produto ou serviço que concorra com ele
  ou com o que o autor oferece usando o OpenKlock, mesmo de graça.
- **Uso fora dessas condições:** fale com igordoin@gmail.com.

Por ter essa restrição, o OpenKlock é "código-fonte disponível" (source available) e não
"código aberto" no sentido da Open Source Initiative. O texto que vale é o do arquivo
[LICENSE](LICENSE).

As ferramentas externas são executadas como programas separados e mantêm as próprias
licenças: Opengrep (LGPL 2.1), Trivy (Apache 2.0), gitleaks (MIT) e open-code-review
(Apache 2.0). A imagem Docker as inclui sem modificação, e o código de cada uma está no
repositório oficial indicado em [Ferramentas usadas](#ferramentas-usadas). As fontes Archivo
e JetBrains Mono são distribuídas sob a SIL Open Font License.
