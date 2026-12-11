# Política de segurança

## Relatar uma vulnerabilidade no OpenKlock

Não abra uma issue pública. Envie os detalhes para **igordoin@gmail.com**, com descrição,
passos para reproduzir, impacto e versão afetada. Se preferir, use o relato privado de
vulnerabilidades do GitHub: na aba **Security** do repositório, clique em **Report a
vulnerability**. Nos dois casos, só o mantenedor vê o relato. A resposta costuma sair em
até 5 dias úteis.

As correções são feitas sobre a versão mais recente.

## Uso responsável

O OpenKlock apenas lê o código indicado: não executa o projeto, não altera arquivos e não
faz requisições a sistemas no ar. Use-o somente em código próprio ou com autorização
explícita de quem responde por ele.

## Como o OpenKlock se protege

O OpenKlock recebe material que não controla: repositórios, arquivos .zip e respostas de
modelos de IA. As proteções abaixo vêm ligadas.

Acesso

- Atende somente na própria máquina. O `docker-compose.yml` publica a porta em `127.0.0.1`
  e o `python -m backend` escuta em `127.0.0.1`.
- Nomes de host desconhecidos são recusados, o que impede ataques de DNS rebinding.
- Requisições de escrita vindas de outro site são recusadas. Não há CORS.
- Com `OPENKLOCK_AUTH_TOKEN` definido, a interface e a API exigem o token, guardado em
  cookie restrito, e as tentativas de login são limitadas.
- A interface não carrega nenhum recurso externo e monta a tela sem interpretar HTML vindo
  dos dados.

Chaves e segredos

- A chave de IA informada pela tela fica só na memória do processo. Não é gravada em disco,
  não aparece em log e nenhuma rota a devolve.
- O token de repositório privado é usado só no clone, por variável de ambiente do git, e
  não é gravado.
- Chaves e tokens encontrados no código auditado são censurados antes de ir para a IA, para
  o motor open-code-review e para o relatório.

Código auditado

- O clone aceita apenas https, não executa hooks, não segue links simbólicos e não alcança
  endereços internos. Para clonar de um servidor Git da rede da empresa, existe
  `OPENKLOCK_ALLOW_PRIVATE=1`.
- O arquivo .zip é extraído com proteção contra caminhos fora da pasta, links simbólicos e
  bombas de compressão.
- O conteúdo dos arquivos é tratado como dado. Instruções escritas no código auditado não
  mudam o comportamento da análise, e o trecho de evidência sai sempre do arquivo real.
- O código clonado ou enviado é apagado ao fim da auditoria.

Contêiner

- A imagem roda com usuário sem privilégios e sem ganho de privilégios.

## Antes de expor em rede

O OpenKlock foi feito para rodar na máquina de quem o usa. Para acessar de outro
computador:

1. Defina `OPENKLOCK_AUTH_TOKEN` com um valor longo e aleatório.
2. Liste em `OPENKLOCK_ALLOWED_HOSTS` os nomes ou IPs pelos quais ele será acessado.
3. Coloque um proxy com HTTPS na frente.

Uma instância aberta permite que qualquer pessoa leia os relatórios guardados e use a sua
chave de IA.
