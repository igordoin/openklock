# Desempenho do OpenKlock

Medição da versão 1.2.0, sem IA. Para reproduzir: `python scripts/benchmark.py --apps <pasta com as aplicações clonadas>`.

Os números abaixo são do modo sem IA, que qualquer pessoa reproduz sem custo. Com IA conectada, a leitura do código e a segunda leitura tendem a confirmar mais falhas e a derrubar alarmes; essa medição depende do modelo usado e fica a cargo de quem roda.

## Casos rotulados

Cada falha tem um par: um arquivo vulnerável e a versão corrigida do mesmo código. O gabarito está em `benchmark/gabarito.json`. Os casos foram escritos antes da medição e não foram ajustados para coincidir com as regras.

- **Falhas encontradas:** 14 de 14
- **Arquivos seguros com alarme (falso positivo):** 2 de 13
- **Tempo:** 5.1 s

| Falha | Arquivo | Resultado |
| --- | --- | --- |
| Chave secreta da Stripe no código | `01-segredos/vulneravel.js` | encontrada, confirmada |
| Tabela sem Row Level Security | `02-supabase/supabase/migrations/20260101_pedidos.sql` | encontrada, confirmada |
| JWT lido sem verificar a assinatura | `03-autenticacao/vulneravel.js` | encontrada, como indício |
| SQL montado com f-string | `04-injecao/vulneravel.py` | encontrada, confirmada |
| Comando de sistema com dado da requisição | `04-injecao/comando_vulneravel.js` | encontrada, como indício |
| HTML do usuário renderizado sem sanitização | `05-xss/Vulneravel.jsx` | encontrada, como indício |
| CORS refletindo qualquer origem com credenciais | `06-cors/vulneravel.js` | encontrada, como indício |
| Requisição do servidor para URL do usuário | `07-ssrf/vulneravel.js` | encontrada, como indício |
| Upload sem limite de tamanho e tipo, em pasta pública | `08-upload/vulneravel.js` | encontrada, como indício |
| Pilha de erro devolvida ao cliente | `09-erros/vulneravel.js` | encontrada, como indício |
| Chave de IA usada no navegador | `11-ia/Vulneravel.tsx` | encontrada, confirmada |
| Preço aceito do cliente | `13-logica/vulneravel.js` | encontrada, como indício |
| Modo debug ligado | `14-build/vulneravel/settings.py` | encontrada, confirmada |
| ALLOWED_HOSTS com curinga | `14-build/vulneravel/settings.py` | encontrada, como indício |

Alarmes nos arquivos seguros:

- `07-ssrf/seguro.js`: Requisição do servidor para URL controlada pelo usuário
- `14-build/seguro/settings.py`: Cabeçalhos de segurança não configurados

## Aplicações vulneráveis de propósito

Aplicações mantidas pela comunidade para treinamento, com falhas documentadas pelos próprios mantenedores. A lista de falhas conferidas está em `benchmark/apps.json`. Estas aplicações têm muito mais falhas do que as listadas; a medição cobre as que foram localizadas e conferidas no código.

| Aplicação | Commit | Arquivos | Achados | Falhas documentadas encontradas | Tempo |
| --- | --- | --- | --- | --- | --- |
| [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) | `2ce4a9b` | 1.205 | 42 (27 confirmados) | 5 de 7 | 20.7 s |
| [OWASP NodeGoat](https://github.com/OWASP/NodeGoat) | `c5cb68a` | 89 | 31 (27 confirmados) | 4 de 5 | 7.6 s |
| [DVWA](https://github.com/digininja/DVWA) | `5c41a21` | 241 | 10 (1 confirmados) | 5 de 6 | 6.9 s |

### OWASP Juice Shop

| Falha documentada | Arquivo | Resultado |
| --- | --- | --- |
| SQL injection no login | `routes/login.ts` | encontrada |
| SQL injection na busca de produtos | `routes/search.ts` | encontrada |
| Chave privada RSA no código | `lib/insecurity.ts` | encontrada |
| SSRF no envio de imagem por URL | `routes/profileImageUrlUpload.ts` | encontrada |
| Execução de código no pedido B2B | `routes/b2bOrder.ts` | não encontrada |
| Redirecionamento aberto | `routes/redirect.ts` | não encontrada |
| XSS na busca (sanitização desligada) | `frontend/src/app/search-result/search-result.component.ts` | encontrada |

### OWASP NodeGoat

| Falha documentada | Arquivo | Resultado |
| --- | --- | --- |
| eval com dado da requisição (injeção no servidor) | `app/routes/contributions.js` | encontrada |
| NoSQL injection com $where | `app/data/allocations-dao.js` | encontrada |
| Redirecionamento aberto | `app/routes/index.js` | encontrada |
| SSRF na pesquisa de ações | `app/routes/research.js` | não encontrada |
| Escape automático de templates desligado | `server.js` | encontrada |

### DVWA

| Falha documentada | Arquivo | Resultado |
| --- | --- | --- |
| SQL injection | `vulnerabilities/sqli/source/low.php` | encontrada |
| Injeção de comando | `vulnerabilities/exec/source/low.php` | encontrada |
| XSS refletido | `vulnerabilities/xss_r/source/low.php` | encontrada |
| Inclusão de arquivo | `vulnerabilities/fi/index.php` | não encontrada |
| Upload sem validação | `vulnerabilities/upload/source/low.php` | encontrada |
| Redirecionamento aberto | `vulnerabilities/open_redirect/source/low.php` | encontrada |

## O que a medição já mudou

Na versão 1.2.0, a primeira rodada desta medição encontrou 0 das 6 falhas documentadas do
DVWA. O motivo: as regras de PHP só reconheciam o dado da requisição quando ele era usado
direto no ponto sensível, e o DVWA (como muito código PHP real) guarda o valor numa
variável antes. Foram acrescentadas regras de rastreamento do dado (do `$_GET` e afins até
a consulta, o comando, a página, o redirecionamento e o upload) e a medição foi refeita.
A medição também mostrou que um achado agrupado guardava só as 30 primeiras ocorrências; o limite passou para 200. Pelo mesmo caminho entraram duas regras de JavaScript (sanitização do Angular desligada e
escape automático de templates desligado). As falhas que continuam sem ser encontradas
ficam registradas acima, para orientar as próximas versões.

## Limites desta medição

- Os casos rotulados são poucos e cobrem um exemplo por tipo de falha. Servem para acompanhar a evolução entre versões, não como taxa geral de acerto.
- Nas aplicações, só as falhas listadas no `apps.json` contam. Achados fora da lista não são classificados como acerto ou erro.
- A análise de dependências consulta bases públicas na hora da auditoria; o resultado dela muda conforme novos avisos são publicados e fica fora desta medição.
