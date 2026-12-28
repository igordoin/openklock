## O que a medição já mudou

Na versão 1.2.0, a primeira rodada desta medição encontrou 0 das 6 falhas documentadas do
DVWA. O motivo: as regras de PHP só reconheciam o dado da requisição quando ele era usado
direto no ponto sensível, e o DVWA (como muito código PHP real) guarda o valor numa
variável antes. Foram acrescentadas regras de rastreamento do dado (do `$_GET` e afins até
a consulta, o comando, a página, o redirecionamento e o upload) e a medição foi refeita.
A medição também mostrou que um achado agrupado guardava só as 30 primeiras ocorrências; o limite passou para 200. Pelo mesmo caminho entraram duas regras de JavaScript (sanitização do Angular desligada e
escape automático de templates desligado). As falhas que continuam sem ser encontradas
ficam registradas acima, para orientar as próximas versões.
