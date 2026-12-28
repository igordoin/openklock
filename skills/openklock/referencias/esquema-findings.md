# Esquema do findings.json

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
