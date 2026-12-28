---
id: ia-llm
titulo: Recursos de IA (LLM)
aplica: ia
---
Quando a aplicação usa um modelo de linguagem, o texto do usuário passa a fazer parte das
instruções do modelo. Isso cria uma fronteira de confiança nova, que a maioria dos
projetos não trata.

- **Chave do provedor no navegador.** Chamadas a OpenAI, Anthropic, Gemini e afins feitas do front expõem a chave, e qualquer visitante passa a usar a sua conta. As chamadas vão por uma função no servidor.
- **Prompt injection direto.** Texto do usuário concatenado ao prompt de sistema pode mudar o comportamento do modelo. Mantenha as instruções separadas (mensagem de sistema) e trate a entrada como dado.
- **Prompt injection indireto.** Páginas, documentos, e-mails e resultados de busca lidos pelo modelo podem conter instruções escondidas. Conteúdo externo entra delimitado e nunca com poder de acionar ferramentas sozinho.
- **Ferramentas com poder demais.** Funções que o modelo pode chamar (enviar e-mail, consultar banco, executar código) precisam de lista fechada, parâmetros validados e confirmação humana para ações irreversíveis.
- **Saída do modelo usada sem validação.** Resposta do modelo inserida como HTML, usada em SQL, em comando de sistema ou como URL repete as falhas clássicas, agora com o modelo no meio.
- **Prompt de sistema com segredos.** Instruções do sistema podem ser extraídas por conversa. Não coloque chaves, regras de preço ou dados internos nelas.
- **Dados de outros usuários no contexto.** Busca em base vetorial ou histórico sem filtrar pelo dono pode trazer documentos de outra pessoa para a resposta.
- **Custo sem limite.** Rotas de chat sem rate limit, sem limite de tamanho da entrada e sem `max_tokens` permitem que alguém gaste o seu crédito.
- **Registro de conversas.** Logs com prompts completos podem guardar dados pessoais; defina retenção e mascaramento.
