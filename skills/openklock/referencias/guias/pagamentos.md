---
id: pagamentos
titulo: Pagamentos (Stripe, Mercado Pago e afins)
aplica: pagamentos
---
Em pagamentos, a regra é simples: o servidor decide o valor e o servidor confirma o
pagamento. Tudo que vem do navegador é sugestão.

- **Valor enviado pelo cliente.** Criar a cobrança com `amount` ou `price` recebido do front permite pagar R$ 0,01 por qualquer produto. O servidor busca o preço pelo id do produto.
- **Confirmação pela tela de retorno.** Liberar o pedido porque o usuário voltou para `/sucesso` não prova pagamento. A liberação vem do webhook do provedor.
- **Webhook sem verificação de assinatura.** O endpoint de webhook confere a assinatura (`stripe.webhooks.constructEvent` com o segredo do webhook, ou o cabeçalho equivalente do Mercado Pago). Sem isso, qualquer um simula um pagamento aprovado.
- **Webhook processado duas vezes.** Provedores reenviam eventos. Guarde o id do evento e ignore repetidos.
- **Chave secreta no front ou no repositório.** `sk_live_`, `rk_live_` e tokens de acesso de produção ficam só no servidor e no gerenciador de segredos.
- **Cupom sem limite.** Cupons sem conferência de validade, de uso por conta e de uso total são usados indefinidamente.
- **Créditos e saldo alteráveis pelo usuário.** Campos de saldo, créditos ou plano gravados pelo cliente, direto no banco ou por API sem checagem.
- **Assinatura sem conferência de status.** Recursos pagos que só olham se existe um registro de assinatura, sem conferir status ativo e data de fim.
