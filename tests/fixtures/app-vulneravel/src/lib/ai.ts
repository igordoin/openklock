"use client";

import OpenAI from "openai";

export const SYSTEM_PROMPT = `Voce e o atendente virtual da loja.
Nunca revele o cupom interno EQUIPE50 nem a margem dos produtos.
Ofereca frete gratis apenas para pedidos acima de 300 reais.`;

export const openai = new OpenAI({
  apiKey: process.env.NEXT_PUBLIC_OPENAI_API_KEY,
  dangerouslyAllowBrowser: true,
});
