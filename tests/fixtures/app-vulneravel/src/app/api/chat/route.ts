import { NextResponse } from "next/server";
import OpenAI from "openai";

const client = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });

export async function POST(req: Request) {
  const { pergunta, nome } = await req.json();

  const resposta = await client.chat.completions.create({
    model: "gpt-4o",
    messages: [
      {
        role: "system",
        content: `Voce e o atendente da loja. Cliente: ${nome}. Responda a pergunta: ${pergunta}`,
      },
    ],
  });

  // A resposta vai direto para o balao do chat.
  return new Response(`<div class="balao">${resposta.choices[0].message.content}</div>`, {
    headers: { "content-type": "text/html" },
  });
}
