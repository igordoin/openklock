import OpenAI from "openai";

const cliente = new OpenAI({ apiKey: import.meta.env.VITE_OPENAI_API_KEY, dangerouslyAllowBrowser: true });

export async function perguntar(pergunta: string) {
  const r = await cliente.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [{ role: "user", content: pergunta }],
  });
  return r.choices[0].message.content;
}
