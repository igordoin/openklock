import { NextResponse } from "next/server";

// Busca o titulo de um link para montar a previa no chat de atendimento.
export async function GET(req: Request) {
  const { searchParams } = new URL(req.url);
  const url = searchParams.get("url");

  const resposta = await fetch(url!);
  const html = await resposta.text();
  const titulo = html.match(/<title>(.*?)<\/title>/i)?.[1] ?? "";

  return NextResponse.json({ titulo, tamanho: html.length });
}
