import { NextResponse } from "next/server";

export async function GET(req: Request) {
  const { searchParams } = new URL(req.url);
  const resposta = NextResponse.redirect(searchParams.get("voltar") ?? "/");
  resposta.cookies.delete("sessao");
  return resposta;
}
