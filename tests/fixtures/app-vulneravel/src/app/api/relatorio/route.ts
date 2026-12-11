import { NextResponse } from "next/server";
import { exec } from "child_process";
import { readFile } from "fs/promises";
import path from "path";

// Gera o PDF do relatorio de vendas do mes informado.
export async function POST(req: Request) {
  const body = await req.json();

  exec(`node scripts/relatorio.js --mes ${body.mes} --saida /tmp/relatorio.pdf`);

  return NextResponse.json({ ok: true });
}

// Baixa um relatorio ja gerado.
export async function GET(req: Request) {
  const { searchParams } = new URL(req.url);
  const conteudo = await readFile(path.join("/tmp/relatorios", searchParams.get("arquivo")!));
  return new Response(conteudo);
}
