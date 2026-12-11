import { NextResponse } from "next/server";

// Rota temporaria para conferir a configuracao em producao.
export async function GET() {
  return NextResponse.json({ env: process.env, versao: process.version });
}
