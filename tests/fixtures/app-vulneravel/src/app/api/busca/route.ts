import { NextResponse } from "next/server";
import { Pool } from "pg";

const pool = new Pool({ connectionString: process.env.DATABASE_URL });

export async function GET(req: Request) {
  const { searchParams } = new URL(req.url);
  const termo = searchParams.get("q") ?? "";

  const resultado = await pool.query(
    `SELECT id, nome, preco FROM produtos WHERE nome ILIKE '%${termo}%' ORDER BY nome`
  );

  return NextResponse.json(resultado.rows);
}
