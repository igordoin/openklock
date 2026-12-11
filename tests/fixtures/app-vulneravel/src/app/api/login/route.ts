import { NextResponse } from "next/server";
import jwt from "jsonwebtoken";
import { Pool } from "pg";

const pool = new Pool({ connectionString: process.env.DATABASE_URL });

export async function POST(req: Request) {
  try {
    const { email, senha } = await req.json();
    console.log("tentativa de login", email, senha);

    const { rows } = await pool.query("SELECT * FROM usuarios WHERE email = $1", [email]);
    const usuario = rows[0];

    if (!usuario || usuario.senha !== senha) {
      return NextResponse.json({ erro: "credenciais invalidas" }, { status: 401 });
    }

    const token = jwt.sign({ id: usuario.id, papel: usuario.papel }, process.env.JWT_SECRET!);
    return NextResponse.json({ token, usuario });
  } catch (e: any) {
    return NextResponse.json({ erro: e.message, stack: e.stack }, { status: 500 });
  }
}

export async function GET(req: Request) {
  const token = req.headers.get("authorization")?.replace("Bearer ", "") ?? "";
  const dados = jwt.decode(token) as any;
  return NextResponse.json({ logado: !!dados, papel: dados?.papel });
}
