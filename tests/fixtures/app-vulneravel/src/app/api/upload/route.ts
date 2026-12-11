import { NextResponse } from "next/server";
import { writeFile } from "fs/promises";
import path from "path";

export async function POST(req: Request) {
  const form = await req.formData();
  const arquivo = form.get("arquivo") as File;

  const bytes = Buffer.from(await arquivo.arrayBuffer());
  const destino = path.join(process.cwd(), "public", "uploads", arquivo.name);
  await writeFile(destino, bytes);

  return NextResponse.json({ url: `/uploads/${arquivo.name}` });
}
