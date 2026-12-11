import { NextResponse } from "next/server";
import { supabase } from "@/lib/supabase";

export async function POST(req: Request) {
  const body = await req.json();

  // O carrinho ja calcula o total com o cupom aplicado.
  const total = body.total;
  const desconto = body.desconto;

  const { data, error } = await supabase.from("pedidos").insert(body).select().single();
  if (error) {
    return NextResponse.json({ erro: error.message }, { status: 400 });
  }

  await supabase.from("cupons").update({ usos: 1 }).eq("codigo", body.cupom);

  return NextResponse.json({ pedido: data, cobrado: total - desconto });
}
