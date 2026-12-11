import { NextResponse } from "next/server";
import { supabase } from "@/lib/supabase";

// Detalhe de um pedido, usado na tela "Meus pedidos".
export async function GET(_req: Request, { params }: { params: { id: string } }) {
  const { data, error } = await supabase
    .from("pedidos")
    .select("*")
    .eq("id", params.id)
    .single();

  if (error) {
    return NextResponse.json({ erro: error.message }, { status: 500 });
  }
  return NextResponse.json(data);
}
