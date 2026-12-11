import { supabase } from "@/lib/supabase";
import { Avaliacoes } from "@/components/Avaliacoes";

export default async function Produto({ params }: { params: { id: string } }) {
  const { data: produto } = await supabase
    .from("produtos")
    .select("*")
    .eq("id", params.id)
    .single();

  const { data: avaliacoes } = await supabase
    .from("avaliacoes")
    .select("id, autor, texto")
    .eq("produto_id", params.id);

  return (
    <main>
      <h1>{produto?.nome}</h1>
      <div dangerouslySetInnerHTML={{ __html: produto?.descricao ?? "" }} />
      <Avaliacoes itens={avaliacoes ?? []} />
    </main>
  );
}
