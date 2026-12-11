"use client";

import { useEffect, useState } from "react";
import { supabaseAdmin } from "@/lib/supabaseAdmin";

export default function Admin() {
  const [pedidos, setPedidos] = useState<any[]>([]);
  const isAdmin = typeof window !== "undefined" && localStorage.getItem("isAdmin") === "true";

  useEffect(() => {
    if (!isAdmin) return;
    supabaseAdmin.from("pedidos").select("*").then(({ data }) => setPedidos(data ?? []));
  }, [isAdmin]);

  if (!isAdmin) {
    return <p>Acesso restrito.</p>;
  }

  return (
    <main>
      <h1>Pedidos</h1>
      <table>
        <tbody>
          {pedidos.map((p) => (
            <tr key={p.id}>
              <td>{p.id}</td>
              <td>{p.endereco}</td>
              <td>{p.total}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </main>
  );
}
