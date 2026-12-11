"use client";

import { marked } from "marked";

type Avaliacao = { id: number; autor: string; texto: string };

export function Avaliacoes({ itens }: { itens: Avaliacao[] }) {
  return (
    <ul>
      {itens.map((a) => (
        <li key={a.id}>
          <strong>{a.autor}</strong>
          <div dangerouslySetInnerHTML={{ __html: marked(a.texto) as string }} />
        </li>
      ))}
    </ul>
  );
}
