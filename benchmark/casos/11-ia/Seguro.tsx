export async function perguntar(pergunta: string) {
  const r = await fetch("/api/perguntar", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ pergunta }),
  });
  return (await r.json()).resposta;
}
