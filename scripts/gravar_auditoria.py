#!/usr/bin/env python3
"""Grava uma auditoria real e gera uma página estática que a reproduz.

Audita de verdade a pasta indicada (sem IA, nada é enviado para fora), grava as respostas
e os eventos da execução e embute tudo em um único arquivo HTML: interface, estilos,
fontes e dados. A página não fala com nenhum servidor e não roda auditorias novas. Ela
mostra a execução gravada, etapa por etapa, como aconteceu, e o painel com os achados.

Serve para publicar o resultado de uma auditoria real em uma página estática sem expor
uma instância do OpenKlock.

Uso:  python scripts/gravar_auditoria.py PASTA [saida.html] [--dono "Nome"]
      padrão da saída: auditoria.html
"""

from __future__ import annotations

import base64
import json
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
FRONT = RAIZ / "frontend"

CSP = ("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
       "font-src data:; img-src data:; base-uri 'none'; form-action 'none'")


def gravar(pasta: Path, dono: str = "") -> dict:
    """Audita a pasta e devolve os dados que a página reproduz."""
    pasta = pasta.resolve()
    if not pasta.is_dir():
        raise SystemExit(f"pasta não encontrada: {pasta}")
    os.environ["OPENKLOCK_AI_PROVIDER"] = "rules"       # sem IA: nada é enviado para fora
    for nome in ("OPENKLOCK_DB", "OPENKLOCK_AUTH_TOKEN"):
        os.environ.pop(nome, None)
    os.environ["OPENKLOCK_RUNS"] = tempfile.mkdtemp(prefix="openklock-gravacao-")
    # A pasta entra como "pasta deste computador": a área de trabalho passa a ser a pasta
    # que a contém, como faria quem roda o OpenKlock com OPENKLOCK_WORKSPACE.
    os.environ["OPENKLOCK_WORKSPACE"] = str(pasta.parent)
    sys.path.insert(0, str(RAIZ))
    from fastapi.testclient import TestClient

    from backend.main import app

    with TestClient(app, base_url="http://localhost") as c:
        saude = c.get("/api/health").json()
        meta = c.get("/api/meta").json()
        r = c.post("/api/review", json={
            "source": {"kind": "local", "path": pasta.name}, "owner": dono or pasta.name,
            "authorized": True, "depth": "completa"})
        r.raise_for_status()
        sid = r.json()["scan_id"]
        eventos: list[dict] = []
        with c.websocket_connect(f"ws://localhost/ws/scan/{sid}") as ws:
            while True:
                ev = ws.receive_json()
                if ev.get("type") == "end":
                    break
                eventos.append(ev)
        scan = c.get(f"/api/scan/{sid}").json()
        resumo = next(x for x in c.get("/api/scans").json() if x["id"] == sid)
    shutil.rmtree(os.environ["OPENKLOCK_RUNS"], ignore_errors=True)
    # Nada desta máquina vai para a página: caminho da área de trabalho e execuções.
    saude.setdefault("review", {})["workspace"] = ""
    saude["running"] = 0
    return {"saude": saude, "meta": meta, "pasta_pai": str(pasta.parent),
            "execucoes": {sid: {"scan": scan, "eventos": eventos, "resumo": resumo}},
            "gravacao": sid}


def json_para_script(dados: dict) -> str:
    """JSON seguro para ficar dentro de <script>: nenhum '<' e nenhum separador de linha
    que o JavaScript trate de forma diferente do JSON."""
    texto = json.dumps(dados, ensure_ascii=False, separators=(",", ":"))
    barra_u = "\\" + "u"
    texto = texto.replace("<", barra_u + "003c")
    for codigo in (0x2028, 0x2029):
        texto = texto.replace(chr(codigo), barra_u + format(codigo, "04x"))
    # Caminhos desta máquina não interessam a quem vê a página.
    return texto.replace(str(RAIZ) + "/", "").replace(str(RAIZ), ".")


def css_embutido() -> str:
    css = (FRONT / "app.css").read_text(encoding="utf-8")

    def fonte(m: re.Match) -> str:
        dados = (FRONT / m.group(1)).read_bytes()
        return "url(data:font/woff2;base64," + base64.b64encode(dados).decode("ascii") + ")"

    css = re.sub(r"url\((fonts/[A-Za-z0-9._-]+\.woff2)\)", fonte, css)
    if "</style" in css.lower():
        raise SystemExit("app.css não pode conter o fechamento de <style>")
    return css


def montar(dados: dict) -> str:
    html = (FRONT / "index.html").read_text(encoding="utf-8")
    js = (FRONT / "app.js").read_text(encoding="utf-8")
    if "</script" in js.lower():
        raise SystemExit("app.js não pode conter o fechamento de <script>")

    folha = '<link rel="stylesheet" href="/static/app.css">'
    script = '<script src="/static/app.js" defer></script>'
    if folha not in html or script not in html:
        raise SystemExit("frontend/index.html mudou: ajuste scripts/gravar_auditoria.py")
    html = html.replace(
        folha,
        f'<meta http-equiv="Content-Security-Policy" content="{CSP}">\n'
        f"<style>\n{css_embutido()}\n</style>")
    html = html.replace(
        script,
        "<script>window.OPENKLOCK_ESTATICO = " + json_para_script(dados) + ";</script>\n"
        "<script>\n" + js + "\n</script>")
    return html.replace("<title>OpenKlock</title>", "<title>OpenKlock, auditoria gravada</title>")


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    dono = ""
    if "--dono" in args:
        k = args.index("--dono")
        dono = args[k + 1] if k + 1 < len(args) else ""
        del args[k:k + 2]
    if not args:
        print(__doc__.strip().splitlines()[-2].strip())
        return 1
    pasta = Path(args[0])
    saida = Path(args[1] if len(args) > 1 else "auditoria.html")
    dados = gravar(pasta, dono)
    pai = dados.pop("pasta_pai")
    pagina = montar(dados).replace(pai + "/", "").replace(pai, ".")
    saida.write_text(pagina, encoding="utf-8")
    for sid, ex in dados["execucoes"].items():
        print(f"gravada: {ex['resumo'].get('target', sid)}  "
              f"({len(ex['scan'].get('findings', []))} achados, {len(ex['eventos'])} eventos)")
    print(f"{saida}  {len(pagina.encode('utf-8')) / 1024:.0f} KB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
