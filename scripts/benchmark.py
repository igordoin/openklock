"""Comparação de desempenho do OpenKlock, com resultado publicado em docs/desempenho.md.

Duas medições, as duas reproduzíveis:

  1. Casos rotulados (benchmark/casos): cada falha tem um par vulnerável e seguro, e o
     gabarito (benchmark/gabarito.json) diz onde a falha deve ser apontada. Mede quantas
     falhas são encontradas e quantos alarmes aparecem nos arquivos seguros.
  2. Aplicações vulneráveis de propósito (benchmark/apps.json): OWASP Juice Shop, OWASP
     NodeGoat e DVWA, clonadas no commit indicado. Mede quantas das falhas documentadas
     pelos mantenedores são apontadas.

Uso:
  python scripts/benchmark.py                      # casos rotulados
  python scripts/benchmark.py --apps /pasta/apps   # também as aplicações (já clonadas,
                                                   # uma pasta por app: juice-shop,
                                                   # NodeGoat, DVWA)
  python scripts/benchmark.py --saida docs/desempenho.md

Sem IA por padrão (OPENKLOCK_AI_PROVIDER=rules), para que qualquer pessoa reproduza o
resultado sem custo. Com uma IA configurada no ambiente, a medição vale para ela.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import tempfile
import time
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))

PASTAS_APPS = {"OWASP Juice Shop": "juice-shop", "OWASP NodeGoat": "NodeGoat",
               "DVWA": "DVWA"}


def _ambiente() -> None:
    base = Path(tempfile.mkdtemp(prefix="openklock-bench-"))
    os.environ.setdefault("OPENKLOCK_AI_PROVIDER", "rules")
    (base / "runs").mkdir(parents=True, exist_ok=True)
    os.environ["OPENKLOCK_RUNS"] = str(base / "runs")
    os.environ["OPENKLOCK_DB"] = str(base / "runs" / "bench.db")
    os.environ["OPENKLOCK_KEEP_CODE"] = "1"


async def _auditar(pasta: Path):
    from backend.models import Scan
    from backend.review.runner import run_review

    async def nada(_ev):
        return None
    scan = Scan(target=pasta.name, mode="review", profile="completa")
    inicio = time.time()
    await run_review(scan, nada, {"source": {"kind": "local", "path": str(pasta)},
                                  "authorized": True, "allow_any_path": True,
                                  "engine": "off"})
    return scan, time.time() - inicio


def _locais(f) -> list[tuple[str, int]]:
    locais = [(f.file, f.line or 0)]
    for l in f.locations or []:
        caminho, _, resto = l.split(" ")[0].rpartition(":")
        if resto.isdigit():
            locais.append((caminho, int(resto)))
    return locais


def _apontou(achados, esperado: dict, tol: int):
    for f in achados:
        if f.category not in esperado["categorias"]:
            continue
        for arq, linha in _locais(f):
            if arq == esperado["arquivo"] and abs(linha - esperado["linha"]) <= tol:
                return f
    return None


def medir_casos() -> dict:
    gab = json.loads((RAIZ / "benchmark" / "gabarito.json").read_text(encoding="utf-8"))
    scan, segundos = asyncio.run(_auditar(RAIZ / "benchmark" / "casos"))
    tol = gab["tolerancia_linhas"]
    linhas = []
    for e in gab["esperados"]:
        f = _apontou(scan.findings, e, tol)
        linhas.append({"falha": e["falha"], "arquivo": e["arquivo"], "achou": bool(f),
                       "confirmado": bool(f) and f.confidence.value == "confirmed",
                       "titulo": f.title if f else ""})
    seguros = set(gab["seguros"])
    alarmes = [{"arquivo": a, "titulo": f.title} for f in scan.findings
               for a, _l in _locais(f) if a in seguros]
    achou = sum(1 for l in linhas if l["achou"])
    return {"esperados": len(linhas), "encontrados": achou, "linhas": linhas,
            "seguros": len(seguros), "alarmes_em_seguros": alarmes,
            "arquivos_seguros_com_alarme": len({a["arquivo"] for a in alarmes}),
            "segundos": round(segundos, 1), "total_achados": len(scan.findings)}


def medir_apps(pasta_apps: Path) -> list[dict]:
    dados = json.loads((RAIZ / "benchmark" / "apps.json").read_text(encoding="utf-8"))
    tol = dados["tolerancia_linhas"]
    resultado = []
    for app in dados["apps"]:
        pasta = pasta_apps / PASTAS_APPS[app["nome"]]
        if not pasta.exists():
            print(f"[!] {app['nome']}: pasta {pasta} não encontrada, pulando",
                  file=sys.stderr)
            continue
        scan, segundos = asyncio.run(_auditar(pasta))
        linhas = []
        for e in app["falhas"]:
            f = _apontou(scan.findings, e, tol)
            linhas.append({"falha": e["falha"], "arquivo": e["arquivo"], "achou": bool(f),
                           "titulo": f.title if f else ""})
        resultado.append({"nome": app["nome"], "commit": app["commit"],
                          "repositorio": app["repositorio"], "segundos": round(segundos, 1),
                          "arquivos": scan.files_total, "achados": len(scan.findings),
                          "confirmados": sum(1 for f in scan.findings
                                             if f.confidence.value == "confirmed"),
                          "documentadas": len(linhas),
                          "encontradas": sum(1 for l in linhas if l["achou"]),
                          "linhas": linhas})
    return resultado


def para_markdown(casos: dict, apps: list[dict], versao: str, ia: str) -> str:
    L = ["# Desempenho do OpenKlock", "",
         f"Medição da versão {versao}, {ia}. Para reproduzir: "
         "`python scripts/benchmark.py --apps <pasta com as aplicações clonadas>`.", "",
         "Os números abaixo são do modo sem IA, que qualquer pessoa reproduz sem custo. "
         "Com IA conectada, a leitura do código e a segunda leitura tendem a confirmar mais "
         "falhas e a derrubar alarmes; essa medição depende do modelo usado e fica a cargo "
         "de quem roda.", "",
         "## Casos rotulados", "",
         "Cada falha tem um par: um arquivo vulnerável e a versão corrigida do mesmo código. "
         "O gabarito está em `benchmark/gabarito.json`. Os casos foram escritos antes da "
         "medição e não foram ajustados para coincidir com as regras.", "",
         f"- **Falhas encontradas:** {casos['encontrados']} de {casos['esperados']}",
         f"- **Arquivos seguros com alarme (falso positivo):** "
         f"{casos['arquivos_seguros_com_alarme']} de {casos['seguros']}",
         f"- **Tempo:** {casos['segundos']} s", "",
         "| Falha | Arquivo | Resultado |", "| --- | --- | --- |"]
    for l in casos["linhas"]:
        res = ("encontrada" + (", confirmada" if l["confirmado"] else ", como indício")
               if l["achou"] else "não encontrada")
        L.append(f"| {l['falha']} | `{l['arquivo']}` | {res} |")
    if casos["alarmes_em_seguros"]:
        L += ["", "Alarmes nos arquivos seguros:", ""]
        L += [f"- `{a['arquivo']}`: {a['titulo']}" for a in casos["alarmes_em_seguros"]]
    if apps:
        L += ["", "## Aplicações vulneráveis de propósito", "",
              "Aplicações mantidas pela comunidade para treinamento, com falhas documentadas "
              "pelos próprios mantenedores. A lista de falhas conferidas está em "
              "`benchmark/apps.json`. Estas aplicações têm muito mais falhas do que as "
              "listadas; a medição cobre as que foram localizadas e conferidas no código.", "",
              "| Aplicação | Commit | Arquivos | Achados | Falhas documentadas encontradas "
              "| Tempo |", "| --- | --- | --- | --- | --- | --- |"]
        for a in apps:
            L.append(f"| [{a['nome']}]({a['repositorio']}) | `{a['commit']}` | "
                     f"{a['arquivos']:,} | {a['achados']} ({a['confirmados']} confirmados) | "
                     f"{a['encontradas']} de {a['documentadas']} | {a['segundos']} s |"
                     .replace(",", "."))
        for a in apps:
            L += ["", f"### {a['nome']}", "", "| Falha documentada | Arquivo | Resultado |",
                  "| --- | --- | --- |"]
            for l in a["linhas"]:
                L.append(f"| {l['falha']} | `{l['arquivo']}` | "
                         f"{'encontrada' if l['achou'] else 'não encontrada'} |")
    notas = RAIZ / "benchmark" / "NOTAS.md"
    if notas.exists():
        L += ["", notas.read_text(encoding="utf-8").strip()]
    L += ["", "## Limites desta medição", "",
          "- Os casos rotulados são poucos e cobrem um exemplo por tipo de falha. Servem "
          "para acompanhar a evolução entre versões, não como taxa geral de acerto.",
          "- Nas aplicações, só as falhas listadas no `apps.json` contam. Achados fora da "
          "lista não são classificados como acerto ou erro.",
          "- A análise de dependências consulta bases públicas na hora da auditoria; o "
          "resultado dela muda conforme novos avisos são publicados e fica fora desta "
          "medição."]
    return "\n".join(L) + "\n"


def main() -> None:
    p = argparse.ArgumentParser(description="Comparação de desempenho do OpenKlock")
    p.add_argument("--apps", help="pasta com juice-shop, NodeGoat e DVWA já clonados")
    p.add_argument("--saida", help="grava o resultado em Markdown neste caminho")
    args = p.parse_args()
    _ambiente()
    from backend import __version__
    casos = medir_casos()
    apps = medir_apps(Path(args.apps)) if args.apps else []
    ia = ("sem IA" if os.environ.get("OPENKLOCK_AI_PROVIDER", "rules") == "rules"
          else "com IA (" + os.environ.get("OPENKLOCK_AI_PROVIDER", "") + ")")
    texto = para_markdown(casos, apps, __version__, ia)
    if args.saida:
        Path(args.saida).write_text(texto, encoding="utf-8")
        print(f"[=] resultado salvo em {args.saida}", file=sys.stderr)
    else:
        print(texto)
    print(json.dumps({"casos": {k: casos[k] for k in ("esperados", "encontrados",
                                                       "arquivos_seguros_com_alarme")},
                      "apps": [{k: a[k] for k in ("nome", "encontradas", "documentadas")}
                               for a in apps]}, ensure_ascii=False), file=sys.stderr)


if __name__ == "__main__":
    main()
