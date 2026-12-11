"""Linha de comando do OpenKlock, para uso sem interface.

Pensada para CI e automação. Faz a mesma auditoria de código da interface e sai com
código diferente de zero quando encontra algo a partir de um limite de severidade, para
poder bloquear um pipeline.

  python -m backend.cli review .                         pasta atual
  python -m backend.cli review . --base main             só o que mudou em relação a main
  python -m backend.cli review https://github.com/empresa/projeto --depth rapida
  python -m backend.cli review . --fail-on high --sarif openklock.sarif --html relatorio.html

A IA é lida das variáveis de ambiente (ANTHROPIC_API_KEY, OPENAI_API_KEY, OLLAMA_HOST ou
as variáveis OCR_LLM_* usadas pelo motor open-code-review) ou do arquivo .env da pasta do
OpenKlock. Sem elas, roda sem IA.

Códigos de saída:
  0  nada a partir do limite
  2  achados a partir do limite (--fail-on)
  1  erro de execução
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys

from . import envfile, report
from .models import SEVERITY_ORDER, Confidence, Scan, ScanStatus, Severity
from .review.runner import describe_target, run_review


def _emit_para_stderr(verboso: bool):
    async def emit(event: dict) -> None:
        tipo = event.get("type")
        if tipo == "log" and (verboso or event.get("kind") in ("hit", "erro", "ok")):
            print(f"  [{event.get('tool', '')}] {event.get('message', '')}", file=sys.stderr)
        elif tipo == "stage" and verboso and event.get("state") == "start":
            print(f"> {event.get('name', '')}", file=sys.stderr)
    return emit


def _acima(scan: Scan, limite: Severity, so_confirmados: bool) -> int:
    t = SEVERITY_ORDER[limite]
    return sum(1 for f in scan.findings if SEVERITY_ORDER[f.severity] >= t
               and (not so_confirmados or f.confidence == Confidence.CONFIRMED))


def _contagem(scan: Scan) -> dict[str, int]:
    c: dict[str, int] = {}
    for f in scan.findings:
        c[f.severity.value] = c.get(f.severity.value, 0) + 1
    return c


async def _salvar(scan: Scan, args) -> None:
    saidas = [("json", report.to_json), ("sarif", report.to_sarif), ("html", report.to_html),
              ("md", report.to_markdown), ("csv", report.to_csv)]
    for nome, gerar in saidas:
        caminho = getattr(args, nome, None)
        if caminho:
            with open(caminho, "w", encoding="utf-8") as fh:
                fh.write(gerar(scan))
            print(f"[=] {nome} salvo em {caminho}", file=sys.stderr)
    if getattr(args, "docx", None):
        with open(args.docx, "wb") as fh:
            fh.write(report.to_docx(scan))
        print(f"[=] docx salvo em {args.docx}", file=sys.stderr)
    if getattr(args, "pdf", None):
        try:
            dados = await report.to_pdf(scan)
        except RuntimeError as e:
            print(f"[!] PDF não gerado: {e}", file=sys.stderr)
        else:
            with open(args.pdf, "wb") as fh:
                fh.write(dados)
            print(f"[=] pdf salvo em {args.pdf}", file=sys.stderr)


def _resumo(scan: Scan) -> None:
    for f in scan.findings[:25]:
        marca = "" if f.confidence == Confidence.CONFIRMED else " (revisar)"
        print(f"{f.vid}  {f.severity.value:<8} {f.title}{marca}\n          {f.url or f.host}")
    if len(scan.findings) > 25:
        print(f"... e mais {len(scan.findings) - 25}")


async def _review(args) -> int:
    alvo = args.target
    if alvo.startswith(("http://", "https://")):
        origem = {"kind": "git", "url": alvo, "ref": args.ref or "",
                  "token": os.getenv("OPENKLOCK_GIT_TOKEN", "")}
    else:
        origem = {"kind": "local", "path": alvo}
    scan = Scan(target=describe_target(origem) if origem["kind"] == "git"
                else os.path.basename(os.path.abspath(alvo)) or "código",
                mode="review", profile=args.depth)
    print(f"[*] auditando {scan.target}", file=sys.stderr)
    await run_review(scan, _emit_para_stderr(args.verbose), {
        "source": origem, "diff_base": args.base or "", "owner": args.owner or "",
        "authorized": True, "depth": args.depth, "engine": "off" if args.no_engine else "auto",
        "history": args.history, "allow_any_path": True})
    if scan.status != ScanStatus.DONE:
        print(f"[!] {scan.error or 'auditoria não concluída'}", file=sys.stderr)
        return 1
    _resumo(scan)
    acima = _acima(scan, Severity(args.fail_on), args.confirmed_only)
    print(f"[=] {scan.target}: {_contagem(scan)} | a partir de {args.fail_on}: {acima}",
          file=sys.stderr)
    for nota in scan.limitations:
        print(f"[i] {nota}", file=sys.stderr)
    await _salvar(scan, args)
    return 2 if acima > 0 else 0


def _saidas(p: argparse.ArgumentParser) -> None:
    p.add_argument("--fail-on", default="high", choices=[s.value for s in Severity],
                   help="severidade que faz o comando sair com código 2 (padrão: high)")
    p.add_argument("--json", help="salva o findings.json no caminho indicado")
    p.add_argument("--sarif", help="salva o relatório SARIF (GitHub code scanning)")
    p.add_argument("--html", help="salva o relatório em HTML")
    p.add_argument("--md", help="salva o relatório em Markdown")
    p.add_argument("--csv", help="salva a lista de achados em CSV")
    p.add_argument("--docx", help="salva o relatório em DOCX")
    p.add_argument("--pdf", help="salva o relatório em PDF (exige Chromium)")
    p.add_argument("-v", "--verbose", action="store_true", help="mostra todas as etapas")


def main(argv: list[str] | None = None) -> None:
    argv = list(sys.argv[1:] if argv is None else argv)
    # Sem subcomando, o primeiro argumento é a pasta ou a URL a auditar.
    if argv and argv[0] not in ("review", "-h", "--help"):
        argv.insert(0, "review")

    p = argparse.ArgumentParser(prog="openklock",
                                description="OpenKlock pela linha de comando")
    sub = p.add_subparsers(dest="comando", required=True)

    r = sub.add_parser("review", help="audita código (pasta ou URL de repositório)")
    r.add_argument("target", help="pasta do projeto ou URL https do repositório")
    r.add_argument("--base", help="revisa só o que mudou em relação a esta branch ou commit")
    r.add_argument("--ref", help="branch, tag ou commit a clonar (quando o alvo é URL)")
    r.add_argument("--depth", default="completa", choices=["rapida", "completa", "profunda"])
    r.add_argument("--owner", help="de quem é o código (vai para a capa do relatório)")
    r.add_argument("--no-engine", action="store_true",
                   help="não usa o motor open-code-review")
    r.add_argument("--history", action="store_true",
                   help="procura segredos também no histórico do git (URL e gitleaks)")
    r.add_argument("--confirmed-only", action="store_true",
                   help="só achados confirmados contam para o --fail-on")
    _saidas(r)

    args = p.parse_args(argv)
    envfile.load()
    try:
        sys.exit(asyncio.run(_review(args)))
    except KeyboardInterrupt:
        sys.exit(1)


if __name__ == "__main__":
    main()
