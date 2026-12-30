"""Orquestrador da auditoria de código (OpenKlock).

Executa as fases da metodologia em ordem e emite eventos para a interface a cada passo:

  Fase 0  Escopo e autorização, obtenção do código, inventário e identificação da stack
  Fase 2  As 14 categorias do catálogo (busca por padrões)
  Fase 3  Varredura de segredos e análise de dependências
  Fase 1  Revisão automatizada pelo motor open-code-review
  Fase 2  Leitura do código pela IA (confirma ou descarta os indícios)
  Fase 4  Triagem e consolidação, conferência automática (sem IA) e segunda leitura que
          contesta cada achado (com IA)
  Fase 5  Modelo de ameaças e relatório

Antes da busca, o mapa do projeto (pontos de entrada, componentes e fronteiras de
confiança) e os guias da stack orientam a IA e dão a cobertura da auditoria.

O motor roda depois da busca por padrões porque recebe o código já com os segredos
censurados, e antes da IA porque os apontamentos dele entram como indícios para ela.

Sem IA conectada a auditoria continua valendo: os achados de precisão alta saem
confirmados e os demais ficam marcados para revisão.
"""

from __future__ import annotations

import asyncio
import copy
import os
import time

from .. import baseline as baseline_mod
from .. import storage
from ..ai import AI
from ..enrichment import enrich
from ..models import (
    Confidence, Scan, ScanStatus, ev_done, ev_extra, ev_files, ev_finding, ev_log, ev_meta,
    ev_progress, ev_replace, ev_stack, ev_stage, ev_summary, ev_surface, ev_usage,
)
from . import (ameacas, analisadores, catalog, conferencia, contestacao, deps, guias,
               llm_review, mapa, ocr_engine, patterns, secrets, selection, stack)
from . import triage, workspace
from .workspace import Checkout, WorkspaceError

ETAPA_ESCOPO = "Escopo e autorização"
ETAPA_CODIGO = "Obtenção do código"
ETAPA_INVENTARIO = "Inventário de arquivos"
ETAPA_STACK = "Identificação da stack"
ETAPA_MAPA = "Mapa do projeto"
ETAPA_SEGREDOS = "Varredura de segredos"
ETAPA_DEPS = "Análise de dependências"
ETAPA_ANALISE = "Análise semântica do código"
ETAPA_INFRA = "Configuração de infraestrutura"
ETAPA_MOTOR = "Revisão automatizada (motor)"
ETAPA_IA = "Leitura do código pela IA"
ETAPA_TRIAGEM = "Triagem e consolidação"
ETAPA_CONFERENCIA = "Conferência automática"
ETAPA_CONTESTACAO = "Segunda leitura (contestação)"
ETAPA_AMEACAS = "Modelo de ameaças"
ETAPA_RELATORIO = "Relatório"

_GRUPOS = [("Preparação", [ETAPA_ESCOPO, ETAPA_CODIGO, ETAPA_INVENTARIO, ETAPA_STACK,
                           ETAPA_MAPA]),
           ("Catálogo de verificações", [c.label for c in catalog.CATALOG]),
           ("Ferramentas e IA", [ETAPA_SEGREDOS, ETAPA_DEPS, ETAPA_ANALISE, ETAPA_INFRA,
                                 ETAPA_MOTOR, ETAPA_IA]),
           ("Validação", [ETAPA_TRIAGEM, ETAPA_CONFERENCIA, ETAPA_CONTESTACAO]),
           ("Fecho", [ETAPA_AMEACAS, ETAPA_RELATORIO])]
STAGES = [etapa for _titulo, etapas in _GRUPOS for etapa in etapas]


def stage_groups() -> list[list]:
    """Onde cada grupo começa na lista de etapas: [[índice, título], ...]."""
    grupos, i = [], 0
    for titulo, etapas in _GRUPOS:
        grupos.append([i, titulo])
        i += len(etapas)
    return grupos

_PESO = {ETAPA_ESCOPO: 1, ETAPA_CODIGO: 6, ETAPA_INVENTARIO: 2, ETAPA_STACK: 1,
         ETAPA_SEGREDOS: 4, ETAPA_DEPS: 6, ETAPA_ANALISE: 8, ETAPA_INFRA: 4, ETAPA_MOTOR: 16, ETAPA_IA: 40, ETAPA_TRIAGEM: 4,
         ETAPA_MAPA: 2, ETAPA_CONFERENCIA: 1, ETAPA_CONTESTACAO: 14, ETAPA_AMEACAS: 1,
         ETAPA_RELATORIO: 6}


class _Passos:
    """Controla o estado das etapas e o progresso mostrado na interface."""

    def __init__(self, emit):
        self.emit = emit
        self.feito = 0.0
        self.total = sum(_PESO.get(n, 1) for n in STAGES)

    async def start(self, nome: str) -> None:
        await self.emit(ev_stage(nome, "start"))

    async def _avanca(self, nome: str) -> None:
        self.feito += _PESO.get(nome, 1)
        await self.emit(ev_progress(min(99.0, self.feito / self.total * 100)))

    async def done(self, nome: str, count: int | None = None, unit: str = "") -> None:
        await self.emit(ev_stage(nome, "done", count, unit))
        await self._avanca(nome)

    async def skip(self, nome: str) -> None:
        await self.emit(ev_stage(nome, "skipped"))
        await self._avanca(nome)

    async def parcial(self, nome: str, fracao: float) -> None:
        valor = (self.feito + _PESO.get(nome, 1) * fracao) / self.total * 100
        await self.emit(ev_progress(min(99.0, valor)))


async def open_source(source: dict, diff_base: str, history: bool,
                      allow_any_path: bool = False) -> Checkout:
    """Abre o código conforme a origem escolhida."""
    kind = (source.get("kind") or "").lower()
    if kind == "git":
        return await workspace.clone(source.get("url", ""), source.get("ref", ""),
                                     source.get("token", ""), diff_base, history)
    if kind == "local":
        return await workspace.open_local(source.get("path", ""), diff_base,
                                          allow_any=allow_any_path)
    if kind == "upload":
        if diff_base:
            raise WorkspaceError("A revisão só das mudanças não se aplica a arquivo "
                                 "enviado: use a URL do repositório ou uma pasta com git.")
        return workspace.open_upload(source.get("upload_id", ""))
    raise WorkspaceError("Origem do código não informada.")


def describe_target(source: dict) -> str:
    """Rótulo curto do que será auditado, para a lista de execuções."""
    kind = (source.get("kind") or "").lower()
    try:
        if kind == "git":
            return workspace.parse_git_url(source.get("url", ""))[2]
        if kind == "local":
            nome = (source.get("path") or "").strip().strip("/")
            return nome.rsplit("/", 1)[-1] or "área de trabalho"
        if kind == "upload":
            return workspace.open_upload(source.get("upload_id", "")).label
    except WorkspaceError:
        pass
    return "código"


async def run_review(scan: Scan, emit, options: dict | None = None) -> None:
    options = options or {}
    source = options.get("source") or {}
    depth = (options.get("depth") or scan.profile or selection.DEFAULT_DEPTH).lower()
    if depth not in selection.DEPTHS:
        depth = selection.DEFAULT_DEPTH
    perfil = selection.DEPTHS[depth]
    diff_base = (options.get("diff_base") or "").strip()
    history = bool(options.get("history"))
    inicio = time.time()

    scan.mode = "review"
    scan.profile = depth
    scan.stages = list(STAGES)
    scan.status = ScanStatus.RUNNING
    scan.diff_base = diff_base
    storage.put(scan)
    await emit(ev_meta(scan, stage_groups()))
    passos = _Passos(emit)
    co: Checkout | None = None

    async def log(msg: str, tipo: str = "info", fonte: str = "openklock") -> None:
        await emit(ev_log(fonte, msg, tipo))

    async def falhar(mensagem: str) -> None:
        scan.status = ScanStatus.ERROR
        scan.error = mensagem
        scan.finished_at = time.time()
        await log(mensagem, "erro")
        storage.put(scan)
        storage.persist(scan)
        await emit(ev_done(scan))

    try:
        ai = await AI.create()
        scan.ai_provider = ai.provider
        scan.ai_model = ai.cfg.effective_model() if ai.enabled else ""
        if ai.enabled:
            await log(f"auditoria {perfil['label'].lower()} com IA: {scan.ai_model} "
                      f"({ai.provider})", "ok")
        else:
            await log("auditoria sem IA: valem a busca por padrões e as ferramentas. Os "
                      "indícios que dependem de leitura ficam marcados para revisão.")

        # ---- Fase 0: escopo e autorização -----------------------------------
        await passos.start(ETAPA_ESCOPO)
        if not options.get("authorized"):
            await falhar("É preciso declarar que o código é próprio ou que há autorização "
                         "para auditá-lo.")
            return
        scan.owner = " ".join(str(options.get("owner") or "").split())[:120]
        scan.authorization = ("Autorização declarada pelo operador em "
                              + time.strftime("%d/%m/%Y às %H:%M")
                              + (f", código de {scan.owner}" if scan.owner else "")
                              ).rstrip(".") + "."
        await log("código de: " + (scan.owner or "não informado")
                  + "; autorização declarada pelo operador")
        alvo = "somente as mudanças em relação a " + diff_base if diff_base \
            else "repositório inteiro"
        await log(f"alvo da revisão: {alvo}")
        await passos.done(ETAPA_ESCOPO)

        # ---- Obtenção do código ---------------------------------------------
        await passos.start(ETAPA_CODIGO)
        try:
            co = await open_source(source, diff_base, history,
                                   bool(options.get("allow_any_path")))
        except WorkspaceError as e:
            await falhar(str(e))
            return
        scan.source, scan.ref = co.source, co.ref
        if scan.target in ("", "código"):
            scan.target = co.label
        origem = {"git": "repositório clonado", "local": "pasta local",
                  "upload": "arquivo enviado"}[co.kind]
        await log(f"{origem}: {co.source}"
                  + (f", {co.ref}" if co.ref else "")
                  + (f" ({co.commit})" if co.commit else ""), "ok", "codigo")
        await passos.done(ETAPA_CODIGO)

        # ---- Inventário -------------------------------------------------------
        await passos.start(ETAPA_INVENTARIO)
        files, wstats = await asyncio.to_thread(workspace.walk, co)
        scan.files_total = len(files)
        fora = wstats["binary"] + wstats["large"] + wstats["ignored"]
        await log(f"{len(files)} arquivos de texto para análise"
                  + (f" ({fora} fora: binários, arquivos grandes e itens do .gitignore)"
                     if fora else ""), "ok", "codigo")
        if wstats.get("truncated"):
            scan.limitations.append("O projeto passa do limite de arquivos por execução; "
                                    "a análise cobriu os primeiros "
                                    f"{workspace.MAX_FILES}.")
        excluidos = wstats.get("exclude_rules") or workspace.IgnoreRules()
        if wstats.get("excluded_count"):
            n = wstats["excluded_count"]
            mostra = ", ".join(wstats["excluded"][:8]) + (" e outros" if n > 8 else "")
            scan.limitations.append(
                f"O arquivo {workspace.EXCLUDE_FILE} do projeto deixou {n} "
                f"{'item' if n == 1 else 'itens'} fora da análise: {mostra}.")
            await log(f"{n} {'item excluído' if n == 1 else 'itens excluídos'} pelo "
                      f"{workspace.EXCLUDE_FILE} do projeto: {mostra}", "info", "codigo")
        only: set[str] | None = None
        if co.changed is not None:
            existentes = {f.path for f in files}
            only = {p for p in co.changed if p in existentes}
            await log(f"{len(only)} arquivos alterados em relação a {diff_base}", "ok",
                      "codigo")
            scan.limitations.append(f"Revisão restrita aos {len(only)} arquivos alterados "
                                    f"em relação a {diff_base}.")
        if not files or (only is not None and not only):
            await falhar("Nenhum arquivo de código para analisar nesta origem.")
            return
        await passos.done(ETAPA_INVENTARIO, len(files), "arquivos")

        # ---- Stack ------------------------------------------------------------
        await passos.start(ETAPA_STACK)
        stk = stack.detect(files)
        scan.stack = stk
        resumo_stack = stack.summary(stk)
        await emit(ev_stack(stk))
        await log(f"stack: {resumo_stack}", "ok", "stack")
        if stk.get("plataforma"):
            await log("plataforma de desenvolvimento: " + ", ".join(stk["plataforma"]),
                      "info", "stack")
        await passos.done(ETAPA_STACK)

        # ---- Fase 2: as 14 categorias (busca por padrões) ---------------------
        ps = await asyncio.to_thread(patterns.scan_project, files, stk, co, only)
        por_caminho = {f.path: f for f in files}

        # ---- Fase 0: mapa do projeto e guias da stack -----------------------------
        await passos.start(ETAPA_MAPA)
        mapa_proj = await asyncio.to_thread(mapa.construir, files, ps.files, stk, only)
        scan.project_map = mapa_proj
        guias_sel = guias.selecionar(stk)
        scan.guides = guias.resumo(guias_sel)
        guias_texto = guias.para_ia(guias_sel)
        mapa_resumo = mapa.resumo_para_ia(mapa_proj)
        await emit(ev_extra("project_map", mapa_proj))
        await emit(ev_extra("guides", scan.guides))
        r = mapa_proj["resumo"]
        await log(f"{r['entradas']} ponto(s) de entrada, {r['componentes']} componente(s) "
                  f"sensível(is) e {len(mapa_proj['fronteiras'])} fronteira(s) de confiança"
                  + (f"; {r['sem_sinal_de_login']} entrada(s) sem sinal de login no código"
                     if r["sem_sinal_de_login"] else ""), "ok", "mapa")
        if guias_sel:
            await log("guias da stack aplicados: " + ", ".join(g.titulo for g in guias_sel),
                      "ok", "mapa")
        await passos.done(ETAPA_MAPA, r["entradas"], "entradas")

        previa = triage.consolidate(copy.deepcopy(ps.hits), [], por_caminho, ps.secrets)
        triage.number(previa.findings)
        superficie = {"files": len(files), "lines": ps.lines,
                      "routes": sum(1 for fi in ps.files.values() if fi.route),
                      "candidates": len(ps.hits), "secrets": 0, "dependencies": 0,
                      "reviewed": 0}
        await emit(ev_surface(superficie))
        for cat in catalog.CATALOG:
            await passos.start(cat.label)
            da_categoria = [f for f in previa.findings if f.category == cat.number]
            for f in da_categoria:
                await emit(ev_finding(f))
            if da_categoria:
                confirmados = sum(1 for f in da_categoria
                                  if f.confidence == Confidence.CONFIRMED)
                await log(f"{len(da_categoria)} indício(s), {confirmados} de precisão alta: "
                          + "; ".join(f.title for f in da_categoria[:3])
                          + (" e outros" if len(da_categoria) > 3 else ""), "hit",
                          f"categoria {cat.number}")
            await passos.done(cat.label, len(da_categoria), "indícios")
            await asyncio.sleep(0.04)      # deixa a interface acompanhar etapa por etapa
        hits = list(ps.hits)
        scan.tools_used.append("Busca por padrões do catálogo OpenKlock")

        # ---- Fase 3: segredos -------------------------------------------------
        await passos.start(ETAPA_SEGREDOS)
        internos = [h for h in hits if h.category == 1 or h.secret]
        extras, ferramenta = await secrets.scan(co, history)
        conhecidos = {(h.file, h.line) for h in internos}
        novos = [h for h in extras if (h.file, h.line) not in conhecidos
                 and (only is None or h.file in only) and not excluidos.covers(h.file)]
        for h in novos:
            if h.secret:
                ps.secrets.setdefault(h.file, []).append(h.secret)
        hits += novos
        if ferramenta:
            scan.tools_used.append(ferramenta)
            await log(f"{ferramenta}: {len(extras)} ocorrência(s), {len(novos)} além da "
                      "busca interna", "hit" if novos else "ok", "segredos")
        else:
            await log("gitleaks e trufflehog não instalados: usada a busca interna de "
                      "segredos", "info", "segredos")
        if history and not (ferramenta == "gitleaks" and co.kind == "git"):
            scan.limitations.append("O histórico do git não foi percorrido na varredura de "
                                    "segredos (exige gitleaks e origem por URL).")
        superficie["secrets"] = len(internos) + len(novos)
        await emit(ev_surface(superficie))
        await passos.done(ETAPA_SEGREDOS, len(internos) + len(novos), "segredos")

        # ---- Fase 3: dependências ---------------------------------------------
        await passos.start(ETAPA_DEPS)

        async def log_deps(msg: str, tipo: str = "info") -> None:
            await log(msg, tipo, "dependencias")
        dep_hits, dstats = await deps.analyze(files, log_deps)
        hits += dep_hits
        superficie["dependencies"] = dstats.get("packages", 0)
        await emit(ev_surface(superficie))
        if dstats.get("packages") and dstats.get("complete"):
            scan.tools_used.append("Base de vulnerabilidades " + dstats["source"])
            await log(f"{dstats['vulnerable']} pacote(s) com vulnerabilidade conhecida "
                      f"(fonte: {dstats['source']})", "hit" if dep_hits else "ok",
                      "dependencias")
        elif not dstats.get("complete", True):
            scan.limitations.append("Análise de dependências não concluída: sem acesso à "
                                    "base de vulnerabilidades.")
        else:
            await log("nenhum lockfile ou manifesto com versões fixas", "info",
                      "dependencias")
        if dstats.get("declared"):
            scan.limitations.append("Sem arquivo de versões travadas que possa ser lido: "
                                    "parte das versões das dependências veio do manifesto "
                                    "e pode não ser a instalada.")
        if dstats.get("bun_binary"):
            scan.limitations.append("O bun.lockb é um arquivo binário e não foi lido, por "
                                    "isso as bibliotecas indiretas ficaram de fora. Para "
                                    "incluí-las, gere o bun.lock com: bun install "
                                    "--save-text-lockfile --frozen-lockfile "
                                    "--lockfile-only")
        if dstats.get("direct_only"):
            scan.limitations.append("Em Java e .NET sem arquivo de versões travadas, foram "
                                    "avaliadas as bibliotecas declaradas pelo projeto. As "
                                    "indiretas ficaram de fora.")
        if dstats.get("no_version"):
            scan.limitations.append(f"{dstats['no_version']} biblioteca(s) sem versão "
                                    "identificada nos arquivos do projeto não foram "
                                    "avaliadas.")
        await passos.done(ETAPA_DEPS, len(dep_hits), "pacotes vulneráveis")

        # ---- Fase 3: análise semântica (Opengrep) e infraestrutura (Trivy) ------
        auditados = {f.path for f in files} if only is None else set(only)
        await passos.start(ETAPA_ANALISE)
        og = await analisadores.opengrep(co.root, auditados)
        if og.ferramenta:
            novos = analisadores.mesclar(og.hits, hits)
            hits += novos
            scan.tools_used.append(og.ferramenta)
            await log(f"{og.ferramenta}: {len(og.hits)} ocorrência(s), {len(novos)} além "
                      "da busca por padrões", "hit" if og.hits else "ok", "analise")
            await passos.done(ETAPA_ANALISE, len(og.hits), "apontamentos")
        else:
            if og.erro != "não instalado":
                await log(f"análise semântica não concluída: {og.erro}", "info", "analise")
            scan.limitations.append("A análise semântica do código (Opengrep) não foi "
                                    "executada: " + ("a ferramenta não está instalada."
                                                     if og.erro == "não instalado"
                                                     else og.erro))
            await passos.skip(ETAPA_ANALISE)
        await passos.start(ETAPA_INFRA)
        tv = await analisadores.trivy(co.root)
        if tv.ferramenta:
            tv_hits = [h for h in tv.hits if not excluidos.covers(h.file)
                       and (only is None or h.file in only)]
            hits += analisadores.mesclar(tv_hits, hits)
            scan.tools_used.append(tv.ferramenta)
            await log(f"{tv.ferramenta}: {len(tv_hits)} configuração(ões) insegura(s) em "
                      "Dockerfile, Terraform, Kubernetes e afins", "hit" if tv_hits else "ok",
                      "infra")
            await passos.done(ETAPA_INFRA, len(tv_hits), "apontamentos")
        else:
            if tv.erro != "não instalado":
                await log(f"verificação de infraestrutura não concluída: {tv.erro}", "info",
                          "infra")
            scan.limitations.append("A verificação de configuração de infraestrutura "
                                    "(Trivy) não foi executada: " +
                                    ("a ferramenta não está instalada."
                                     if tv.erro == "não instalado" else tv.erro))
            await passos.skip(ETAPA_INFRA)

        # ---- Fase 1: motor open-code-review -----------------------------------
        usar_motor = (perfil["engine"] and options.get("engine", "auto") != "off"
                      and ai.enabled and ocr_engine.available())
        apontados: set[str] = set()
        tokens_motor = 0
        if usar_motor:
            await passos.start(ETAPA_MOTOR)

            async def log_motor(msg: str, tipo: str = "info") -> None:
                await log(msg, tipo, "motor")
            res = await ocr_engine.run(co, files, ps.secrets, ai.cfg, resumo_stack,
                                       log_motor)
            if res.ok:
                versao = await ocr_engine.version()
                scan.tools_used.append("open-code-review" + (f" {versao}" if versao else ""))
                hits += res.hits
                apontados = {h.file for h in res.hits}
                tokens_motor = res.tokens.get("total_tokens", 0)
                await log(f"{res.files_reviewed} arquivo(s) revisado(s), "
                          f"{res.total_comments} comentário(s), {len(res.hits)} de "
                          "segurança", "hit" if res.hits else "ok", "motor")
                await passos.done(ETAPA_MOTOR, len(res.hits), "apontamentos")
            else:
                await log(f"motor não concluiu: {res.error}", "info", "motor")
                scan.limitations.append("A revisão pelo motor open-code-review não foi "
                                        "concluída nesta execução.")
                await passos.skip(ETAPA_MOTOR)
        else:
            motivo = ("profundidade rápida" if not perfil["engine"] else
                      "desligado nesta execução" if options.get("engine") == "off" else
                      "sem IA conectada" if not ai.enabled else "binário ocr não instalado")
            await log(f"motor open-code-review não executado ({motivo})", "info", "motor")
            if perfil["engine"] and options.get("engine") != "off":
                scan.limitations.append("Motor open-code-review não executado "
                                        f"({motivo}).")
            await passos.skip(ETAPA_MOTOR)

        # ---- Fase 2: leitura pela IA ------------------------------------------
        reviews: list = []
        vereditos: list[dict] = []
        ia_rodou = False
        if ai.enabled:
            await passos.start(ETAPA_IA)
            escolhidos, de_fora = selection.pick(files, ps.files, hits, depth, only,
                                                 apontados)
            estimativa = sum(c.tokens for c in escolhidos)
            await log(f"{len(escolhidos)} arquivo(s) selecionado(s) para leitura "
                      f"(cerca de {estimativa:,} tokens de código)".replace(",", "."),
                      "ok", "ia")
            com_indicio = [c for c in de_fora if c.hits]
            if com_indicio:
                scan.limitations.append(
                    f"{len(com_indicio)} arquivo(s) com indício ficaram fora da leitura "
                    "pela IA pelo limite da profundidade escolhida; os indícios deles "
                    "seguem marcados para revisão.")
            lidos = 0

            async def ao_terminar(r) -> None:
                nonlocal lidos
                lidos += 1
                if r.ok:
                    await log(f"{r.path}: {len(r.hits)} confirmado(s), "
                              f"{len(r.discarded)} descartado(s)",
                              "hit" if r.hits else "ok", "ia")
                else:
                    await log(f"{r.path}: {r.error}", "info", "ia")
                await passos.parcial(ETAPA_IA, lidos / max(1, len(escolhidos)) * 0.9)
                await emit(ev_usage(_uso(ai, tokens_motor)))

            reviews, interrompido = await llm_review.review_files(
                ai, escolhidos, ps.files, hits, ps.secrets, resumo_stack, ao_terminar,
                llm_review.sistema(guias_texto, mapa_resumo))
            ok = [r for r in reviews if r.ok]
            ia_rodou = bool(ok)
            for r in ok:
                if r.path in ps.files:
                    ps.files[r.path].reviewed = True
            if interrompido:
                await log("leitura pela IA interrompida: " + interrompido, "erro", "ia")
                scan.limitations.append("A leitura pela IA foi interrompida ("
                                        + interrompido.rstrip(".") + "). Os arquivos "
                                        "restantes foram auditados só pelas regras.")
                ai.disable(interrompido)     # não insiste no restante da execução
            falhas = len(reviews) - len(ok)
            if falhas and not interrompido:
                scan.limitations.append(f"{falhas} arquivo(s) não puderam ser lidos pela "
                                        "IA; os indícios deles seguem marcados para "
                                        "revisão.")
            # Passada do projeto: indícios que dependem do conjunto e cadeia de ataque.
            if perfil["cross"] and ia_rodou and only is None:
                de_projeto = [h for h in hits if h.project and not h.confirmed]
                confirmados = [(f"A{i}", h) for i, h in enumerate(
                    [h for r in ok for h in r.hits], 1)]
                if de_projeto or len(confirmados) >= 2:
                    resultado = await llm_review.review_project(
                        ai, resumo_stack, ps.files, confirmados, de_projeto,
                        f"Dependências analisadas: {dstats.get('packages', 0)}.")
                    vereditos = resultado.get("projeto") or []
                    scan.attack_chain = resultado.get("cadeia_ataque") or []
                    if scan.attack_chain:
                        await log(f"cadeia de ataque com {len(scan.attack_chain)} "
                                  "passo(s) identificada", "hit", "ia")
            scan.tools_used.append(f"Leitura do código por IA ({scan.ai_model})")
            scan.files_reviewed = len(ok)
            superficie["reviewed"] = len(ok)
            await emit(ev_surface(superficie))
            await passos.done(ETAPA_IA, len(ok), "arquivos lidos")
        else:
            await log("leitura pela IA não realizada: nenhuma IA conectada", "info", "ia")
            scan.limitations.append("Sem IA conectada: os indícios da busca por padrões não "
                                    "foram confirmados por leitura do código.")
            await passos.skip(ETAPA_IA)

        # ---- Fase 4: triagem ----------------------------------------------------
        await passos.start(ETAPA_TRIAGEM)
        resultado = triage.consolidate(hits, reviews, por_caminho, ps.secrets, vereditos,
                                       ai_ran=ia_rodou)
        achados = baseline_mod.apply(scan.target, resultado.findings)
        if any(f.cve for f in achados):
            achados = await enrich(achados)      # EPSS e KEV para dependências com CVE
        triage.number(achados)
        scan.not_found = resultado.not_found
        descartados = list(resultado.discarded)
        await _publicar(scan, achados, ps.files, emit)
        await log(f"{len(achados)} achado(s) após consolidar as camadas; "
                  f"{len(descartados)} indício(s) descartado(s) na leitura", "ok", "triagem")
        await passos.done(ETAPA_TRIAGEM, len(achados), "achados")

        # ---- Fase 4: conferência automática (sem IA) ---------------------------
        await passos.start(ETAPA_CONFERENCIA)
        achados, recusados = await asyncio.to_thread(conferencia.conferir, achados,
                                                     por_caminho)
        descartados += recusados
        sem_trecho = sum(1 for f in achados if f.checks.get("trecho") is False)
        await log(f"arquivo, linha e trecho conferidos em {len(achados) + len(recusados)} "
                  f"achado(s): {len(recusados)} recusado(s)"
                  + (f", {sem_trecho} voltaram para revisão" if sem_trecho else ""),
                  "hit" if recusados or sem_trecho else "ok", "conferencia")
        await passos.done(ETAPA_CONFERENCIA, len(recusados), "recusados")

        # ---- Fase 4: segunda leitura que contesta os achados -------------------
        contestou = False
        if ai.enabled:
            await passos.start(ETAPA_CONTESTACAO)
            feitos = {"n": 0}
            total_cand = max(1, sum(1 for f in achados if contestacao.elegivel(f)))

            async def ao_contestar(f, v) -> None:
                feitos["n"] += 1
                if v:
                    rotulo = {"confirmado": "mantido", "precisa_validar": "precisa validar",
                              "descartado": "derrubado"}[v["verdict"]]
                    await log(f"{f.file}:{f.line} {f.title}: {rotulo}",
                              "hit" if v["verdict"] == "confirmado" else "info",
                              "contestacao")
                await passos.parcial(ETAPA_CONTESTACAO, feitos["n"] / total_cand * 0.9)
                await emit(ev_usage(_uso(ai, tokens_motor)))

            achados, derrubados, cstats = await contestacao.contestar(
                ai, achados, por_caminho, ps.secrets, guias_texto, mapa_resumo,
                resumo_stack, ao_contestar)
            descartados += derrubados
            contestou = cstats["contestados"] > 0
            if cstats["candidatos"] > cstats["limite"]:
                scan.limitations.append(
                    f"A segunda leitura contestou os {cstats['limite']} achados de maior "
                    f"risco; {cstats['candidatos'] - cstats['limite']} ficaram sem essa "
                    "camada (limite OPENKLOCK_CONTEST_MAX).")
            if cstats["falhas"]:
                scan.limitations.append(f"A segunda leitura não pôde ser feita em "
                                        f"{cstats['falhas']} achado(s).")
            if contestou:
                scan.tools_used.append(f"Segunda leitura que contesta os achados "
                                       f"({scan.ai_model})")
            await log(f"{cstats['contestados']} achado(s) contestado(s): "
                      f"{cstats['confirmado']} mantido(s), {cstats['precisa_validar']} "
                      f"precisam de validação, {cstats['descartado']} derrubado(s)",
                      "ok", "contestacao")
            await passos.done(ETAPA_CONTESTACAO, cstats["descartado"], "derrubados")
        else:
            scan.limitations.append("Sem IA conectada: a segunda leitura, que contesta cada "
                                    "achado antes do relatório, não foi feita.")
            await passos.skip(ETAPA_CONTESTACAO)

        triage.number(achados)
        scan.discarded = descartados[:200]
        await _publicar(scan, achados, ps.files, emit)
        confirmados = sum(1 for f in achados if f.confidence == Confidence.CONFIRMED)
        await log(f"{len(achados)} achado(s) no relatório: {confirmados} confirmado(s), "
                  f"{len(achados) - confirmados} para revisão; {len(descartados)} "
                  "descartado(s) ao longo da validação", "ok", "triagem")
        scan.surface = superficie
        lidos_ia = {r.path for r in reviews if r.ok}
        scan.coverage = mapa.cobertura(
            mapa_proj, files, ps.files, wstats, lidos_ia,
            {"opengrep": (og.ferramenta.split(" ")[0] if og.ferramenta else ""),
             "trivy": bool(tv.ferramenta),
             "dependencias": bool(dstats.get("packages") and dstats.get("complete")),
             "contestacao": contestou}, achados, only)
        await emit(ev_extra("coverage", scan.coverage))

        # ---- Fase 5: modelo de ameaças ------------------------------------------
        await passos.start(ETAPA_AMEACAS)
        scan.threat_model = ameacas.construir(mapa_proj, stk, achados)
        await emit(ev_extra("threat_model", scan.threat_model))
        rm = scan.threat_model["resumo"]
        await log(f"modelo de ameaças com {len(scan.threat_model['ameacas'])} ameaça(s): "
                  f"{rm['falha encontrada']} com falha encontrada", "ok", "ameacas")
        await passos.done(ETAPA_AMEACAS, len(scan.threat_model["ameacas"]), "ameaças")

        # ---- Fase 5: relatório --------------------------------------------------
        await passos.start(ETAPA_RELATORIO)
        from .. import comparison
        scan.comparison = await asyncio.to_thread(comparison.compare, scan)
        if scan.comparison:
            c = scan.comparison
            await log(f"comparação com a auditoria anterior: {len(c['fixed'])} "
                      f"corrigida(s), {len(c['new'])} nova(s), {c['kept']} continuam",
                      "ok", "relatorio")
        comparado = ""
        if scan.comparison:
            c = scan.comparison
            comparado = (f" Em relação à auditoria anterior deste projeto, "
                         f"{len(c['fixed'])} {'falha foi corrigida' if len(c['fixed']) == 1 else 'falhas foram corrigidas'}, "
                         f"{len(c['new'])} {'é nova' if len(c['new']) == 1 else 'são novas'} e "
                         f"{c['kept']} {'continua' if c['kept'] == 1 else 'continuam'}.")
        extra = (f"Foram analisados {len(files):,} arquivos".replace(",", ".")
                 + (f", dos quais {scan.files_reviewed} lidos pela IA" if ia_rodou else "")
                 + f". Tecnologias identificadas: {stack.summary(stk, relatorio=True)}." + comparado
                 + " Antes do relatório, cada achado passou pela conferência automática de "
                 "arquivo, linha e trecho" + (" e por uma segunda leitura independente, que "
                                              "tenta derrubá-lo" if contestou else "") + ".")
        scan.summary = await ai.executive_summary(achados, scan.target, "review", extra)
        scan.conclusion = await ai.conclusion(achados, scan.target, "review")
        scan.ai_usage = _uso(ai, tokens_motor)
        await emit(ev_usage(scan.ai_usage))
        await emit(ev_summary(scan.summary, ai.provider))
        from .. import report
        await log("relatório disponível em: " + ", ".join(report.formats_available()), "ok",
                  "relatorio")
        await passos.done(ETAPA_RELATORIO)

        scan.status = ScanStatus.DONE
        scan.progress = 100.0
        scan.finished_at = time.time()
        await emit(ev_progress(100))
        await log(f"auditoria concluída em {int(scan.finished_at - inicio)} s", "ok")
        storage.put(scan)
        storage.persist(scan)
        await emit(ev_done(scan))
    except asyncio.CancelledError:
        scan.status = ScanStatus.CANCELLED
        scan.error = "Execução cancelada."
        scan.finished_at = time.time()
        storage.put(scan)
        try:
            await emit(ev_log("openklock", "execução cancelada", "info"))
            await emit(ev_done(scan))
        except Exception:
            pass
        raise
    except Exception as e:
        await falhar(f"Erro inesperado na auditoria ({type(e).__name__}). Consulte o log "
                     "do servidor.")
        if os.getenv("OPENKLOCK_DEBUG") == "1":
            raise
    finally:
        if co is not None and os.getenv("OPENKLOCK_KEEP_CODE") != "1":
            await asyncio.to_thread(workspace.cleanup, co)


async def _publicar(scan: Scan, achados: list, info: dict, emit) -> None:
    """Grava a lista de achados na execução e avisa a interface."""
    scan.findings = achados
    for fi in info.values():
        fi.hits = 0
    for f in achados:
        if f.file in info:
            info[f.file].hits += 1
    com_achado = {f.file for f in achados}
    scan.files = [
        {"path": fi.path, "side": fi.side, "lines": fi.lines, "route": fi.route,
         "reviewed": fi.reviewed,
         "findings": sum(1 for x in achados if x.file == fi.path)}
        for fi in sorted(info.values(), key=lambda x: x.path)
        if fi.path in com_achado or fi.reviewed][:400]
    await emit(ev_replace(achados))
    await emit(ev_files(scan.files))


def _uso(ai: AI, tokens_motor: int = 0) -> dict:
    uso = dict(ai.usage)
    if tokens_motor:
        uso["engine_tokens"] = tokens_motor
    return uso


async def preview(source: dict, depth: str = selection.DEFAULT_DEPTH) -> dict:
    """Pré-visualização: o que seria lido e a estimativa de tokens, sem chamar a IA.

    Equivale ao `ocr delegate preview` do motor. Não se aplica a URL de repositório,
    porque exigiria clonar antes.
    """
    kind = (source.get("kind") or "").lower()
    if kind == "git":
        raise WorkspaceError("A pré-visualização vale para pasta local e arquivo enviado. "
                             "Para URL, a seleção aparece no início da auditoria.")
    co = await open_source(source, "", False)
    files, wstats = await asyncio.to_thread(workspace.walk, co)
    stk = stack.detect(files)
    ps = await asyncio.to_thread(patterns.scan_project, files, stk, co, None)
    escolhidos, de_fora = selection.pick(files, ps.files, ps.hits, depth)
    return {
        "target": co.label, "files_total": len(files), "lines": ps.lines,
        "skipped": wstats["binary"] + wstats["large"] + wstats["ignored"],
        "stack": stk, "stack_summary": stack.summary(stk),
        "candidates": len(ps.hits),
        "selected": [{"path": c.file.path, "reasons": c.reasons, "hits": c.hits,
                      "tokens": c.tokens} for c in escolhidos],
        "left_out": len(de_fora),
        "estimated_tokens": sum(c.tokens for c in escolhidos)
        + len(escolhidos) * (len(llm_review.SYSTEM) // 4) // 10,
        "depth": depth,
    }
