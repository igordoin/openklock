"""Montagem do findings.json.

O findings.json é o registro estruturado de uma execução: metadados, escopo, metodologia,
vulnerabilidades com prova de conceito, testes sem achado e conclusão. Os relatórios do
OpenKlock (HTML, PDF, DOCX e Markdown) são gerados a partir dele, então todos os formatos
dizem exatamente a mesma coisa.

O esquema segue a estrutura de um relatório profissional de teste de intrusão, o que permite
alimentar outros geradores de relatório com este mesmo arquivo.

Mapeamento da auditoria de código:
  - meta.tipo_teste = "Revisão de Código com Foco em Segurança"; meta.ambiente =
    "Desenvolvimento";
  - escopo = repositório, referência (branch ou commit) e stack;
  - endpoint de cada vulnerabilidade = arquivo:linha do trecho vulnerável;
  - prova_conceito = um passo com o trecho de código (codigo), o rótulo do bloco
    (codigo_rotulo) e a explicação de por que ele é explorável (explicacao).
"""

from __future__ import annotations

import os
import re
import time

from . import __version__, cvss, plano
from .models import SEVERITY_LABEL, Confidence, Finding, Scan

_MESES = ["janeiro", "fevereiro", "março", "abril", "maio", "junho", "julho", "agosto",
          "setembro", "outubro", "novembro", "dezembro"]


def data_extenso(ts: float | None = None) -> str:
    t = time.localtime(ts or time.time())
    return f"{t.tm_mday} de {_MESES[t.tm_mon - 1]} de {t.tm_year}"


def report_company() -> str:
    """Nome de quem emite o relatório (opcional). Vazio = relatório sem emissor."""
    return " ".join(os.getenv("OPENKLOCK_REPORT_COMPANY", "").split())[:80]


def _n(valor) -> str:
    """Número com separador de milhar em português: 1.205."""
    return f"{int(valor or 0):,}".replace(",", ".")


def _primeira_frase(texto: str, limite: int = 170) -> str:
    t = " ".join((texto or "").split())
    frase = re.split(r"(?<=[.!?])\s", t, maxsplit=1)[0]
    return frase if len(frase) <= limite else frase[: limite - 3].rstrip() + "..."


def _status(f: Finding) -> str:
    if f.triage == "corrigido":
        return "Corrigido (informado)"
    return "Em Aberto" if f.confidence == Confidence.CONFIRMED else "A Confirmar"


def validacao_texto(f: Finding) -> str:
    """Como o achado foi validado, numa frase, para a ficha do relatório."""
    partes = []
    c = f.checks or {}
    if c.get("arquivo") and c.get("linha"):
        partes.append("arquivo, linha e trecho conferidos automaticamente" if c.get("trecho")
                      else "arquivo e linha conferidos; o trecho não confere e precisa de "
                           "revisão")
    v = f.validation or {}
    rotulo = {"confirmado": "mantido pela segunda leitura",
              "precisa_validar": "a segunda leitura pede validação",
              "nao_contestado": "segunda leitura não realizada"}.get(v.get("verdict", ""))
    if rotulo and v.get("by") == "segunda leitura":
        frase = rotulo + (f" ({v['reason'].rstrip('.')})" if v.get("reason") else "")
        if v.get("pending"):
            frase += f"; falta conferir: {v['pending'].rstrip('.')}"
        partes.append(frase)
    elif f.confidence == Confidence.CONFIRMED and not v and f.kind == "review":
        partes.append("confirmado por regra de precisão alta ou base pública")
    texto = "; ".join(partes)
    return (texto[0].upper() + texto[1:] + ".") if texto else ""


def _vulnerabilidade(f: Finding, scan: Scan) -> dict:
    recs = [r for r in (f.recommendations or ([f.remediation] if f.remediation else []))
            if r]
    if scan.mode == "review":
        passo = {
            "passo": "Passo 1: trecho de código identificado",
            "descricao": (f"O trecho abaixo foi extraído de {f.file}, a partir da linha "
                          f"{f.evidence_line or f.line}."),
            "codigo": f.evidence,
            "codigo_rotulo": f.evidence_label or f"Trecho vulnerável ({f.url})",
            "codigo_linha": f.evidence_line, "codigo_alvo": [f.line, f.line_end or f.line],
            "explicacao": f.explanation,
        }
        if not f.evidence:
            for k in ("codigo", "codigo_linha", "codigo_alvo"):
                passo.pop(k)
            passo.pop("codigo_rotulo")
            passo["descricao"] = f"Ocorrência registrada em {f.url}."
        poc = [passo]
        if f.locations:
            poc.append({
                "passo": "Passo 2: demais ocorrências",
                "descricao": "O mesmo comportamento foi identificado em outros pontos do "
                             "código.",
                "codigo": "\n".join(f.locations[:20]),
                "codigo_rotulo": "Demais ocorrências (arquivo:linha)",
                "explicacao": "A correção deve alcançar todas as ocorrências listadas.",
            })
        autenticacao = "Não se aplica (análise de código)"
    else:
        passo = {
            "passo": "Passo 1: evidência coletada",
            "descricao": f"Resultado da verificação automatizada em {f.url or f.host}.",
            "output": f.evidence,
            "explicacao": f.explanation or ("A resposta obtida indica o comportamento "
                                            "descrito na vulnerabilidade."),
        }
        if f.screenshot:
            passo["screenshot"] = f.screenshot
            passo["legenda"] = f"Captura de tela de {f.host}"
        poc = [passo]
        autenticacao = "Sessão informada pelo operador" if scan.authenticated \
            else "Não requer autenticação"
    return {
        "id": f.vid, "nome": f.title, "severidade": SEVERITY_LABEL[f.severity],
        "status": _status(f),
        "cvss": cvss.formatar(f.cvss_vector, f.cvss),
        "cwe": f.cwe or "Não classificado", "owasp": f.owasp or "Não classificado",
        "endpoint": f.url or f.host, "autenticacao": autenticacao, "escopo": scan.target,
        "impacto_resumo": _primeira_frase(f.impact or f.description),
        "descricao": f.description, "prova_conceito": poc,
        "impacto_negocio": f.impact or f.description,
        "recomendacoes": recs or ["Recomenda-se avaliar o trecho e aplicar a correção "
                                  "adequada ao contexto."],
        "remediacao": {"prioridade": f.fix_priority or "Média",
                       "acao": _primeira_frase(recs[0] if recs else f.title, 200),
                       "tempo_estimado": f.fix_effort or "A estimar"},
        # Campos adicionais do OpenKlock (ignorados por outros geradores).
        "categoria": f.category_name, "categoria_numero": f.category, "confianca": f.confidence.value,
        "fontes": f.sources, "cve": f.cve or "", "risco": f.risk_score,
        "nota_iniciante": f.beginner_note,
        "validacao": validacao_texto(f) if scan.mode == "review" else "",
    }


def _origem(scan: Scan) -> str:
    """De onde veio o código, como deve aparecer no relatório.

    Para uma pasta local, só o nome dela: o caminho completo descreve a máquina de quem
    rodou a auditoria e não interessa a quem recebe o documento.
    """
    origem = scan.source or scan.target
    if origem.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:[\\/]", origem):
        nome = re.split(r"[\\/]", origem.rstrip("\\/"))[-1]
        return "pasta local: " + (nome or scan.target)
    return origem


def _review(scan: Scan) -> tuple[dict, dict, dict, dict]:
    from .review import stack as stack_mod
    stk = scan.stack or {}
    resumo_stack = stack_mod.summary(stk)
    ref = scan.ref or "padrão"
    lidos = (f", dos quais {scan.files_reviewed} lidos por IA" if scan.files_reviewed
             else "")
    alvo = (f"somente os arquivos alterados em relação a {scan.diff_base}"
            if scan.diff_base else "o repositório inteiro")
    escopo = {
        "texto": (f"Revisão do código-fonte de {scan.target}, por leitura estática, "
                  f"abrangendo {alvo}. Nenhum ambiente em execução foi testado."),
        "dominios": [], "ip": "", "infraestrutura": resumo_stack,
        "tipo_teste": "Revisão de Código com Foco em Segurança",
        "subdominios_testados": f"{_n(scan.files_total)} arquivos analisados{lidos}",
        "periodo": data_extenso(scan.created_at),
        "fora_escopo": ["Testes dinâmicos contra ambientes em execução",
                        "Infraestrutura de hospedagem e configurações fora do repositório",
                        "Código de dependências de terceiros (apenas as versões foram "
                        "avaliadas)"],
        "repositorio": _origem(scan), "referencia": ref,
        "arquivos": scan.files_total, "autorizacao": scan.authorization,
    }
    metodologia = {
        "descricao": ("A revisão combina verificação automatizada e leitura do código, "
                      "com registro de arquivo e linha para cada achado. Cada achado é "
                      "conferido automaticamente contra o código e, com IA conectada, "
                      "passa por uma segunda leitura independente que tenta derrubá-lo. "
                      "Somente o que resiste a essas camadas é reportado como "
                      "vulnerabilidade em aberto."),
        "fases": [
            {"fase": "Fase 1", "nome": "Reconhecimento",
             "descricao": "Mapa do projeto (pontos de entrada, componentes sensíveis e "
                          "fronteiras de confiança) e escolha dos guias de revisão da "
                          "stack identificada."},
            {"fase": "Fase 2", "nome": "Busca guiada pelo catálogo",
             "descricao": "Verificação das 14 categorias do catálogo por busca de padrões, "
                          "análise semântica, configuração de infraestrutura, revisão "
                          "automatizada e leitura do código pela IA."},
            {"fase": "Fase 3", "nome": "Segredos e dependências",
             "descricao": "Busca de chaves, tokens e credenciais e cruzamento das versões "
                          "das bibliotecas com bases públicas de vulnerabilidades."},
            {"fase": "Fase 4", "nome": "Validação dos achados",
             "descricao": "Conferência automática de arquivo, linha e trecho, sem IA, e "
                          "segunda leitura independente que contesta cada achado antes "
                          "do relatório."},
            {"fase": "Fase 5", "nome": "Modelo de ameaças e relatório",
             "descricao": "Rascunho do modelo de ameaças no formato STRIDE, ligado aos "
                          "achados, e consolidação do relatório."},
        ],
        "ferramentas": list(scan.tools_used),
    }
    superficie = {
        "texto": (f"O projeto tem {_n(scan.files_total)} arquivos de texto analisados"
                  + (f", {_n(scan.surface.get('lines'))} linhas"
                     if scan.surface.get("lines") else "")
                  + (f" e {scan.surface.get('routes', 0)} rotas de servidor identificadas"
                     if scan.surface.get("routes") else "") + "."),
        "fingerprinting": stack_mod.fingerprint(stk),
        "subdominios": [],
        "arquivos": [{"arquivo": a["path"], "lado": a["side"], "achados": a["findings"],
                      "lido_por_ia": a["reviewed"]}
                     for a in scan.files if a.get("findings")][:60],
    }
    meta = {"tipo_teste": "Revisão de Código com Foco em Segurança",
            "ambiente": "Desenvolvimento",
            "tipo_relatorio": "Relatório Técnico e Executivo de Revisão de Código com "
                              "Foco em Segurança"}
    return meta, escopo, metodologia, superficie


def _scan(scan: Scan) -> tuple[dict, dict, dict, dict]:
    s = scan.surface or {}
    hosts: dict[str, list[Finding]] = {}
    for f in scan.findings:
        if f.host:
            hosts.setdefault(f.host, []).append(f)
    tipo = ("Teste de Segurança Automatizado, Externo, "
            + ("Autenticado" if scan.authenticated else "Não Autenticado"))
    escopo = {
        "texto": (f"Varredura automatizada de {scan.target} e de seus subdomínios, a partir "
                  "da internet"
                  + (", incluindo testes ativos." if scan.active_tests else
                     ", sem testes intrusivos.")),
        "dominios": [scan.target] + sorted(h for h in hosts if h != scan.target)[:30],
        "ip": "", "infraestrutura": "", "tipo_teste": tipo,
        "subdominios_testados": (f"{s.get('subdomains', 0)} subdomínios mapeados "
                                 f"({s.get('live_hosts', 0)} com serviço HTTP ativo)"),
        "periodo": data_extenso(scan.created_at),
        "fora_escopo": ["Engenharia social e ataques a pessoas",
                        "Negação de serviço",
                        "Sistemas fora do domínio informado"]
        + ([] if scan.active_tests else ["Testes intrusivos (injeção ativa e escrita)"]),
        "autorizacao": scan.authorization,
    }
    metodologia = {
        "descricao": ("A varredura percorre reconhecimento, exposições, vulnerabilidades "
                      "conhecidas e configuração. Achados apontados por duas fontes "
                      "independentes são tratados como confirmados."),
        "fases": [
            {"fase": "Fase 1", "nome": "Reconhecimento",
             "descricao": "Enumeração de subdomínios, hosts ativos, portas, serviços e "
                          "tecnologias."},
            {"fase": "Fase 2", "nome": "Exposições e conteúdo",
             "descricao": "Arquivos sensíveis, segredos em JavaScript, armazenamento em "
                          "nuvem e superfícies de API."},
            {"fase": "Fase 3", "nome": "Vulnerabilidades",
             "descricao": "Vulnerabilidades conhecidas por versão e testes de injeção, "
                          "quando habilitados."},
            {"fase": "Fase 4", "nome": "Configuração",
             "descricao": "CORS, cabeçalhos de segurança, cookies e proteção de e-mail."},
        ],
        "ferramentas": list(scan.tools_used),
    }
    rotulos = [("subdomains", "Subdomínios"), ("live_hosts", "Hosts ativos"),
               ("open_ports", "Portas abertas"), ("technologies", "Tecnologias"),
               ("urls", "URLs mapeadas"), ("parameters", "Parâmetros"),
               ("sensitive_files", "Arquivos sensíveis"),
               ("secrets_js", "Segredos em JavaScript"),
               ("supabase_endpoints", "Endpoints Supabase"), ("s3_buckets", "Buckets S3")]
    superficie = {
        "texto": "Superfície de ataque mapeada pela varredura automatizada.",
        "fingerprinting": [{"categoria": r, "detalhe": str(s[k])} for k, r in rotulos
                           if s.get(k)],
        "subdominios": [
            {"subdominio": h, "http": "",
             "tecnologia": "Vulnerável (" + ", ".join(x.vid for x in fs[:4] if x.vid) + ")"}
            for h, fs in sorted(hosts.items())][:40],
    }
    meta = {"tipo_teste": tipo, "ambiente": "Produção",
            "tipo_relatorio": "Relatório Técnico e Executivo de Teste de Segurança "
                              "Automatizado"}
    return meta, escopo, metodologia, superficie


def _revisao_posterior(scan: Scan) -> str:
    """Frase sobre o que mudou depois da auditoria, por decisão de quem usa a ferramenta."""
    corrigidos = sum(1 for f in scan.findings if f.triage == "corrigido")
    falsos = sum(1 for f in scan.findings if f.triage == "falso")
    partes = []
    if corrigidos:
        partes.append(f"{corrigidos} " + ("achado foi informado como corrigido"
                                          if corrigidos == 1 else
                                          "achados foram informados como corrigidos"))
    if falsos:
        partes.append(f"{falsos} " + ("foi marcado como alarme falso e saiu da lista"
                                      if falsos == 1 else
                                      "foram marcados como alarme falso e saíram da lista"))
    if not partes:
        return ""
    return ("Depois da auditoria, na revisão feita pelo responsável, " + " e ".join(partes)
            + ". A correção só é confirmada por uma nova auditoria.")


def build(scan: Scan) -> dict:
    """Monta o findings.json de uma execução concluída."""
    validos = [f for f in scan.findings if f.triage != "falso"]
    falsos = [{"titulo": f.title, "arquivo": f.file, "linha": f.line or 0,
               "regra": next(iter(reversed(f.tags or [])), ""),
               "motivo": "Marcado como alarme falso por quem revisou o resultado."}
              for f in scan.findings if f.triage == "falso"]
    revisao = _revisao_posterior(scan)
    parte_meta, escopo, metodologia, superficie = (
        _review(scan) if scan.mode == "review" else _scan(scan))
    cliente = scan.owner or scan.target
    meta = {
        "empresa": cliente,
        "tipo_teste": parte_meta["tipo_teste"],
        "contratante": scan.owner or "Não informado",
        "data_execucao": data_extenso(scan.created_at),
        "ambiente": parte_meta["ambiente"],
        "data_elaboracao": data_extenso(scan.finished_at or time.time()),
        "tipo_relatorio": parte_meta["tipo_relatorio"],
        "versao": "1.0",
        "classificacao_detalhe": ("CONFIDENCIAL - contém detalhes de vulnerabilidades e "
                                  "trechos do material analisado; a guarda segura deste "
                                  "documento é de responsabilidade de quem o recebe"),
    }
    return {
        "meta": meta,
        "sumario_executivo": "\n\n".join(x for x in (scan.summary, revisao) if x),
        "escopo": escopo,
        "metodologia": metodologia,
        "superficie": superficie,
        "cadeia_ataque": [{"passo": c.get("passo", ""), "descricao": c.get("descricao", "")}
                          for c in scan.attack_chain],
        "vulnerabilidades": [_vulnerabilidade(f, scan) for f in validos],
        "testes_sem_exploracao": [{"vetor": n.get("vetor", ""), "testado": n.get("testado", ""),
                                   "motivo": n.get("motivo", "")} for n in scan.not_found],
        "conclusao": scan.conclusion,
        "openklock": {
            "versao": __version__, "modo": scan.mode, "alvo": scan.target,
            "execucao": scan.id, "perfil": scan.profile,
            "emissor": report_company(),
            # Capa: de quem é o código e quem fez a avaliação. Sem empresa configurada, a
            # avaliação é atribuída à própria ferramenta, nunca ao dono do código.
            "proprietario": scan.owner or "",
            "realizado_por": (report_company()
                              or f"OpenKlock {__version__} (auditoria automatizada)"),
            "ia": {"provedor": scan.ai_provider, "modelo": scan.ai_model,
                   "uso": scan.ai_usage},
            "limitacoes": list(scan.limitations),
            "indicios_descartados": list(scan.discarded) + falsos,
            "plano": plano.montar(validos),
            "mapa": scan.project_map,
            "cobertura": scan.coverage,
            "guias": scan.guides,
            "modelo_ameacas": scan.threat_model,
        },
    }
