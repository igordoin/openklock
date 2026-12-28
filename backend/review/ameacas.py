"""Rascunho do modelo de ameaças do projeto.

A partir do mapa (pontos de entrada, componentes e fronteiras de confiança), da stack e
dos achados, o OpenKlock monta um rascunho do modelo de ameaças no formato STRIDE:

  Falsificação de identidade, Adulteração, Repúdio, Vazamento de informação,
  Negação de serviço e Elevação de privilégio.

Para cada ameaça: onde ela pode acontecer neste projeto, o que já foi encontrado na
auditoria que a confirma, e o que conferir. É um ponto de partida para a equipe revisar,
útil também como evidência em ISO 27001 e em questionários de segurança de clientes.
Nada aqui é inventado pela IA: tudo sai do que foi lido no código.
"""

from __future__ import annotations

from ..models import Confidence, Finding

STRIDE = {
    "S": "Falsificação de identidade",
    "T": "Adulteração",
    "R": "Repúdio",
    "I": "Vazamento de informação",
    "D": "Negação de serviço",
    "E": "Elevação de privilégio",
}


def _relacionados(achados: list[Finding], categorias: set[int],
                  cwes: tuple[str, ...] = ()) -> list[Finding]:
    return [f for f in achados if f.category in categorias
            or any(f.cwe.startswith(c) for c in cwes)]


def _situacao(rel: list[Finding]) -> str:
    if any(f.confidence == Confidence.CONFIRMED for f in rel):
        return "falha encontrada"
    if rel:
        return "indício a revisar"
    return "sem achado nesta auditoria"


def construir(mapa: dict, stack: dict, achados: list[Finding]) -> dict:
    comps = {c["id"]: c for c in mapa.get("componentes", [])}
    entradas = mapa.get("entradas", [])
    escrita = [e for e in entradas if e["metodo"] in ("POST", "PUT", "PATCH", "DELETE", "ANY")]
    sem_login = [e for e in entradas if e["protecao"] == "nenhum sinal de login"]
    webhooks = [e for e in entradas if "webhook" in e["caminho"].lower()]
    tem_auth = "autenticacao" in comps or bool(stack.get("auth")) or bool(stack.get("baas"))
    baas = stack.get("baas") or []

    def onde_entradas(lista: list[dict], n: int = 5) -> str:
        if not lista:
            return ""
        nomes = [f"{e['metodo']} {e['caminho']}" for e in lista[:n]]
        return ", ".join(nomes) + (f" e mais {len(lista) - n}" if len(lista) > n else "")

    # ---------------------------------------------------------------- ativos e atores
    ativos = []
    if tem_auth:
        ativos.append("Contas, senhas e sessões dos usuários")
    if "banco" in comps or baas:
        ativos.append("Dados guardados no banco" + (f" ({', '.join(baas)})" if baas else ""))
    if "arquivos" in comps:
        ativos.append("Arquivos enviados pelos usuários")
    if "pagamentos" in comps or stack.get("pagamentos"):
        ativos.append("Pagamentos, créditos e planos")
    if any(k in comps for k in ("externas", "ia", "pagamentos", "email")):
        ativos.append("Chaves de serviços de terceiros")
    if "ia" in comps or stack.get("ia"):
        ativos.append("Conta do provedor de IA (uso e custo)")
    if "admin" in comps:
        ativos.append("Funções administrativas")
    if not ativos:
        ativos.append("Código e dados da aplicação")

    atores = ["Visitante sem login"]
    if tem_auth:
        atores.append("Usuário com login")
    if "admin" in comps:
        atores.append("Administrador")
    if webhooks or "externas" in comps:
        atores.append("Serviço de terceiros")
    if "ia" in comps or stack.get("ia"):
        atores.append("Conteúdo externo lido pela IA")

    # --------------------------------------------------------------------- ameaças
    ameacas: list[dict] = []

    def add(letra: str, ameaca: str, onde: str, categorias: set[int], verificar: str,
            cwes: tuple[str, ...] = ()) -> None:
        rel = _relacionados(achados, categorias, cwes)
        ameacas.append({
            "stride": letra, "tipo": STRIDE[letra], "ameaca": ameaca,
            "onde": onde or "Sem ponto específico identificado no mapa.",
            "situacao": _situacao(rel),
            "achados": [f.vid for f in rel if f.vid][:12],
            "verificar": verificar})

    if tem_auth:
        add("S", "Entrar na conta de outra pessoa com senha adivinhada, sessão forjada ou "
                 "token sem verificação.",
            onde_entradas([e for e in entradas if any(p in e["caminho"].lower() for p in (
                "login", "signin", "auth", "session", "token", "senha", "password"))])
            or ("Arquivos de login: " + ", ".join(comps["autenticacao"]["arquivos"][:4])
                if "autenticacao" in comps else ""),
            {12}, "Limite de tentativas no login, expiração da sessão, verificação da "
                  "assinatura do token e segundo fator para contas administrativas.",
            ("CWE-287", "CWE-307", "CWE-347", "CWE-613", "CWE-798", "CWE-521"))
    add("T", "Alterar dados de outros usuários ou campos que deveriam ser controlados pelo "
             "servidor (papel, preço, saldo, dono do registro).",
        onde_entradas(escrita), {3, 13, 2},
        "Em cada rota que grava dados: quem pode chamar, de quem é o registro e quais "
        "campos podem ser alterados.")
    add("R", "Ações sensíveis (pagamento, exclusão, mudança de permissão) sem registro de "
             "quem as fez.",
        ", ".join(c["nome"] for c in comps.values() if c["id"] in ("admin", "pagamentos")),
        set(), "Registro de auditoria (log) das ações administrativas e financeiras, com "
               "usuário, data e o que mudou, guardado fora do alcance de quem fez a ação.")
    add("I", "Ler dados de outras pessoas, segredos do código ou detalhes internos em "
             "mensagens de erro.",
        "; ".join(filter(None, [
            ("acesso direto do navegador a " + ", ".join(baas)) if baas else "",
            onde_entradas([e for e in entradas if e["metodo"] in ("GET", "ANY")], 4)])),
        {1, 2, 9, 14, 6}, "Regras de acesso por dono do registro, segredos só no servidor, "
                          "respostas sem campos internos e erros genéricos em produção.",
        ("CWE-639", "CWE-200", "CWE-209", "CWE-532"))
    caras = [c["nome"].lower().replace(" ia", " IA") for k, c in comps.items() if k in ("ia", "email", "arquivos",
                                                                  "pagamentos")]
    add("D", "Esgotar recursos ou gerar custo chamando repetidamente rotas caras"
             + (f" ({', '.join(caras)})" if caras else "") + ".",
        onde_entradas(entradas, 4), {12, 8},
        "Limite de requisições por usuário e por IP, tamanho máximo de entrada e de "
        "arquivo, e teto de gasto nos provedores pagos.")
    add("E", "Usuário comum alcançar funções de administrador, ou executar código e "
             "comandos no servidor.",
        onde_entradas(sem_login) and ("Pontos sem sinal de login: " + onde_entradas(sem_login)),
        {3, 4, 13}, "Checagem de papel no servidor em toda função administrativa e ausência "
                    "de execução de comando ou código com dado vindo de fora.",
        ("CWE-78", "CWE-94", "CWE-269", "CWE-284", "CWE-915"))
    if "ia" in comps or stack.get("ia"):
        add("E", "Manipular o modelo de IA com texto do usuário ou de conteúdo externo "
                 "(prompt injection) para vazar instruções, dados ou acionar ferramentas.",
            "Arquivos com IA: " + ", ".join(comps["ia"]["arquivos"][:4]) if "ia" in comps
            else "", {11}, "Separação entre instruções e dados, ferramentas com permissões "
                           "mínimas e confirmação humana para ações irreversíveis.")
    if "externas" in comps:
        add("I", "Usar o servidor para alcançar endereços internos ou de nuvem a partir de "
                 "uma URL enviada pelo usuário (SSRF).",
            "Arquivos com chamadas externas: " + ", ".join(comps["externas"]["arquivos"][:4]),
            {7}, "Lista de destinos permitidos e bloqueio de endereços internos e de "
                 "metadados de nuvem.")
    if webhooks:
        add("S", "Simular um aviso de serviço de terceiros (por exemplo, pagamento aprovado) "
                 "chamando o webhook diretamente.",
            onde_entradas(webhooks), {13},
            "Verificação da assinatura de cada webhook e descarte de eventos repetidos.")

    resumo = {k: sum(1 for a in ameacas if a["situacao"] == k)
              for k in ("falha encontrada", "indício a revisar", "sem achado nesta auditoria")}
    return {"ativos": ativos, "atores": atores, "fronteiras": mapa.get("fronteiras", []),
            "ameacas": ameacas, "resumo": resumo}


def para_markdown(alvo: str, modelo: dict) -> str:
    """Modelo de ameaças em Markdown, para baixar e editar."""
    if not modelo:
        return ""
    linhas = [f"# Modelo de ameaças: {alvo}", "",
              "Rascunho gerado pelo OpenKlock a partir da leitura do código. Revise com a "
              "equipe antes de usar como documento oficial.", "",
              "## Ativos", ""] + [f"- {a}" for a in modelo["ativos"]] + [
              "", "## Atores", ""] + [f"- {a}" for a in modelo["atores"]] + [
              "", "## Fronteiras de confiança", ""]
    for fr in modelo.get("fronteiras") or []:
        linhas.append(f"- {fr['de']} para {fr['para']}: {fr['por']}")
    if not modelo.get("fronteiras"):
        linhas.append("- Nenhuma fronteira identificada automaticamente.")
    linhas += ["", "## Ameaças (STRIDE)", ""]
    for a in modelo["ameacas"]:
        linhas += [f"### {a['tipo']}", "", a["ameaca"], "",
                   f"- **Onde:** {a['onde']}", f"- **Situação:** {a['situacao']}"
                   + (f" ({', '.join(a['achados'])})" if a["achados"] else ""),
                   f"- **O que conferir:** {a['verificar']}", ""]
    return "\n".join(linhas).rstrip() + "\n"
