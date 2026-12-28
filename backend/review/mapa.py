"""Mapa do projeto e cobertura da auditoria (camada de reconhecimento).

Antes de procurar falhas, vale saber o que existe: por onde dados entram na aplicação,
onde ficam login, banco, arquivos e chamadas a terceiros, e quais são as fronteiras de
confiança entre essas partes. O mapa é montado só pela leitura dos arquivos, sem executar
nada, e serve a três coisas:

  1. orienta a IA (a leitura de cada arquivo recebe o contexto do projeto);
  2. alimenta o rascunho do modelo de ameaças (ameacas.py);
  3. dá a cobertura: o relatório passa a dizer o que foi revisado, como, e o que ficou de
     fora, em vez de mostrar só o que foi encontrado.

As marcações de "proteção" são indícios de leitura (por exemplo, um middleware de login
citado na rota). Não substituem a verificação do código.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .patterns import FileInfo
from .workspace import SourceFile, read_text

MAX_ENTRADAS = 300
_CODIGO = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py", ".php", ".rb", ".go",
           ".java", ".kt", ".cs", ".vue", ".svelte", ".astro", ".rs", ".ex", ".exs"}

# ---------------------------------------------------------------- pontos de entrada
# (expressão, rótulo do framework, grupo do método, grupo do caminho)
_ROTAS = [
    (re.compile(r"\b(?:app|router|server|api|fastify|routes?|r)\.(get|post|put|patch|delete|"
                r"all|options)\s*\(\s*['\"`]([^'\"`]{1,160})['\"`]", re.I), "Node.js", 1, 2),
    (re.compile(r"@(?:app|router|bp|blueprint|api|\w+_bp)\.(get|post|put|patch|delete|route|"
                r"websocket)\(\s*[rf]?['\"]([^'\"]{0,160})['\"]"), "Python", 1, 2),
    (re.compile(r"\b(?:re_)?path\(\s*r?['\"]([^'\"]{0,160})['\"]"), "Django", 0, 1),
    (re.compile(r"Route::(get|post|put|patch|delete|any|match|resource|apiResource)\(\s*"
                r"['\"]([^'\"]{1,160})['\"]"), "Laravel", 1, 2),
    (re.compile(r"^\s*(get|post|put|patch|delete|resources?|match)\s+['\":]([\w/:.\-]{1,160})",
                re.M), "Rails", 1, 2),
    (re.compile(r"@(Get|Post|Put|Patch|Delete|Request)Mapping\(\s*(?:value\s*=\s*|path\s*=\s*)?"
                r"\{?\s*\"([^\"]{0,160})\""), "Spring", 1, 2),
    (re.compile(r"\.(HandleFunc|Handle|GET|POST|PUT|DELETE|PATCH|Get|Post|Put|Delete)\(\s*"
                r"\"(/[^\"]{0,160})\""), "Go", 1, 2),
    (re.compile(r"\[(?:Http)(Get|Post|Put|Patch|Delete)\(\s*\"([^\"]{0,160})\"\s*\)\]"),
     "ASP.NET", 1, 2),
]
_NEXT_METODO = re.compile(r"export\s+(?:async\s+)?(?:function|const)\s+(GET|POST|PUT|PATCH|"
                          r"DELETE|HEAD|OPTIONS)\b")
_ACAO_SERVIDOR = re.compile(r"^\s*['\"]use server['\"]", re.M)
_FIREBASE_FN = re.compile(r"(?:exports\.|export\s+const\s+)(\w+)\s*=\s*(?:functions\.)?"
                          r"(?:https\.)?(onRequest|onCall)\b")
_PHP_ENTRADA = re.compile(r"\$_(?:GET|POST|REQUEST|FILES|COOKIE)\b")

# Sinal de autenticação perto da rota ou no arquivo.
_AUTH = re.compile(
    r"\b(?:requireAuth|ensureAuth\w*|isAuthenticated|authenticate\w*|verifyToken|verifyJwt|"
    r"authMiddleware|withAuth|protect(?:ed)?|login_required|permission_required|"
    r"IsAuthenticated|get_current_user|current_user|getServerSession|getSession|"
    r"auth\.getUser|supabase\.auth\.getUser|currentUser|clerkMiddleware|withApiAuth\w*|"
    r"PreAuthorize|Secured|Authorize|middleware\(\s*['\"]auth|passport\.authenticate|"
    r"before_action\s+:authenticate\w*|jwt_required|@login_required|requireUser|"
    r"(?:is|ensure|require|check|verify|has)_?(?:Logged_?In|LoggedIn|Auth\w*|Authorized|"
    r"Admin|Login|Session|Role|Permission)|denyAll|appendUserId|"
    r"dvwaCurrentUser|dvwaIsLoggedIn)\b", re.I)
_PUBLICA = re.compile(r"(?:login|signin|sign-in|signup|sign-up|register|cadastro|entrar|"
                      r"health|status|ping|webhook|callback|public|forgot|reset|logout)", re.I)

# --------------------------------------------------------------------- componentes
_COMPONENTES = [
    ("banco", "Banco de dados",
     re.compile(r"\b(?:SELECT\s+[\w*]|INSERT\s+INTO|UPDATE\s+\w+\s+SET|prisma\.\w+\.|"
                r"mongoose\.|sequelize\.|knex\(|supabase\s*\.\s*from\(|\.from\(\s*['\"]\w+['\"]"
                r"\s*\)\s*\.\s*(?:select|insert|update|delete|upsert)|db\.(?:query|execute)|"
                r"cursor\.execute|\.objects\.(?:filter|get|all|raw)|DB::|createQueryBuilder|"
                r"collection\(\s*['\"])", re.I)),
    ("autenticacao", "Login e sessão",
     re.compile(r"\b(?:jwt\.sign|jwt\.verify|bcrypt|argon2|passport\.|signInWith\w+|"
                r"auth\.signIn\w*|createSession|setCookie|session\[|check_password|"
                r"make_password|password_hash|password_verify|NextAuth|clerk)\b", re.I)),
    ("arquivos", "Envio e armazenamento de arquivos",
     re.compile(r"\b(?:multer|formidable|busboy|UploadFile|request\.files|\$_FILES|"
                r"storage\s*\.\s*from\(|putObject|PutObjectCommand|createSignedUrl|"
                r"getPublicUrl|move_uploaded_file|upload\.single|upload\.array)\b", re.I)),
    ("externas", "Chamadas a serviços externos",
     re.compile(r"(?:fetch\(\s*['\"`]https?://|axios\.(?:get|post|put|delete|request)\(|"
                r"\brequests\.(?:get|post|put|delete)\(|\bhttpx\.|http\.Get\(|curl_exec|"
                r"HttpClient|RestTemplate|URLSession)", re.I)),
    ("pagamentos", "Pagamentos",
     re.compile(r"\b(?:stripe|mercadopago|mercado_pago|pagarme|pagar\.me|asaas|paypal|"
                r"checkout\.sessions|paymentIntents)\b", re.I)),
    ("ia", "Recursos de IA",
     re.compile(r"\b(?:openai|anthropic|generativeai|GoogleGenerativeAI|langchain|ollama|"
                r"chat\.completions|messages\.create|generateText|streamText)\b", re.I)),
    ("email", "Envio de e-mail",
     re.compile(r"\b(?:nodemailer|resend|sendgrid|smtplib|mailgun|postmark|send_mail|"
                r"Mail::to|SES)\b")),
    ("admin", "Área administrativa",
     re.compile(r"(?:/admin\b|isAdmin|is_admin|role\s*===?\s*['\"]admin|is_staff|"
                r"is_superuser|hasRole\(\s*['\"]admin)", re.I)),
]


@dataclass
class _Entrada:
    metodo: str
    caminho: str
    arquivo: str
    linha: int
    tipo: str
    protecao: str


def _rota_next(path: str) -> str | None:
    """Caminho público de um arquivo de rota do Next.js ou SvelteKit."""
    m = re.search(r"(?:^|/)app/(.*?)/?(?:route|\+server)\.[cm]?[jt]sx?$", path)
    if m:
        partes = [p for p in m.group(1).split("/") if p and not p.startswith("(")]
        return "/" + "/".join(partes)
    m = re.search(r"(?:^|/)pages/(api/.*)\.[cm]?[jt]sx?$", path)
    if m:
        rota = re.sub(r"/index$", "", m.group(1))
        return "/" + rota
    m = re.search(r"(?:^|/)routes/(.*?)/?\+server\.[cm]?[jt]s$", path)
    if m:
        return "/" + m.group(1)
    return None


def _protecao(texto: str, linhas: list[str], n: int, caminho: str) -> str:
    janela = "\n".join(linhas[max(0, n - 1):n + 1])
    if _AUTH.search(janela):
        return "exige login (indício)"
    if _PUBLICA.search(caminho):
        return "pública por natureza"
    if _AUTH.search(texto):
        return "login citado no arquivo"
    return "nenhum sinal de login"


def _entradas_do_arquivo(sf: SourceFile, texto: str) -> list[_Entrada]:
    saida: list[_Entrada] = []
    linhas = texto.split("\n")
    rota = _rota_next(sf.path)
    if rota is not None:
        metodos = _NEXT_METODO.findall(texto) or (["ANY"] if "pages/api" in sf.path else [])
        for m in dict.fromkeys(metodos):
            n = next((i for i, l in enumerate(linhas, 1) if re.search(rf"\b{m}\b", l)), 1)
            saida.append(_Entrada(m, rota, sf.path, n, "rota de API",
                                  _protecao(texto, linhas, n, rota)))
    if _ACAO_SERVIDOR.search(texto):
        saida.append(_Entrada("POST", "(ação de servidor)", sf.path, 1, "ação de servidor",
                              _protecao(texto, linhas, 1, sf.path)))
    m = re.search(r"(?:^|/)supabase/functions/([\w-]+)/index\.[jt]s$", sf.path)
    if m:
        saida.append(_Entrada("ANY", f"/functions/v1/{m.group(1)}", sf.path, 1,
                              "função de borda (Supabase)",
                              _protecao(texto, linhas, 1, m.group(1))))
    for fm in _FIREBASE_FN.finditer(texto):
        n = texto[:fm.start()].count("\n") + 1
        saida.append(_Entrada("ANY", fm.group(1), sf.path, n, "função (Firebase)",
                              _protecao(texto, linhas, n, fm.group(1))))
    for rx, _fw, gm, gc in _ROTAS:
        if rx.pattern.startswith(r"\b(?:re_)?path") and not sf.name.startswith("urls"):
            continue
        if "Rails" == _fw and not sf.path.endswith("routes.rb"):
            continue
        for m in rx.finditer(texto):
            n = texto[:m.start()].count("\n") + 1
            metodo = (m.group(gm) if gm else "ANY").upper()
            if metodo in ("ROUTE", "REQUEST", "HANDLEFUNC", "HANDLE", "MATCH"):
                metodo = "ANY"
            caminho = m.group(gc) or "/"
            if gm and metodo == "USE":
                continue
            saida.append(_Entrada(metodo, caminho if caminho.startswith(("/", "(")) or
                                  _fw in ("Django", "Rails") else "/" + caminho,
                                  sf.path, n, "rota", _protecao(texto, linhas, n, caminho)))
    if sf.ext == ".php" and not saida and _PHP_ENTRADA.search(texto):
        n = texto[:_PHP_ENTRADA.search(texto).start()].count("\n") + 1
        saida.append(_Entrada("ANY", "/" + sf.path, sf.path, n, "script PHP",
                              _protecao(texto, linhas, n, sf.path)))
    return saida


def construir(files: list[SourceFile], info: dict[str, FileInfo], stack: dict,
              only: set[str] | None = None) -> dict:
    """Monta o mapa: pontos de entrada, componentes sensíveis e fronteiras de confiança."""
    entradas: list[_Entrada] = []
    componentes: dict[str, set[str]] = {k: set() for k, _r, _x in _COMPONENTES}
    for sf in files:
        if sf.ext not in _CODIGO:
            continue
        fi = info.get(sf.path)
        if fi is not None and fi.test:
            continue
        texto = read_text(sf)
        if not texto:
            continue
        if len(entradas) < MAX_ENTRADAS:
            entradas += _entradas_do_arquivo(sf, texto)
        for chave, _rotulo, rx in _COMPONENTES:
            if rx.search(texto):
                componentes[chave].add(sf.path)

    vistos, unicas = set(), []
    for e in entradas:
        chave = (e.metodo, e.caminho, e.arquivo)
        if chave not in vistos:
            vistos.add(chave)
            unicas.append(e)
    unicas = unicas[:MAX_ENTRADAS]

    lado_cliente = {p for p, fi in info.items() if fi.side == "cliente"}
    comps = []
    for chave, rotulo, _rx in _COMPONENTES:
        arquivos = sorted(componentes[chave])
        if arquivos:
            comps.append({"id": chave, "nome": rotulo, "arquivos": arquivos[:20],
                          "total": len(arquivos),
                          "no_navegador": sum(1 for a in arquivos if a in lado_cliente)})

    fronteiras = []
    tem = {c["id"]: c for c in comps}
    baas = stack.get("baas") or []
    if unicas:
        fronteiras.append({"de": "Navegador ou cliente", "para": "Servidor da aplicação",
                           "por": f"{len(unicas)} ponto(s) de entrada"})
    if baas and (stack.get("somente_front") or any(
            c["no_navegador"] for c in comps if c["id"] == "banco")):
        fronteiras.append({"de": "Navegador", "para": ", ".join(baas[:2]),
                           "por": "acesso direto ao banco, protegido só pelas regras do "
                                  "serviço (RLS ou regras de segurança)"})
    if "banco" in tem:
        fronteiras.append({"de": "Servidor da aplicação", "para": "Banco de dados",
                           "por": f"{tem['banco']['total']} arquivo(s) com consultas"})
    terceiros = [tem[k]["nome"].lower().replace(" ia", " IA") for k in ("externas", "pagamentos", "ia", "email")
                 if k in tem]
    if terceiros:
        fronteiras.append({"de": "Servidor da aplicação", "para": "Serviços de terceiros",
                           "por": ", ".join(terceiros)})
    if any("webhook" in e.caminho.lower() for e in unicas):
        fronteiras.append({"de": "Serviço de terceiros", "para": "Servidor da aplicação",
                           "por": "webhooks recebidos"})
    if "ia" in tem:
        fronteiras.append({"de": "Usuário", "para": "Modelo de IA",
                           "por": "texto do usuário chega ao prompt (risco de prompt "
                                  "injection)"})

    sem_login = [e for e in unicas if e.protecao == "nenhum sinal de login"]
    return {
        "entradas": [e.__dict__ for e in unicas],
        "componentes": comps,
        "fronteiras": fronteiras,
        "resumo": {"entradas": len(unicas), "sem_sinal_de_login": len(sem_login),
                   "componentes": len(comps),
                   "arquivos_servidor": sum(1 for fi in info.values()
                                            if fi.side == "servidor"),
                   "arquivos_cliente": len(lado_cliente)},
    }


def resumo_para_ia(mapa: dict, limite: int = 1800) -> str:
    """Versão curta do mapa, enviada à IA como contexto do projeto."""
    if not mapa:
        return ""
    partes = []
    for e in mapa.get("entradas", [])[:40]:
        partes.append(f"- {e['metodo']} {e['caminho']} ({e['arquivo']}:{e['linha']}, "
                      f"{e['protecao']})")
    comps = "; ".join(f"{c['nome']}: {c['total']} arquivo(s)"
                      for c in mapa.get("componentes", []))
    texto = ("Pontos de entrada:\n" + ("\n".join(partes) or "(nenhum identificado)")
             + ("\nComponentes sensíveis: " + comps if comps else ""))
    return texto[:limite]


def cobertura(mapa: dict, files: list[SourceFile], info: dict[str, FileInfo], wstats: dict,
              lidos_ia: set[str], ferramentas: dict[str, bool], achados: list,
              only: set[str] | None = None) -> dict:
    """O que foi revisado, por qual camada, e o que ficou de fora."""
    analisados = len(only) if only is not None else len(files)
    codigo = [f for f in files if f.ext in _CODIGO and (only is None or f.path in only)]
    por_arquivo: dict[str, int] = {}
    for f in achados:
        if getattr(f, "file", ""):
            por_arquivo[f.file] = por_arquivo.get(f.file, 0) + 1

    unidades = []
    for e in mapa.get("entradas", []):
        unidades.append({"tipo": "entrada", "nome": f"{e['metodo']} {e['caminho']}",
                         "arquivo": e["arquivo"],
                         "leitura": "lido pela IA" if e["arquivo"] in lidos_ia
                         else "regras e ferramentas",
                         "achados": por_arquivo.get(e["arquivo"], 0)})
    for c in mapa.get("componentes", []):
        lidos = sum(1 for a in c["arquivos"] if a in lidos_ia)
        unidades.append({"tipo": "componente", "nome": c["nome"],
                         "arquivo": f"{c['total']} arquivo(s)",
                         "leitura": (f"{lidos} de {min(c['total'], 20)} lidos pela IA"
                                     if lidos_ia else "regras e ferramentas"),
                         "achados": sum(por_arquivo.get(a, 0) for a in c["arquivos"])})

    lacunas = []
    if lidos_ia:
        nao_lidas = [e for e in mapa.get("entradas", []) if e["arquivo"] not in lidos_ia]
        if nao_lidas:
            lacunas.append(f"{len(nao_lidas)} ponto(s) de entrada não foram lidos pela IA, "
                           "só pelas regras e ferramentas.")
    else:
        lacunas.append("Sem IA conectada, nenhum arquivo foi lido por inteiro: a cobertura "
                       "vem das regras, da análise semântica e das ferramentas.")
    sem_login = [e for e in mapa.get("entradas", []) if e["protecao"] == "nenhum sinal de login"]
    if sem_login:
        lacunas.append(f"{len(sem_login)} ponto(s) de entrada sem sinal de login no código. "
                       "Podem ser públicos de propósito; vale conferir um a um.")
    fora = wstats.get("binary", 0) + wstats.get("large", 0) + wstats.get("ignored", 0)
    if wstats.get("excluded_count"):
        lacunas.append(f"{wstats['excluded_count']} item(ns) excluído(s) pelo "
                       ".openklockignore do projeto.")
    if wstats.get("truncated"):
        lacunas.append("O projeto passou do limite de arquivos por execução.")

    camadas = [
        {"camada": "Busca por padrões do catálogo", "arquivos": analisados, "rodou": True},
        {"camada": "Análise semântica" + (f" ({ferramentas['opengrep']})"
                                          if isinstance(ferramentas.get("opengrep"), str)
                                          else " (Opengrep)"),
         "arquivos": len(codigo) if ferramentas.get("opengrep") else None,
         "rodou": bool(ferramentas.get("opengrep"))},
        {"camada": "Configuração de infraestrutura (Trivy)", "arquivos": None,
         "rodou": ferramentas.get("trivy", False)},
        {"camada": "Busca de segredos", "arquivos": analisados,
         "rodou": True},
        {"camada": "Dependências com vulnerabilidade publicada", "arquivos": None,
         "rodou": ferramentas.get("dependencias", False)},
        {"camada": "Leitura do código pela IA", "arquivos": len(lidos_ia) or None,
         "rodou": bool(lidos_ia)},
        {"camada": "Segunda leitura que contesta os achados", "arquivos": None,
         "rodou": ferramentas.get("contestacao", False)},
        {"camada": "Conferência automática de arquivo, linha e trecho", "arquivos": None,
         "rodou": True},
    ]
    return {
        "arquivos_total": len(files), "analisados": analisados,
        "arquivos_codigo": len(codigo), "lidos_ia": len(lidos_ia),
        "fora": fora, "excluidos_projeto": wstats.get("excluded_count", 0),
        "camadas": camadas, "unidades": unidades[:400], "lacunas": lacunas,
    }
