"""Busca de indícios por padrões (Fase 2 da metodologia, parte automática).

Aplica as regras do catálogo a cada arquivo e roda as verificações estruturais, que
dependem de mais de um arquivo ou da ausência de algo (tabela sem RLS, rota sem sessão,
projeto sem limite de requisições).

O resultado são indícios (Hit) com arquivo e linha. Regras de precisão alta já valem como
achado; as demais são confirmadas ou descartadas pela IA, que lê o arquivo. Sem IA, elas
aparecem marcadas para revisão.

Nenhum valor de segredo sai deste módulo em claro: o trecho exibido é mascarado e o valor
bruto fica em um campo separado, usado apenas para censurar o código antes de enviá-lo à
IA.
"""

from __future__ import annotations

import base64
import json
import math
import re
from dataclasses import dataclass, field

from ..textutil import mascarar
from . import catalog
from .workspace import Checkout, SourceFile, read_text

MAX_LINE = 1200


@dataclass
class Hit:
    rule_id: str
    category: int
    title: str
    severity: str
    file: str
    line: int
    line_end: int = 0
    match: str = ""              # trecho casado, já mascarado se for segredo
    confirmed: bool = False
    detail: str = ""
    fix: str = ""
    cwe: str = ""
    owasp: str = ""
    vector: str = ""
    secret: str = ""             # valor bruto (só para censura; nunca é exibido)
    source: str = "padroes"
    occurrences: list[tuple[str, int, str]] = field(default_factory=list)  # (arq, linha, nota)
    note: str = ""               # complemento da descrição (ex.: lista de tabelas)
    project: bool = False        # achado do projeto como um todo
    cve: str = ""                # CVE principal (dependências), usado na priorização
    # Campos preenchidos quando o achado vem da leitura pela IA.
    ai: bool = False
    confirms: str = ""           # regra do indício que a IA confirmou
    explanation: str = ""
    impact: str = ""
    recommendations: list[str] = field(default_factory=list)
    beginner: str = ""
    priority: str = ""
    effort: str = ""


@dataclass
class FileInfo:
    path: str
    side: str = "outro"          # cliente | servidor | compartilhado | config | outro
    lines: int = 0
    route: bool = False
    test: bool = False
    hits: int = 0
    reviewed: bool = False       # lido pela IA


# ------------------------------------------------------------ classificação

_SERVER_LANG = {".py", ".rb", ".php", ".go", ".java", ".cs", ".kt", ".rs", ".ex", ".exs"}
_JS = set(catalog.JS)
_SERVER_PATH = re.compile(
    r"(?:^|/)(?:api|server|functions|backend|routes?|controllers?|middlewares?|handlers?|"
    r"services|workers?|jobs|cron|lambdas?|edge-functions|trpc|graphql|resolvers)(?:/|$)",
    re.I)
_SERVER_FILE = re.compile(
    r"(?:^|/)(?:route|middleware|server|\+server|\+page\.server|\+layout\.server|"
    r"hooks\.server|actions?|proxy|index\.server)\.[cm]?[jt]sx?$|\.server\.[cm]?[jt]sx?$",
    re.I)
_CLIENT_PATH = re.compile(
    r"(?:^|/)(?:components?|hooks|client|frontend|public|views|screens|ui|layouts|stores?|"
    r"contexts?|providers|composables|widgets)(?:/|$)", re.I)
_TEST_PATH = re.compile(
    r"(?:^|/)(?:__tests__|__mocks__|tests?|specs?|e2e|cypress|playwright|fixtures|mocks?|"
    r"stories)(?:/|$)|\.(?:test|spec|stories|e2e)\.[cm]?[jt]sx?$|(?:^|/)test_[^/]+\.py$|"
    r"_test\.(?:py|go)$", re.I)
_ROUTE_PATH = re.compile(
    r"(?:^|/)app/(?:.*/)?route\.[cm]?[jt]s$|(?:^|/)pages/api/|(?:^|/)server/api/|"
    r"(?:^|/)supabase/functions/[^/]+/index\.[jt]s$|(?:^|/)(?:netlify/)?functions/[^/]+"
    r"\.[cm]?[jt]s$|^api/[^/].*\.[cm]?[jt]s$|\+server\.[jt]s$", re.I)
_ROUTE_CODE = re.compile(
    r"\b(?:app|router|server|api|fastify)\.(?:get|post|put|patch|delete|all)\s*\(\s*[\"'`/]"
    r"|@(?:app|router|bp|blueprint|api)\.(?:get|post|put|patch|delete|route)\s*\("
    r"|^\s*def\s+\w+\s*\(\s*request\b|export\s+(?:async\s+)?function\s+"
    r"(?:GET|POST|PUT|PATCH|DELETE)\b|export\s+const\s+(?:GET|POST|PUT|PATCH|DELETE)\b"
    r"|Deno\.serve\s*\(|serve\s*\(\s*async", re.M)


def side_of(path: str, text: str, stack: dict) -> str:
    """De que lado o arquivo roda: cliente (chega ao navegador), servidor ou outro."""
    ext = "." + path.rsplit(".", 1)[-1].lower() if "." in path.rsplit("/", 1)[-1] else ""
    cabeca = text[:400]
    if ext in _SERVER_LANG:
        return "servidor"
    if ext not in _JS and ext not in (".html", ".htm"):
        return "config"
    if re.search(r"^\s*[\"']use client[\"']", cabeca, re.M):
        return "cliente"
    if re.search(r"^\s*[\"']use server[\"']", cabeca, re.M):
        return "servidor"
    if _SERVER_FILE.search(path) or _ROUTE_PATH.search(path):
        return "servidor"
    if ext in (".vue", ".svelte", ".html", ".htm"):
        return "cliente"
    em_servidor = bool(_SERVER_PATH.search(path))
    if stack.get("somente_front") and not em_servidor:
        return "cliente"
    if em_servidor:
        return "servidor"
    if _CLIENT_PATH.search(path):
        return "cliente"
    if ext in (".tsx", ".jsx"):
        # No App Router do Next.js, componente sem "use client" roda no servidor.
        if "Next.js" in (stack.get("frameworks") or []) and re.search(r"(?:^|/)app/", path):
            return "compartilhado"
        return "cliente"
    return "compartilhado"


# ---------------------------------------------------------------- segredos

_PLACEHOLDER = re.compile(
    r"(?i)^(?:x{3,}|\*{3,}|\.{3,}|<.*>|\$\{.*\}|\{\{.*\}\}|%\w+%|change[-_ ]?me|"
    r"placeholder|dummy|sample|todo|fixme|null|none|undefined|true|false|"
    r"(?:your|seu|sua|my|meu|minha|insert|coloque|digite|example|exemplo)[-_ a-z0-9]*|"
    r"[a-z_]+_here|aqui)$")
_PLACEHOLDER_PARTE = re.compile(r"(?i)your[-_ ]|xxxx|\.\.\.|example\.com|<[a-z_ -]+>")


def entropy(valor: str) -> float:
    if not valor:
        return 0.0
    freq: dict[str, int] = {}
    for c in valor:
        freq[c] = freq.get(c, 0) + 1
    n = len(valor)
    return -sum(q / n * math.log2(q / n) for q in freq.values())


def looks_secret(valor: str) -> bool:
    """O valor tem cara de credencial de verdade (e não de exemplo ou de texto)?"""
    v = (valor or "").strip().strip("\"'`")
    if len(v) < 8 or _PLACEHOLDER.match(v) or _PLACEHOLDER_PARTE.search(v):
        return False
    if entropy(v) < 2.8:
        return False
    tem_digito = any(c.isdigit() for c in v)
    mistura = any(c.islower() for c in v) and any(c.isupper() for c in v)
    especial = any(not c.isalnum() and c not in "_-./" for c in v)
    return tem_digito or mistura or especial


_PREFIXO_CONHECIDO = re.compile(
    r"^(?:sk-|sk_live_|sk_test_|rk_live_|AKIA|ASIA|gh[pousr]_|github_pat_|xox[baprs]-|"
    r"-----BEGIN )")

_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.(eyJ[A-Za-z0-9_-]{8,})\.[A-Za-z0-9_-]{6,}")


def jwt_role(token: str) -> str | None:
    """Papel declarado no payload de um JWT ('' se não houver), ou None se não for JWT."""
    m = _JWT.search(token or "")
    if not m:
        return None
    corpo = m.group(1)
    try:
        dados = json.loads(base64.urlsafe_b64decode(corpo + "=" * (-len(corpo) % 4)))
    except Exception:
        return None
    return str(dados.get("role") or "") if isinstance(dados, dict) else None


_DOTENV = re.compile(r"(?:^|/)\.env(?:\.(?!example$|sample$|template$|dist$|defaults?$|"
                     r"test$|ci$|schema$)[\w.-]+)?$", re.I)
_ENV_LINHA = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.]*)\s*=\s*(.*?)\s*$")
_ENV_SEGREDO = re.compile(r"SECRET|TOKEN|PASSWORD|PASSWD|PASS$|PWD|SENHA|PRIVATE|CREDENTIAL|"
                          r"(?<!PUBLISHABLE_)(?<!PUBLIC_)(?<!ANON_)KEY$|SERVICE_ROLE|DSN|"
                          r"DATABASE_URL|DB_URL|CONNECTION|WEBHOOK", re.I)
_ENV_PUBLICO = re.compile(r"ANON_KEY|PUBLISHABLE|PUBLIC_KEY$|SITE_KEY|_URL$|_HOST$|_PORT$|"
                          r"_ID$|_REGION$|NODE_ENV|_ENV$", re.I)
_URL_COM_SENHA = re.compile(r"://[^/\s:@]+:([^/\s:@]{4,})@")

# Em arquivo .env só entram as regras que apontam um problema próprio (variável pública
# com segredo). O restante é coberto pelo achado único do arquivo versionado.
_REGRAS_NO_DOTENV = {"baas-service-role-publica", "ia-chave-publica", "cfg-segredo-publico",
                     "seg-chave-privada"}


def is_dotenv(path: str) -> bool:
    return bool(_DOTENV.search(path))


def dotenv_secrets(text: str) -> list[tuple[int, str, str]]:
    """Variáveis com cara de credencial e valor preenchido: [(linha, nome, valor)]."""
    achados = []
    for i, linha in enumerate(text.splitlines(), 1):
        if linha.lstrip().startswith("#"):
            continue
        m = _ENV_LINHA.match(linha)
        if not m:
            continue
        nome, valor = m.group(1), m.group(2).strip().strip("\"'")
        if not valor:
            continue
        papel = jwt_role(valor)
        if papel == "anon":
            continue
        com_senha = _URL_COM_SENHA.search(valor)
        if papel == "service_role" or com_senha:
            achados.append((i, nome, com_senha.group(1) if com_senha else valor))
            continue
        if _ENV_PUBLICO.search(nome) and not re.search(r"SECRET|SERVICE_ROLE|PRIVATE", nome,
                                                      re.I):
            continue
        if _PREFIXO_CONHECIDO.match(valor) and len(valor) >= 20:
            achados.append((i, nome, valor))
        elif _ENV_SEGREDO.search(nome) and looks_secret(valor):
            achados.append((i, nome, valor))
    return achados


_PEM_INICIO = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
_PEM_FIM = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
_PEM_CORPO = re.compile(r"""[\s"'`+]*[A-Za-z0-9+/=]{8,}[\\nr"'`,+;\s]*""")


def _censurar_chave_privada(text: str) -> str:
    """Apaga o corpo de blocos de chave privada, linha a linha.

    A regra encontra a chave pelo cabeçalho, então o valor conhecido é só o cabeçalho: sem
    isto, o conteúdo da chave apareceria no trecho exibido. O número de linhas não muda,
    para a numeração do trecho continuar valendo.
    """
    if "PRIVATE KEY" not in text:
        return text
    saida, dentro = [], False
    for linha in text.split("\n"):
        ini = _PEM_INICIO.search(linha)
        if ini:
            fim = _PEM_FIM.search(linha, ini.end())
            resto = linha[ini.end():fim.start()] if fim else linha[ini.end():]
            linha = (linha[:ini.end()] + ("****" if resto.strip() else "")
                     + (linha[fim.start():] if fim else ""))
            dentro = not fim
        elif dentro:
            fim = _PEM_FIM.search(linha)
            if fim:
                linha, dentro = "****" + linha[fim.start():], False
            elif _PEM_CORPO.fullmatch(linha):
                linha = "****"
            elif linha.strip():
                dentro = False
        saida.append(linha)
    return "\n".join(saida)


def redact(text: str, segredos: list[str]) -> str:
    """Troca cada segredo conhecido por sua forma mascarada (para exibir e para a IA)."""
    text = _censurar_chave_privada(text)
    for s in sorted({x for x in segredos if x and len(x) >= 6
                     and not x.startswith("-----BEGIN")}, key=len, reverse=True):
        text = text.replace(s, mascarar(s))
    return text


# ------------------------------------------------------------ regras por linha

_COMENTARIO = ("//", "#", "*", "/*", "<!--", "--")


class _Compilada:
    __slots__ = ("cat", "rule", "rx", "requires", "unless", "paths", "not_paths")

    def __init__(self, cat: catalog.Category, rule: catalog.Rule):
        self.cat, self.rule = cat, rule
        self.rx = rule.regex()
        self.requires = re.compile(rule.requires, re.I) if rule.requires else None
        self.unless = re.compile(rule.unless, re.I) if rule.unless else None
        self.paths = re.compile(rule.paths, re.I) if rule.paths else None
        self.not_paths = re.compile(rule.not_paths, re.I) if rule.not_paths else None


_REGRAS: list[_Compilada] | None = None


def _regras() -> list[_Compilada]:
    global _REGRAS
    if _REGRAS is None:
        _REGRAS = [_Compilada(c, r) for c in catalog.CATALOG for r in c.rules]
    return _REGRAS


def _hit(c: _Compilada, path: str, line: int, trecho: str, segredo: str = "",
         line_end: int = 0) -> Hit:
    r = c.rule
    return Hit(rule_id=r.id, category=c.cat.number, title=r.title, severity=r.severity,
               file=path, line=line, line_end=line_end or line,
               match=mascarar(segredo) if segredo else trecho.strip()[:200],
               confirmed=r.confirmed, detail=r.detail, fix=r.fix, cwe=r.cwe or c.cat.cwe,
               owasp=r.owasp or c.cat.owasp, vector=r.vector, secret=segredo)


def scan_text(path: str, text: str, side: str, is_test: bool = False) -> list[Hit]:
    """Aplica as regras do catálogo ao conteúdo de um arquivo."""
    nome = path.rsplit("/", 1)[-1]
    ext = "." + nome.rsplit(".", 1)[-1].lower() if "." in nome else ""
    dotenv = is_dotenv(path)
    aplicaveis = []
    for c in _regras():
        r = c.rule
        if dotenv and r.id not in _REGRAS_NO_DOTENV:
            continue
        if is_test and not (r.confirmed and r.secret):
            continue
        if r.ext and ext not in r.ext:
            continue
        if c.paths and not c.paths.search(path):
            continue
        if c.not_paths and c.not_paths.search(path):
            continue
        if r.client_only and side != "cliente":
            continue
        if r.server_only and side not in ("servidor", "compartilhado"):
            continue
        if c.requires and not c.requires.search(text):
            continue
        if c.unless and c.unless.search(text):
            continue
        aplicaveis.append(c)
    if not aplicaveis:
        return []

    hits: list[Hit] = []
    linhas = text.split("\n")
    por_linha = [c for c in aplicaveis if not c.rule.multiline]
    for i, linha in enumerate(linhas, 1):
        if not linha or len(linha) > 6 * MAX_LINE:
            continue
        comentario = linha.lstrip().startswith(_COMENTARIO) and not dotenv
        for c in por_linha:
            r = c.rule
            if comentario and not r.secret:
                continue
            if len(linha) > MAX_LINE and not r.secret:
                continue
            m = c.rx.search(linha)
            if not m:
                continue
            segredo = ""
            if r.secret:
                segredo = m.group(r.placeholder_group) if r.placeholder_group else m.group(0)
                if r.placeholder_group and not looks_secret(segredo):
                    continue
                if not r.placeholder_group and _PLACEHOLDER_PARTE.search(segredo):
                    continue
            hits.append(_hit(c, path, i, m.group(0), segredo))
    for c in aplicaveis:
        if not c.rule.multiline:
            continue
        for m in c.rx.finditer(text):
            ini = text.count("\n", 0, m.start()) + 1
            fim = text.count("\n", 0, m.end()) + 1
            hits.append(_hit(c, path, ini, " ".join(m.group(0).split()), line_end=fim))
    return hits


def _dedupe(hits: list[Hit]) -> list[Hit]:
    """Na mesma linha e categoria fica um indício só (o confirmado, depois o mais grave)."""
    ordem = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
    melhor: dict[tuple, Hit] = {}
    for h in hits:
        k = (h.file, h.line, h.category)
        atual = melhor.get(k)
        if atual is None or (h.confirmed, ordem.get(h.severity, 0)) > \
                (atual.confirmed, ordem.get(atual.severity, 0)):
            melhor[k] = h
    return list(melhor.values())


# ------------------------------------------------------- verificações estruturais

def _structural(rule_id: str, file: str, line: int, **kw) -> Hit:
    cat, r = catalog.ALL_RULES[rule_id]
    h = Hit(rule_id=r.id, category=cat.number, title=r.title, severity=r.severity,
            file=file, line=line, line_end=line, confirmed=r.confirmed, detail=r.detail,
            fix=r.fix, cwe=r.cwe or cat.cwe, owasp=r.owasp or cat.owasp, vector=r.vector)
    for k, v in kw.items():
        setattr(h, k, v)
    return h


_SENSIVEL = re.compile(
    r"user|usuario|perfil|perfis|profile|cliente|customer|pedido|order|pagamento|payment|"
    r"cartao|card|fatura|invoice|endereco|address|paciente|patient|mensage|message|token|"
    r"secret|chave|assinatura|subscription|lead|contato|contact|documento|document|"
    r"account|conta|admin|funcionario|employee|salario|saldo|wallet|carteira|prontuario",
    re.I)


def _sem_comentarios_sql(sql: str) -> str:
    """Remove comentários preservando as quebras de linha (para manter os números)."""
    sql = re.sub(r"/\*.*?\*/", lambda m: re.sub(r"[^\n]", " ", m.group(0)), sql, flags=re.S)
    return re.sub(r"--[^\n]*", lambda m: " " * len(m.group(0)), sql)


_TABELA = r"(?:\"?(\w+)\"?\.)?\"?(\w+)\"?"


def check_sql(sqls: dict[str, str], stack: dict) -> list[Hit]:
    """Supabase: tabelas sem RLS e políticas com condição true, olhando todas as migrações."""
    if "Supabase" not in (stack.get("baas") or []):
        return []
    criadas: dict[str, tuple[str, int]] = {}
    com_rls: set[str] = set()
    sem_rls_explicito: set[str] = set()
    hits: list[Hit] = []
    for path in sorted(sqls):
        limpo = _sem_comentarios_sql(sqls[path])
        for m in re.finditer(r"create\s+table\s+(?:if\s+not\s+exists\s+)?" + _TABELA,
                             limpo, re.I):
            esquema, tabela = (m.group(1) or "public").lower(), m.group(2).lower()
            if esquema == "public":
                criadas.setdefault(tabela, (path, limpo.count("\n", 0, m.start()) + 1))
        for m in re.finditer(r"alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?" + _TABELA +
                             r"\s+(enable|disable|force)\s+row\s+level\s+security",
                             limpo, re.I):
            tabela = m.group(2).lower()
            (sem_rls_explicito if m.group(3).lower() == "disable" else com_rls).add(tabela)
        for m in re.finditer(r"create\s+policy\s+(\"[^\"]+\"|\w+)\s+on\s+" + _TABELA +
                             r"([^;]*)", limpo, re.I):
            tabela, resto = m.group(3).lower(), m.group(4)
            if not re.search(r"(?:using|with\s+check)\s*\(\s*true\s*\)", resto, re.I):
                continue
            op = (re.search(r"\bfor\s+(select|insert|update|delete|all)\b", resto, re.I)
                  or [None, "all"])[1].lower()
            linha = limpo.count("\n", 0, m.start()) + 1
            fim = limpo.count("\n", 0, m.end()) + 1
            sensivel = bool(_SENSIVEL.search(tabela))
            if op == "select" and not sensivel:
                continue      # leitura pública de dado não sensível costuma ser intencional
            escrita = op != "select"
            hits.append(_structural(
                "baas-politica-permissiva", path, linha, line_end=fim,
                confirmed=escrita, severity="critical" if op == "all" else "high",
                vector=catalog.V_LEITURA_TOTAL if op == "all" else (
                    catalog.V_ALTO_SEM_AUTH if escrita else catalog.V_VAZAMENTO),
                note=f"Tabela {tabela}, operação {op}.",
                match=" ".join(m.group(0).split())[:200]))
    faltando = sorted(t for t in criadas if t not in com_rls and t not in sem_rls_explicito)
    if faltando:
        sensiveis = [t for t in faltando if _SENSIVEL.search(t)]
        primeira = (sensiveis or faltando)[0]
        arq, linha = criadas[primeira]
        hits.append(_structural(
            "baas-tabela-sem-rls", arq, linha,
            severity="critical" if sensiveis else "high",
            vector=catalog.V_LEITURA_TOTAL if sensiveis else catalog.V_ALTO_SEM_AUTH,
            occurrences=[(criadas[t][0], criadas[t][1], t) for t in faltando],
            note="Tabelas sem RLS: " + ", ".join(faltando) + ".",
            match=f"create table {primeira}"))
    return hits


_AUTH = re.compile(
    r"getServerSession|getSession|\bauth\(\)|currentUser|getUser\(|requireAuth|requireUser|"
    r"verifyToken|verify_token|jwt\.verify|jwtVerify|isAuthenticated|is_authenticated|"
    r"authenticate|authorization|login_required|Depends\(\s*(?:get_current|require|auth)|"
    r"permission_classes|IsAuthenticated|\.auth\.getUser|auth\.uid|session\.user|"
    r"clerkClient|getAuth\(|withAuth|ensureAuth|passport\.|checkAuth|verifyIdToken|"
    r"verifySession|getToken\(|x-api-key|verifySignature|constructEvent",
    re.I)
_ROTA_PUBLICA = re.compile(
    r"webhook|health|ping|status|public|login|signin|sign-in|signup|sign-up|register|"
    r"cadastro|/auth/|callback|logout|sair|sitemap|robots|manifest|/og/|csp-report", re.I)
_ESCRITA = re.compile(
    r"\.(?:insert|update|upsert|delete|create|createMany|updateMany|deleteMany|remove|"
    r"destroy|save|set|add)\s*\(|writeFile|unlink|\bexec(?:Sync)?\s*\(|\bspawn\s*\(|"
    r"chat\.completions|messages\.create|generateText|streamText|generateContent|"
    r"sendMail|send_mail|\.emails\.send|sms|stripe\.|INSERT\s+INTO|UPDATE\s+\w+\s+SET|"
    r"DELETE\s+FROM", re.I)
_TABELA_LIDA = re.compile(r"\.from\(\s*[\"'`](\w+)[\"'`]|\bFROM\s+(\w+)|prisma\.(\w+)\.",
                          re.I)
_HANDLER = re.compile(
    r"export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE)\b|export\s+const\s+"
    r"(?:GET|POST|PUT|PATCH|DELETE)\b|export\s+default\s+(?:async\s+)?function|"
    r"\b(?:app|router)\.(?:get|post|put|patch|delete)\s*\(|@(?:app|router|bp)\.\w+\s*\(|"
    r"Deno\.serve|^\s*def\s+\w+\s*\(\s*request", re.M)
_SENSIVEL_ROTA = re.compile(
    r"login|signin|sign-in|signup|sign-up|register|cadastro|reset|forgot|recuperar|recover|"
    r"\botp\b|verify|verificar|send|enviar|\bsms\b|email|checkout|payment|pagamento|chat|"
    r"completion|generate|gerar|contact|contato|newsletter|invite|convite", re.I)
_LIMITADOR = re.compile(
    r"rate.?limit|ratelimit|upstash|slowapi|throttl|limiter|captcha|turnstile|"
    r"flask[-_]limiter", re.I)
_CABECALHOS = re.compile(
    r"Content-Security-Policy|contentSecurityPolicy|\bhelmet\b|Strict-Transport-Security|"
    r"X-Frame-Options|frame-ancestors|X-Content-Type-Options|SECURE_HSTS|talisman|"
    r"secure_headers", re.I)
_LLM_CALL = re.compile(
    r"chat\.completions\.create\s*\(|messages\.create\s*\(|responses\.create\s*\(|"
    r"\b(?:generateText|streamText|generateObject)\s*\(|\.generateContent\s*\(")
_LLM_LIMITE = re.compile(r"max_?tokens|max_?completion_?tokens|max_?output_?tokens|"
                         r"maxOutputTokens", re.I)
_DEBUG_ROTA = re.compile(
    r"(?:^|/)(?:debug|_debug|__debug__|test|teste|dev|seed|playground|dump|phpinfo)"
    r"(?:/|\.[a-z]+$)", re.I)
_ADMIN_PAPEL = re.compile(r"\brole\b|papel|isAdmin|is_admin|permission|authorize|"
                          r"is_staff|is_superuser|hasRole", re.I)


_PUBLICA = re.compile(
    r"^(?:produto|product|post|artigo|article|categor|blog|noticia|news|faq|plano|plan|"
    r"pricing|preco|page|pagina|avaliac|review|comment|coment|tag|banner|evento|event|"
    r"depoimento|testimonial|servico|service|menu|cardapio|galeria|gallery)", re.I)
_SO_DADO_PUBLICO = {"auth-idor", "overfetch"}


def _tabelas(text: str) -> set[str]:
    return {t for g in _TABELA_LIDA.findall(text) for t in g if t}


def _so_publicas(tabelas: set[str]) -> bool:
    return bool(tabelas) and all(_PUBLICA.match(t) for t in tabelas)


_DOC = {".md", ".mdx", ".txt", ".rst", ".adoc"}


def _primeira_linha(text: str, rx: re.Pattern) -> int:
    m = rx.search(text)
    return text.count("\n", 0, m.start()) + 1 if m else 1


@dataclass
class ProjectScan:
    hits: list[Hit]
    files: dict[str, FileInfo]
    secrets: dict[str, list[str]]     # arquivo -> valores brutos de segredos (para censura)
    lines: int = 0
    scanned: int = 0


def scan_project(files: list[SourceFile], stack: dict, co: Checkout,
                 only: set[str] | None = None) -> ProjectScan:
    """Varre o projeto: regras por arquivo e verificações estruturais.

    `only` restringe a varredura a um conjunto de arquivos (revisão só das mudanças). As
    verificações estruturais continuam olhando o projeto inteiro, porque dependem dele.
    """
    hits: list[Hit] = []
    info: dict[str, FileInfo] = {}
    segredos: dict[str, list[str]] = {}
    sqls: dict[str, str] = {}
    rotas_sem_sessao: list[tuple[str, int, str]] = []
    rotas_admin: list[tuple[str, int, str]] = []
    rotas_sensiveis: list[tuple[str, int, str]] = []
    rotas_debug: list[tuple[str, int, str]] = []
    llm_sem_limite: list[tuple[str, int, str]] = []
    tem_limitador = tem_cabecalhos = False
    pacotes: list[SourceFile] = []
    nomes = {f.path for f in files}
    total_linhas = lidos = 0

    for f in files:
        if f.name in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
                      "uv.lock", "Pipfile.lock", "composer.lock", "Cargo.lock", "go.sum",
                      "Gemfile.lock", "bun.lock", "bun.lockb", "gradle.lockfile",
                      "packages.lock.json", "pubspec.lock"):
            continue
        text = read_text(f)
        if text is None:
            continue
        lidos += 1
        lado = side_of(f.path, text, stack)
        teste = bool(_TEST_PATH.search(f.path))
        n_linhas = text.count("\n") + 1
        total_linhas += n_linhas
        fi = FileInfo(path=f.path, side=lado, lines=n_linhas, test=teste)
        info[f.path] = fi
        no_escopo = only is None or f.path in only

        if f.ext not in _DOC:      # documentação cita os termos sem configurar nada
            if not tem_limitador and _LIMITADOR.search(text):
                tem_limitador = True
            if not tem_cabecalhos and _CABECALHOS.search(text):
                tem_cabecalhos = True
        if f.name == "package.json":
            pacotes.append(f)
        if f.ext == ".sql":
            sqls[f.path] = text

        if no_escopo:
            achados = _dedupe(scan_text(f.path, text, lado, teste))
            if any(h.rule_id in _SO_DADO_PUBLICO for h in achados) \
                    and _so_publicas(_tabelas(text)):
                achados = [h for h in achados if h.rule_id not in _SO_DADO_PUBLICO]
            hits.extend(achados)
            valores = [h.secret for h in achados if h.secret]

            if is_dotenv(f.path):
                vars_ = dotenv_secrets(text)
                if vars_:
                    valores += [v for _l, _n, v in vars_]
                    critico = any(jwt_role(v) == "service_role" for _l, _n, v in vars_)
                    hits.append(_structural(
                        "seg-env-versionado", f.path, vars_[0][0],
                        # Confirmado só quando o arquivo já está em um commit. Arquivo
                        # novo, fora do .gitignore, é indício: ainda dá tempo de evitar.
                        confirmed=co.versioned and (co.committed is None
                                                    or f.path in co.committed),
                        severity="critical" if critico else "high",
                        vector=catalog.V_LEITURA_TOTAL if critico else catalog.V_VAZAMENTO,
                        occurrences=[(f.path, l, n) for l, n, _v in vars_],
                        note="Variáveis com valor preenchido: "
                             + ", ".join(n for _l, n, _v in vars_[:12]) + ".",
                        match=f"{vars_[0][1]}=" + mascarar(vars_[0][2])))
            elif not teste:
                for m in _JWT.finditer(text):
                    papel = jwt_role(m.group(0))
                    if papel is None or papel == "anon":
                        continue
                    linha = text.count("\n", 0, m.start()) + 1
                    valores.append(m.group(0))
                    hits.append(_structural(
                        "seg-jwt-service-role" if papel == "service_role"
                        else "seg-jwt-literal", f.path, linha,
                        match=mascarar(m.group(0)), secret=m.group(0)))
            if valores:
                segredos[f.path] = valores

        # Rotas e chamadas ao modelo (alimentam as verificações do projeto).
        if lado in ("servidor", "compartilhado") and not teste and f.ext in _JS | {".py"}:
            eh_rota = bool(_ROUTE_PATH.search(f.path) or _ROUTE_CODE.search(text))
            fi.route = eh_rota
            if eh_rota:
                linha = _primeira_linha(text, _HANDLER)
                if _SENSIVEL_ROTA.search(f.path):
                    rotas_sensiveis.append((f.path, linha, ""))
                if _DEBUG_ROTA.search(f.path) and no_escopo:
                    rotas_debug.append((f.path, linha, ""))
                tem_auth = bool(_AUTH.search(text))
                if not tem_auth and not _ROTA_PUBLICA.search(f.path) and no_escopo \
                        and not _DEBUG_ROTA.search(f.path):
                    tabelas = _tabelas(text)
                    if _ESCRITA.search(text) or (tabelas and not _so_publicas(tabelas)):
                        rotas_sem_sessao.append((f.path, linha, ""))
                if re.search(r"(?:^|/)admin(?:/|\.)", f.path, re.I) and no_escopo \
                        and not _ADMIN_PAPEL.search(text):
                    rotas_admin.append((f.path, linha, ""))
            m = _LLM_CALL.search(text)
            if m and not _LLM_LIMITE.search(text) and no_escopo:
                llm_sem_limite.append((f.path, text.count("\n", 0, m.start()) + 1, ""))

    hits.extend(check_sql(sqls, stack))

    def agregado(rule_id: str, itens: list[tuple[str, int, str]], **kw) -> None:
        if itens:
            hits.append(_structural(rule_id, itens[0][0], itens[0][1],
                                    occurrences=itens[:30], **kw))

    agregado("auth-rota-sem-sessao", rotas_sem_sessao)
    agregado("auth-admin-sem-papel", rotas_admin)
    agregado("exp-endpoint-debug", rotas_debug)
    agregado("ia-sem-limite", llm_sem_limite)
    if rotas_sensiveis and not tem_limitador and only is None:
        agregado("rl-ausente", rotas_sensiveis, project=True)

    if not tem_cabecalhos and stack.get("web") and only is None:
        ancora = next((n for padrao in (
            r"(?:^|/)next\.config\.[cm]?[jt]s$", r"(?:^|/)vercel\.json$",
            r"(?:^|/)netlify\.toml$", r"(?:^|/)(?:server|app|index|main)\.[cm]?[jt]s$",
            r"(?:^|/)(?:app|main|settings)\.py$", r"(?:^|/)index\.html$",
            r"^package\.json$") for n in sorted(nomes, key=len)
            if re.search(padrao, n)), "")
        if ancora:
            hits.append(_structural("hdr-ausentes", ancora, 1, project=True))

    for pkg in pacotes:
        if pkg.path.count("/") > 2 or (only is not None and pkg.path not in only):
            continue
        pasta = pkg.path.rsplit("/", 1)[0] + "/" if "/" in pkg.path else ""
        raiz_tem = any(n in nomes for n in ("package-lock.json", "yarn.lock",
                                            "pnpm-lock.yaml", "bun.lock", "bun.lockb"))
        tem_lock = any(pasta + n in nomes for n in (
            "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
            "bun.lock", "bun.lockb")) or (pasta and raiz_tem)   # monorepo: lock na raiz
        if tem_lock:
            continue
        try:
            dados = json.loads(read_text(pkg) or "{}")
        except ValueError:
            continue
        if isinstance(dados, dict) and dados.get("dependencies"):
            hits.append(_structural("dep-sem-lockfile", pkg.path, _primeira_linha(
                read_text(pkg) or "", re.compile(r"\"dependencies\"")), project=True))

    for h in hits:
        if h.file in info:
            info[h.file].hits += 1
    return ProjectScan(hits=hits, files=info, secrets=segredos, lines=total_linhas,
                       scanned=lidos)
