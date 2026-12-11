"""Catálogo de verificações do OpenKlock.

Aplicações geradas com IA costumam repetir o mesmo conjunto de falhas: controle de acesso
no lugar errado, segredo no cliente e configuração de BaaS aberta. O catálogo abaixo
organiza essas falhas em 14 categorias. Cada categoria tem:

  - a descrição do que verificar (usada pela IA ao ler o código e exibida na documentação);
  - regras de busca por padrões, que apontam indícios com arquivo e linha;
  - textos formais de impacto e recomendação, usados quando não há IA conectada.

Uma regra marcada como `confirmed` tem precisão alta o bastante para valer como achado
mesmo sem IA (por exemplo, uma chave privada versionada). As demais geram indícios, que a
IA confirma ou descarta lendo o arquivo. Sem IA, os indícios aparecem como "revisar".
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# Prefixos de variável de ambiente que vão para o bundle do navegador.
PUBLICO = r"(?:NEXT_PUBLIC_|VITE_|PUBLIC_|EXPO_PUBLIC_|REACT_APP_|NUXT_PUBLIC_|GATSBY_)"
# Origem de dado controlado pelo usuário em handlers web.
ENTRADA = r"(?:req\.|request\.|params\.|query\.|body\.|searchParams|ctx\.request|event\.)"
SANITIZADOR = r"DOMPurify|sanitize|sanitizeHtml|xss\(|escapeHtml|bleach"


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    pattern: str
    severity: str                 # critical | high | medium | low | info
    detail: str                   # mecanismo técnico (descrição do achado sem IA)
    fix: str                      # recomendação específica
    cwe: str = ""
    owasp: str = ""
    vector: str = ""              # vetor CVSS; vazio usa o padrão da severidade
    confirmed: bool = False       # precisão alta: vale como achado mesmo sem IA
    ext: tuple = ()               # extensões aceitas; vazio = qualquer arquivo de texto
    paths: str = ""               # regex que o caminho precisa casar
    not_paths: str = ""           # regex de caminho que exclui a regra
    requires: str = ""            # regex que precisa existir em algum ponto do arquivo
    unless: str = ""              # regex que, se existir no arquivo, descarta o indício
    client_only: bool = False     # só vale em código que chega ao navegador
    server_only: bool = False     # só vale em código de servidor
    case: bool = False            # True = diferencia maiúsculas de minúsculas
    multiline: bool = False       # casa sobre o arquivo inteiro (não linha a linha)
    secret: bool = False          # o trecho casado é um segredo: mascarar na evidência
    placeholder_group: int = 0    # grupo com o valor, para descartar valores de exemplo

    def regex(self) -> re.Pattern:
        flags = 0 if self.case else re.I
        return re.compile(self.pattern, flags | (re.S if self.multiline else 0))


@dataclass(frozen=True)
class Category:
    number: int
    key: str
    name: str
    description: str              # o que verificar (texto do catálogo)
    typical: str                  # severidade típica
    impact: str                   # impacto padrão, em registro formal
    beginner: str                 # nota para quem está começando
    cwe: str
    owasp: str
    rules: tuple = field(default_factory=tuple)
    guidance: str = ""            # pontos que dependem de leitura (só a IA verifica)

    @property
    def label(self) -> str:
        return f"{self.number}. {self.name}"


A01 = "A01:2021 - Broken Access Control"
A02 = "A02:2021 - Cryptographic Failures"
A03 = "A03:2021 - Injection"
A04 = "A04:2021 - Insecure Design"
A05 = "A05:2021 - Security Misconfiguration"
A06 = "A06:2021 - Vulnerable and Outdated Components"
A07 = "A07:2021 - Identification and Authentication Failures"
A08 = "A08:2021 - Software and Data Integrity Failures"
A09 = "A09:2021 - Security Logging and Monitoring Failures"
A10 = "A10:2021 - Server-Side Request Forgery (SSRF)"
LLM01 = "LLM01:2025 - Prompt Injection"
LLM07 = "LLM07:2025 - System Prompt Leakage"
LLM10 = "LLM10:2025 - Unbounded Consumption"

CWE_798 = "CWE-798: Use of Hard-coded Credentials"
CWE_862 = "CWE-862: Missing Authorization"
CWE_284 = "CWE-284: Improper Access Control"
CWE_347 = "CWE-347: Improper Verification of Cryptographic Signature"
CWE_639 = "CWE-639: Authorization Bypass Through User-Controlled Key"
CWE_602 = "CWE-602: Client-Side Enforcement of Server-Side Security"
CWE_89 = "CWE-89: SQL Injection"
CWE_78 = "CWE-78: OS Command Injection"
CWE_22 = "CWE-22: Path Traversal"
CWE_79 = "CWE-79: Cross-site Scripting"
CWE_942 = "CWE-942: Permissive Cross-domain Policy with Untrusted Domains"
CWE_352 = "CWE-352: Cross-Site Request Forgery"
CWE_693 = "CWE-693: Protection Mechanism Failure"
CWE_918 = "CWE-918: Server-Side Request Forgery"
CWE_601 = "CWE-601: Open Redirect"
CWE_434 = "CWE-434: Unrestricted Upload of File with Dangerous Type"
CWE_209 = "CWE-209: Generation of Error Message Containing Sensitive Information"
CWE_532 = "CWE-532: Insertion of Sensitive Information into Log File"
CWE_489 = "CWE-489: Active Debug Code"
CWE_1395 = "CWE-1395: Dependency on Vulnerable Third-Party Component"
CWE_1427 = "CWE-1427: Improper Neutralization of Input Used for LLM Prompting"
CWE_770 = "CWE-770: Allocation of Resources Without Limits or Throttling"
CWE_915 = "CWE-915: Improperly Controlled Modification of Dynamically-Determined Object Attributes"
CWE_540 = "CWE-540: Inclusion of Sensitive Information in Source Code"

V_CRITICO = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"       # 9.8
V_LEITURA_TOTAL = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"  # 9.1
V_ALTO_AUTENTICADO = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"  # 8.1
V_VAZAMENTO = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"     # 7.5
V_XSS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"           # 6.1
V_MEDIO = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"         # 5.3
V_BAIXO = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"         # 3.7

JS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro")
PY = (".py",)
CODIGO = JS + PY + (".rb", ".php", ".go", ".java", ".cs", ".kt")
CONFIG_BUILD = r"(?:^|/)(?:next|vite|webpack|nuxt|svelte|astro|rollup|vue)\.config\.[cm]?[jt]s$"


CATALOG: tuple[Category, ...] = (
    # ------------------------------------------------------------------ 1
    Category(
        number=1, key="segredos", name="Segredos e credenciais expostos",
        description=(
            "Chaves e tokens em código versionado, no bundle do front e em arquivo .env "
            "commitado. Padrões: sk-, AKIA, blocos BEGIN PRIVATE KEY, service_role, "
            "SUPABASE_SERVICE_ROLE_KEY, STRIPE_SECRET e tokens de API em strings literais. "
            "Atenção especial à chave service_role do Supabase ou a credencial de "
            "administrador em qualquer arquivo que chega ao navegador."),
        typical="Alto a Crítico",
        impact=("Um segredo presente no repositório ou no pacote entregue ao navegador pode "
                "ser obtido por qualquer pessoa com acesso a eles. Um atacante poderia usar "
                "a credencial para acessar o serviço correspondente com os privilégios da "
                "aplicação, o que pode gerar implicações relacionadas à LGPD quando há dados "
                "pessoais envolvidos."),
        beginner=("Tudo que está no repositório ou no JavaScript do site pode ser lido por "
                  "outras pessoas. Chaves secretas devem ficar em variáveis de ambiente do "
                  "servidor."),
        cwe=CWE_798, owasp=A07,
        rules=(
            Rule("seg-chave-privada", "Chave privada versionada no repositório",
                 r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----",
                 "critical", vector=V_LEITURA_TOTAL, confirmed=True, case=True,
                 detail="O arquivo contém o cabeçalho de uma chave privada em texto claro.",
                 fix="Recomenda-se remover a chave do repositório, revogá-la e emitir uma "
                     "nova, armazenada em cofre de segredos."),
            Rule("seg-aws", "Identificador de chave de acesso da AWS em código",
                 r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "high", vector=V_VAZAMENTO,
                 confirmed=True, case=True, secret=True,
                 detail="O código contém um identificador de chave de acesso da AWS em "
                        "string literal.",
                 fix="Recomenda-se revogar a chave no IAM, removê-la do histórico do "
                     "repositório e usar credenciais temporárias ou variáveis de ambiente."),
            Rule("seg-sk", "Chave de API com prefixo sk- em código",
                 r"\bsk-(?:ant-|proj-|or-)?[A-Za-z0-9_\-]{20,}", "high",
                 vector=V_VAZAMENTO, confirmed=True, case=True, secret=True,
                 detail="O código contém uma chave de API em string literal (prefixo sk-, "
                        "usado por provedores de LLM e de pagamento).",
                 fix="Recomenda-se revogar a chave, removê-la do código e carregá-la de "
                     "variável de ambiente lida apenas no servidor."),
            Rule("seg-stripe-live", "Chave secreta de produção da Stripe em código",
                 r"\b(?:sk|rk)_live_[0-9a-zA-Z]{16,}", "critical", vector=V_LEITURA_TOTAL,
                 confirmed=True, case=True, secret=True,
                 detail="O código contém uma chave secreta de produção da Stripe em string "
                        "literal.",
                 fix="Recomenda-se revogar a chave no painel da Stripe e carregá-la de "
                     "variável de ambiente do servidor."),
            Rule("seg-stripe-test", "Chave secreta de teste da Stripe em código",
                 r"\b(?:sk|rk)_test_[0-9a-zA-Z]{16,}", "medium", vector=V_MEDIO,
                 confirmed=True, case=True, secret=True,
                 detail="O código contém uma chave secreta de teste da Stripe em string "
                        "literal.",
                 fix="Recomenda-se remover a chave do código e usar variável de ambiente."),
            Rule("seg-github", "Token do GitHub em código",
                 r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})",
                 "high", vector=V_VAZAMENTO, confirmed=True, case=True, secret=True,
                 detail="O código contém um token de acesso do GitHub em string literal.",
                 fix="Recomenda-se revogar o token e usar segredo do ambiente de execução."),
            Rule("seg-slack", "Token do Slack em código",
                 r"\bxox[baprs]-[0-9A-Za-z\-]{10,}", "high", vector=V_VAZAMENTO,
                 confirmed=True, case=True, secret=True,
                 detail="O código contém um token do Slack em string literal.",
                 fix="Recomenda-se revogar o token e armazená-lo como segredo do ambiente."),
            Rule("seg-atribuicao", "Credencial atribuída em string literal",
                 r"(?<![A-Za-z0-9])[\w-]{0,40}(?:api[_-]?key|apikey|secret(?:[_-]?key)?|"
                 r"client[_-]?secret|access[_-]?token|auth[_-]?token|password|passwd|"
                 r"senha|private[_-]?key)[\"']?\s*[:=]\s*[\"'`]((?:(?!\$\{)[^\"'`\s<>{}]){12,})"
                 r"[\"'`]",
                 "high", vector=V_VAZAMENTO, secret=True, placeholder_group=1,
                 not_paths=r"\.(?:md|lock|svg)$|(?:^|/)(?:locales?|i18n|translations?)/",
                 detail="Uma variável com nome de credencial recebe um valor fixo em "
                        "string literal.",
                 fix="Recomenda-se mover o valor para variável de ambiente ou cofre de "
                     "segredos e revogar a credencial exposta."),
            Rule("seg-stripe-no-cliente", "Chave secreta da Stripe referenciada no front",
                 r"\bSTRIPE_SECRET(?:_KEY)?\b", "high", vector=V_VAZAMENTO,
                 client_only=True, ext=JS,
                 detail="Código que chega ao navegador referencia a chave secreta da Stripe.",
                 fix="Recomenda-se restringir o uso da chave secreta a rotas de servidor."),
        ),
        guidance="Verificar também credenciais em comentários, em arquivos de configuração "
                 "e em histórico de migrações.",
    ),
    # ------------------------------------------------------------------ 2
    Category(
        number=2, key="baas", name="BaaS mal configurado (Supabase, Firebase, outros)",
        description=(
            "Supabase: RLS desabilitado nas tabelas, políticas permissivas (using (true)), "
            "uso da service_role no cliente, buckets de Storage públicos sem necessidade. "
            "Firebase: regras abertas (allow read, write: if true), configuração que "
            "permite cadastro ilimitado, Firestore sem validação de propriedade do "
            "documento. Confirmar lendo os arquivos de policy e rules e o ponto onde a "
            "chave é usada."),
        typical="Alto a Crítico",
        impact=("Com o controle de acesso do BaaS ausente ou permissivo, a chave pública da "
                "aplicação passa a permitir leitura e, em alguns casos, escrita direta nos "
                "dados. Um atacante poderia consultar ou alterar registros de outros "
                "usuários sem autenticação, o que pode gerar implicações relacionadas à "
                "LGPD."),
        beginner=("No Supabase e no Firebase, o navegador fala direto com o banco. Quem "
                  "protege os dados são as regras de acesso (RLS e rules). Sem elas, "
                  "qualquer pessoa lê o banco."),
        cwe=CWE_862, owasp=A01,
        rules=(
            Rule("baas-rls-desabilitado", "RLS desabilitado em tabela do Supabase",
                 r"\bdisable\s+row\s+level\s+security\b", "critical", vector=V_LEITURA_TOTAL,
                 confirmed=True, ext=(".sql",),
                 detail="A migração desabilita explicitamente o Row Level Security da "
                        "tabela, deixando-a acessível pela API com a chave pública.",
                 fix="Recomenda-se habilitar o RLS e criar políticas explícitas por "
                     "operação, restritas ao dono do registro."),
            Rule("baas-service-role-publica",
                 "Chave service_role em variável de ambiente pública",
                 PUBLICO + r"\w*SERVICE_ROLE\w*", "critical", vector=V_CRITICO,
                 confirmed=True, case=True, cwe=CWE_798, owasp=A07,
                 detail="A chave service_role do Supabase, que ignora o RLS, é carregada de "
                        "uma variável com prefixo público e, portanto, entra no pacote "
                        "entregue ao navegador.",
                 fix="Recomenda-se usar a service_role apenas em código de servidor, em "
                     "variável sem prefixo público, e rotacionar a chave exposta."),
            Rule("baas-service-role-cliente", "Chave service_role usada em código do front",
                 r"\bservice_role\b|SERVICE_ROLE_KEY", "critical", vector=V_CRITICO,
                 client_only=True, confirmed=True, ext=JS, cwe=CWE_798, owasp=A07,
                 detail="Código que chega ao navegador referencia a chave service_role do "
                        "Supabase, que ignora todas as políticas de RLS.",
                 fix="Recomenda-se mover a operação para uma rota de servidor ou Edge "
                     "Function e usar apenas a chave anon no cliente."),
            Rule("baas-bucket-publico", "Bucket de Storage criado como público",
                 r"createBucket\s*\([^)]*public\s*:\s*true|"
                 r"insert\s+into\s+storage\.buckets[^;]*\btrue\b", "medium", vector=V_MEDIO,
                 multiline=True,
                 detail="O bucket é criado com acesso público, o que expõe todos os objetos "
                        "a quem conhecer ou enumerar o caminho.",
                 fix="Recomenda-se manter o bucket privado e servir os arquivos por URL "
                     "assinada, salvo quando o conteúdo for de fato público."),
            Rule("fb-regra-aberta", "Regra do Firebase aberta (if true)",
                 r"allow\s+[a-z,\s]+:\s*if\s+true\b", "critical", vector=V_CRITICO,
                 confirmed=True, paths=r"\.rules$",
                 detail="A regra de segurança libera a operação para qualquer cliente, sem "
                        "autenticação nem validação.",
                 fix="Recomenda-se exigir autenticação e validar a propriedade do documento "
                     "(request.auth.uid) em cada regra."),
            Rule("fb-rtdb-aberto", "Realtime Database com leitura ou escrita pública",
                 r"\"\.(?:read|write)\"\s*:\s*(?:true|\"true\")", "critical",
                 vector=V_CRITICO, confirmed=True, paths=r"rules\.json$|\.rules$",
                 detail="A regra do Realtime Database libera leitura ou escrita a qualquer "
                        "cliente.",
                 fix="Recomenda-se condicionar leitura e escrita a auth != null e à "
                     "propriedade do nó."),
            Rule("fb-so-autenticado", "Regra do Firebase sem validação de propriedade",
                 r"allow\s+[a-z,\s]+:\s*if\s+request\.auth\s*!=\s*null\s*;", "high",
                 vector=V_ALTO_AUTENTICADO, paths=r"\.rules$",
                 detail="A regra exige apenas que o cliente esteja autenticado, sem checar "
                        "se o documento pertence a ele. Qualquer conta criada acessa os "
                        "dados das demais.",
                 fix="Recomenda-se comparar request.auth.uid com o dono do documento."),
        ),
        guidance="Tabelas criadas sem 'enable row level security' e políticas com "
                 "using (true) são verificadas de forma cruzada entre as migrações.",
    ),
    # ------------------------------------------------------------------ 3
    Category(
        number=3, key="auth", name="Autenticação e autorização",
        description=(
            "Checagem de login feita só no front (rota protegida apenas por render "
            "condicional, sem verificação no backend). Rotas de API ou funções serverless "
            "sem verificação de sessão. IDOR ou BOLA: endpoint retorna o recurso pelo id da "
            "URL sem checar se pertence ao usuário ou ao tenant. JWT sem verificação de "
            "assinatura, sem expiração ou aceitando alg none. Falta de verificação de papel "
            "(qualquer usuário alcança rota de administrador)."),
        typical="Alto a Crítico",
        impact=("A ausência de verificação no servidor permite que requisições diretas à "
                "API ignorem as restrições da interface. Um atacante poderia acessar ou "
                "alterar recursos de outros usuários, ou executar operações administrativas "
                "sem o papel correspondente."),
        beginner=("Esconder um botão na tela não protege nada. A verificação de quem é o "
                  "usuário e do que ele pode fazer precisa acontecer no servidor, em cada "
                  "rota."),
        cwe=CWE_862, owasp=A01,
        rules=(
            Rule("auth-jwt-none", "JWT aceitando o algoritmo none",
                 r"algorithms?\s*[:=]\s*\[?\s*[\"']none[\"']", "critical", vector=V_CRITICO,
                 confirmed=True, cwe=CWE_347, owasp=A07,
                 detail="A verificação do token aceita o algoritmo none, o que permite "
                        "forjar tokens sem assinatura.",
                 fix="Recomenda-se fixar a lista de algoritmos aceitos (por exemplo HS256 "
                     "ou RS256) e rejeitar tokens sem assinatura."),
            Rule("auth-jwt-sem-verificacao", "JWT decodificado com verificação desligada",
                 r"verify_signature[\"']?\s*:\s*False|jwt\.decode\([^)]*verify\s*=\s*False",
                 "critical", vector=V_CRITICO, confirmed=True, cwe=CWE_347, owasp=A07,
                 ext=PY, detail="O token é decodificado com a verificação de assinatura "
                                "desabilitada, de modo que qualquer conteúdo é aceito.",
                 fix="Recomenda-se verificar a assinatura com a chave do emissor antes de "
                     "confiar em qualquer campo do token."),
            Rule("auth-jwt-decode", "Token JWT lido sem verificação de assinatura",
                 r"\bjwt\.decode\s*\(|\bjwtDecode\s*\(|\bjwt_decode\s*\(|\bdecodeJwt\s*\(",
                 "high", vector=V_ALTO_AUTENTICADO, cwe=CWE_347, owasp=A07, ext=JS,
                 server_only=True, unless=r"jwt\.verify\s*\(|jwtVerify\s*\(",
                 detail="Em bibliotecas JavaScript, decode apenas lê o conteúdo do token, "
                        "sem validar a assinatura. Decisões de acesso baseadas nesse "
                        "conteúdo podem ser forjadas.",
                 fix="Recomenda-se usar a função de verificação (verify) com a chave do "
                     "emissor."),
            Rule("auth-jwt-sem-expiracao", "Verificação de JWT ignorando a expiração",
                 r"ignoreExpiration\s*:\s*true|verify_exp[\"']?\s*:\s*False", "medium",
                 vector=V_MEDIO, confirmed=True, cwe=CWE_347, owasp=A07,
                 detail="A verificação do token ignora o prazo de expiração, mantendo "
                        "válidos tokens antigos ou vazados.",
                 fix="Recomenda-se validar a expiração e emitir tokens de curta duração."),
            Rule("auth-idor", "Recurso acessado pelo id sem checar o dono",
                 r"(?:params\.(?:id|\w+Id)\b|query\.(?:id|\w+Id)\b|"
                 r"searchParams\.get\(\s*[\"'](?:id|\w+Id)[\"']\s*\))",
                 "high", vector=V_ALTO_AUTENTICADO, cwe=CWE_639, server_only=True,
                 requires=r"\.(?:eq|where|findUnique|findFirst|findById|findOne|"
                          r"find_one|filter|doc)\s*\(",
                 unless=r"user_id|userId|owner_id|ownerId|tenant|auth\.uid|session\.user|"
                        r"org_id|organizationId|created_by",
                 detail="O identificador recebido na URL é usado para buscar o recurso, e o "
                        "arquivo não contém filtro pelo usuário ou tenant autenticado.",
                 fix="Recomenda-se filtrar a consulta também pelo identificador do usuário "
                     "autenticado, obtido da sessão no servidor."),
            Rule("auth-papel-no-front", "Controle de acesso feito apenas no front",
                 r"localStorage\.getItem\(\s*[\"'](?:isAdmin|is_admin|role|admin|user)"
                 r"[\"']\s*\)|\b(?:isAdmin|is_admin)\b\s*(?:===?\s*(?:true|[\"']true[\"'])"
                 r"|&&)|\brole\s*===?\s*[\"']admin[\"']",
                 "high", vector=V_ALTO_AUTENTICADO, cwe=CWE_602, client_only=True, ext=JS,
                 detail="A decisão de exibir conteúdo restrito é tomada no navegador, a "
                        "partir de um valor que o próprio usuário controla.",
                 fix="Recomenda-se validar o papel do usuário no servidor, em cada rota que "
                     "entrega dado ou executa operação restrita."),
            Rule("auth-senha-texto-puro", "Senha comparada em texto puro",
                 r"\.(?:password|senha)\s*[!=]==?\s*(?:req\.)?(?:body\.)?(?:password|senha)"
                 r"\b|\b(?:password|senha)\s*[!=]==?\s*\w+\.(?:password|senha)\b",
                 "high", vector=V_VAZAMENTO, cwe="CWE-256: Plaintext Storage of a Password",
                 owasp=A02, server_only=True,
                 detail="A senha informada é comparada diretamente com o valor armazenado, "
                        "o que indica armazenamento sem hash.",
                 fix="Recomenda-se armazenar apenas o hash da senha (bcrypt, scrypt ou "
                     "Argon2) e comparar com a função da biblioteca."),
        ),
        guidance="Rotas de API sem verificação de sessão são verificadas arquivo a "
                 "arquivo. Confirmar também rotas de administrador sem checagem de papel.",
    ),
    # ------------------------------------------------------------------ 4
    Category(
        number=4, key="injecao", name="Injeção",
        description=(
            "SQL injection: query montada por concatenação ou template string com entrada "
            "do usuário. NoSQL injection em filtros do Mongo ou do Firestore. Command "
            "injection: exec, spawn, child_process com entrada do usuário. Path traversal: "
            "caminho de arquivo derivado de entrada sem normalização. SSTI em engines de "
            "template."),
        typical="Alto a Crítico",
        impact=("Quando a entrada do usuário é interpretada como parte de uma consulta, de "
                "um comando ou de um caminho, um atacante poderia ler ou alterar dados fora "
                "do escopo previsto e, no caso de comandos, executar instruções no "
                "servidor."),
        beginner=("O dado digitado pelo usuário nunca deve ser colado dentro de uma "
                  "consulta ou comando. Usam-se parâmetros, que tratam o dado como dado."),
        cwe=CWE_89, owasp=A03,
        rules=(
            Rule("inj-sql-template", "Consulta SQL montada por template string",
                 r"\b(?:query|execute|raw|unsafe|queryRawUnsafe|executeRawUnsafe|"
                 r"prepare)\s*\(\s*`[^`]*\$\{|"
                 # template sem tag (as com tag, como sql`...`, são parametrizadas)
                 r"(?<![\w$.)\]])`\s*(?:SELECT\s|INSERT\s+INTO\s|UPDATE\s|DELETE\s+FROM\s)"
                 r"[^`]*\$\{", "critical", vector=V_CRITICO, ext=JS,
                 detail="A consulta é montada por interpolação de variável dentro do texto "
                        "SQL, sem parâmetros.",
                 fix="Recomenda-se usar consultas parametrizadas ou o construtor de "
                     "consultas do ORM."),
            Rule("inj-sql-concat", "Consulta SQL montada por concatenação",
                 r"[\"'`]\s*(?:SELECT\s[^\"'`]*\sFROM|INSERT\s+INTO|UPDATE\s[^\"'`]*\sSET|"
                 r"DELETE\s+FROM)\b[^\"'`]*[\"'`]\s*\+\s*[\w.\[\]]+", "critical",
                 vector=V_CRITICO,
                 detail="O texto SQL é concatenado com uma variável, sem parâmetros.",
                 fix="Recomenda-se usar consultas parametrizadas."),
            Rule("inj-sql-python", "Consulta SQL formatada com dado externo (Python)",
                 r"\.execute(?:many)?\(\s*f[\"']|\.execute(?:many)?\(\s*[\"'][^\"']*[\"']"
                 r"\s*%\s*[\w(]|\.execute(?:many)?\([^)]*\.format\(|\.raw\(\s*f[\"']",
                 "critical", vector=V_CRITICO, ext=PY,
                 detail="A consulta é formatada com f-string, operador % ou format, sem "
                        "parâmetros do driver.",
                 fix="Recomenda-se passar os valores como parâmetros do método execute."),
            Rule("inj-nosql", "Filtro NoSQL recebendo o corpo da requisição",
                 r"\$where\s*:|\.(?:find|findOne|deleteMany|updateMany)\(\s*"
                 r"(?:req\.(?:body|query)|request\.(?:json|args))", "high",
                 vector=V_ALTO_AUTENTICADO,
                 cwe="CWE-943: Improper Neutralization of Special Elements in Data Query Logic",
                 detail="O filtro da consulta recebe um objeto controlado pelo usuário, o "
                        "que permite injetar operadores.",
                 fix="Recomenda-se montar o filtro campo a campo, com valores validados e "
                     "convertidos para tipos primitivos."),
            Rule("inj-comando", "Comando de sistema montado com dado externo",
                 r"\b(?:exec|execSync|spawn|spawnSync|execFile)\s*\(\s*(?:`[^`]*\$\{|"
                 r"[\"'][^\"']*[\"']\s*\+|[^)\"'`]*" + ENTRADA + r")|\bos\.system\s*\(|"
                 r"subprocess\.(?:run|call|Popen|check_output)\([^)]*shell\s*=\s*True",
                 "critical", vector=V_CRITICO, cwe=CWE_78,
                 detail="O comando executado no sistema operacional é montado com variável "
                        "interpolada ou concatenada.",
                 fix="Recomenda-se evitar o shell, passar os argumentos como lista e "
                     "validar a entrada contra uma lista de valores permitidos."),
            Rule("inj-eval", "Avaliação dinâmica de código com dado externo",
                 r"\b(?:eval|Function)\s*\([^)]*(?:" + ENTRADA + r"|\binput\b|\bbody\b)",
                 "critical", vector=V_CRITICO,
                 cwe="CWE-95: Eval Injection",
                 detail="O conteúdo recebido do usuário é avaliado como código.",
                 fix="Recomenda-se eliminar a avaliação dinâmica e interpretar a entrada "
                     "com um parser restrito."),
            Rule("inj-path", "Caminho de arquivo derivado de entrada do usuário",
                 r"\b(?:readFile|readFileSync|createReadStream|sendFile|writeFile|"
                 r"writeFileSync|unlink|unlinkSync|readdir|readdirSync|download)\s*\("
                 r"[^)]*" + ENTRADA + r"|path\.(?:join|resolve)\([^)]*" + ENTRADA +
                 r"|\bopen\([^)]*request\.", "high", vector=V_VAZAMENTO, cwe=CWE_22,
                 owasp=A01, server_only=True,
                 detail="O caminho do arquivo é montado com valor recebido na requisição, "
                        "sem normalização nem restrição a um diretório base.",
                 fix="Recomenda-se normalizar o caminho, verificar que ele permanece dentro "
                     "do diretório permitido e, quando possível, mapear identificadores "
                     "para nomes de arquivo."),
            Rule("inj-ssti", "Template renderizado a partir de entrada do usuário",
                 r"render_template_string\s*\(|\bTemplate\s*\([^)]*request\.|"
                 r"(?:ejs\.render|nunjucks\.renderString|pug\.render|handlebars\.compile)"
                 r"\s*\([^)]*" + ENTRADA, "high", vector=V_CRITICO,
                 cwe="CWE-1336: Improper Neutralization of Special Elements Used in a Template Engine",
                 detail="O texto do template é construído com entrada do usuário, o que "
                        "permite injetar expressões da engine.",
                 fix="Recomenda-se usar templates fixos e passar a entrada apenas como "
                     "variável de contexto."),
        ),
    ),
    # ------------------------------------------------------------------ 5
    Category(
        number=5, key="xss", name="XSS",
        description=(
            "dangerouslySetInnerHTML, innerHTML, v-html, document.write, saída não escapada "
            "renderizada no DOM e Markdown do usuário convertido em HTML sem sanitização."),
        typical="Médio a Alto",
        impact=("Conteúdo controlado por um usuário e inserido no DOM como HTML pode "
                "executar script no navegador de quem visualiza a página. Um atacante "
                "poderia capturar a sessão da vítima ou executar ações em nome dela."),
        beginner=("Se o texto digitado por alguém é exibido como HTML, essa pessoa consegue "
                  "rodar script no navegador dos outros. O texto deve ser exibido como "
                  "texto ou sanitizado antes."),
        cwe=CWE_79, owasp=A03,
        rules=(
            Rule("xss-dangerously", "HTML inserido com dangerouslySetInnerHTML",
                 r"dangerouslySetInnerHTML", "high", vector=V_XSS, ext=JS,
                 unless=SANITIZADOR,
                 detail="O componente insere HTML diretamente no DOM e o arquivo não "
                        "contém chamada a um sanitizador.",
                 fix="Recomenda-se renderizar o conteúdo como texto ou sanitizá-lo com uma "
                     "biblioteca de sanitização antes de inseri-lo."),
            Rule("xss-innerhtml", "Atribuição direta a innerHTML",
                 r"\.(?:innerHTML|outerHTML)\s*\+?=(?!=)|insertAdjacentHTML\s*\(", "medium",
                 vector=V_XSS, unless=SANITIZADOR, ext=JS + (".html",),
                 detail="O conteúdo é inserido no DOM como HTML, sem escape nem "
                        "sanitização no arquivo.",
                 fix="Recomenda-se usar textContent ou sanitizar o conteúdo antes."),
            Rule("xss-vhtml", "HTML bruto em template (v-html ou @html)",
                 r"\bv-html\s*=|\{@html\s", "medium", vector=V_XSS,
                 ext=(".vue", ".svelte"), unless=SANITIZADOR,
                 detail="A diretiva insere HTML bruto no template, sem sanitização.",
                 fix="Recomenda-se usar interpolação de texto ou sanitizar o conteúdo."),
            Rule("xss-document-write", "Uso de document.write",
                 r"document\.write(?:ln)?\s*\(", "medium", vector=V_XSS,
                 ext=JS + (".html",),
                 detail="document.write insere marcação diretamente no documento.",
                 fix="Recomenda-se construir os elementos pelo DOM, com textContent."),
            Rule("xss-markdown", "Markdown convertido em HTML sem sanitização",
                 r"\b(?:marked(?:\.parse)?|markdownIt|showdown\.Converter|micromark)"
                 r"\s*\(|rehype-raw", "medium", vector=V_XSS, ext=JS,
                 unless=SANITIZADOR,
                 detail="O Markdown é convertido em HTML e o arquivo não aplica "
                        "sanitização ao resultado.",
                 fix="Recomenda-se sanitizar o HTML gerado antes de inseri-lo na página."),
            Rule("xss-resposta-html", "Resposta HTML montada com entrada do usuário",
                 r"res\.(?:send|write|end)\s*\([^)]*(?:<[a-z][^)]*)" + ENTRADA,
                 "high", vector=V_XSS, server_only=True,
                 detail="A resposta HTML é montada por concatenação com valor recebido na "
                        "requisição, sem escape.",
                 fix="Recomenda-se escapar a saída ou usar uma engine de template com "
                     "escape automático."),
        ),
    ),
    # ------------------------------------------------------------------ 6
    Category(
        number=6, key="cors", name="CORS, CSRF e cabeçalhos de segurança",
        description=(
            "CORS com origin * combinado com credentials true, ou reflexo do Origin do "
            "pedido sem allowlist. Mutações baseadas em cookie sem proteção CSRF. Ausência "
            "de cabeçalhos: CSP, HSTS, X-Frame-Options, X-Content-Type-Options."),
        typical="Médio a Alto",
        impact=("Uma política de origem permissiva permite que páginas de terceiros façam "
                "requisições autenticadas em nome do usuário. Um atacante poderia ler "
                "respostas da API ou disparar operações a partir de um site externo."),
        beginner=("O CORS define quais sites podem conversar com a sua API usando a sessão "
                  "do usuário. Liberar para todos, com credenciais, entrega a API a "
                  "qualquer site."),
        cwe=CWE_942, owasp=A05,
        rules=(
            Rule("cors-curinga-credenciais", "CORS com origem curinga e credenciais",
                 r"origin\s*:\s*[\"']\*[\"']|Access-Control-Allow-Origin[\"']?\s*[,:]\s*"
                 r"(?:value\s*:\s*)?[\"']\*[\"']|allow_origins\s*=\s*\[\s*[\"']\*[\"']"
                 r"\s*\]",
                 "high", vector=V_ALTO_AUTENTICADO, confirmed=True,
                 requires=r"credentials\s*:\s*true|Access-Control-Allow-Credentials[\"']?"
                          r"\s*[,:]\s*(?:value\s*:\s*)?[\"']true[\"']|"
                          r"allow_credentials\s*=\s*True",
                 detail="A configuração libera qualquer origem e, no mesmo arquivo, "
                        "habilita o envio de credenciais.",
                 fix="Recomenda-se restringir as origens a uma lista explícita e não "
                     "combinar credenciais com origem curinga."),
            Rule("cors-reflexo", "CORS refletindo o Origin do pedido",
                 r"origin\s*:\s*true\b|Access-Control-Allow-Origin[\"']?\s*[,:]\s*"
                 r"(?:req\.headers\.origin|request\.headers\.get\(\s*[\"']origin[\"']\s*\)"
                 r"|origin\b)", "high", vector=V_ALTO_AUTENTICADO,
                 detail="O cabeçalho de origem permitida repete o Origin recebido, o que "
                        "equivale a aceitar qualquer site.",
                 fix="Recomenda-se comparar o Origin com uma lista de domínios confiáveis "
                     "antes de refleti-lo."),
            Rule("csrf-desligado", "Proteção CSRF desabilitada",
                 r"csrf\s*:\s*false|@csrf_exempt|csrf_exempt\s*\(|"
                 r"WTF_CSRF_ENABLED\s*=\s*False", "medium", vector=V_MEDIO, cwe=CWE_352,
                 owasp=A01,
                 detail="A proteção contra CSRF é desabilitada para a rota ou aplicação.",
                 fix="Recomenda-se manter a proteção CSRF em mutações baseadas em cookie "
                     "ou adotar cookies SameSite com token antifalsificação."),
        ),
        guidance="Verificar se a aplicação define CSP, HSTS, X-Frame-Options e "
                 "X-Content-Type-Options (configuração do framework ou middleware).",
    ),
    # ------------------------------------------------------------------ 7
    Category(
        number=7, key="ssrf", name="SSRF e open redirect",
        description=(
            "fetch, axios ou requests com URL vinda do usuário sem allowlist (SSRF). "
            "Redirect com destino controlado por parâmetro (open redirect)."),
        typical="Médio a Alto",
        impact=("Quando o servidor busca uma URL informada pelo usuário, um atacante "
                "poderia direcionar a requisição a serviços internos ou ao endpoint de "
                "metadados da nuvem. No redirecionamento aberto, o domínio legítimo pode "
                "ser usado para conduzir vítimas a páginas externas."),
        beginner=("Se o servidor acessa qualquer endereço que o usuário mandar, ele pode "
                  "ser usado para alcançar sistemas internos que não deveriam estar "
                  "visíveis de fora."),
        cwe=CWE_918, owasp=A10,
        rules=(
            Rule("ssrf-requisicao", "Requisição do servidor para URL controlada pelo usuário",
                 r"\b(?:fetch|axios(?:\.(?:get|post|put|request))?|got|needle|urlopen|"
                 r"requests\.(?:get|post|put|request)|httpx\.(?:get|post))\s*\(\s*"
                 r"(?:" + ENTRADA + r"|\w*[uU]rl\b|\w*[uU]ri\b|target\b|link\b)",
                 "high", vector=V_VAZAMENTO, server_only=True,
                 requires=ENTRADA, unless=r"allowlist|allowedHosts|ALLOWED_HOSTS|whitelist",
                 detail="O servidor faz uma requisição para um endereço derivado da "
                        "entrada do usuário, sem lista de destinos permitidos.",
                 fix="Recomenda-se validar o destino contra uma lista de domínios "
                     "permitidos e bloquear endereços internos e de metadados."),
            Rule("redirect-aberto", "Redirecionamento com destino controlado por parâmetro",
                 r"\b(?:res\.redirect|redirect|NextResponse\.redirect|Response\.redirect)"
                 r"\s*\(\s*[^)]*(?:req\.query|searchParams\.get|query\.|params\.|"
                 r"request\.args)|window\.location(?:\.href)?\s*=\s*[^;]*"
                 r"(?:searchParams|URLSearchParams|location\.search)", "medium",
                 vector=V_XSS, cwe=CWE_601, owasp=A01,
                 detail="O destino do redirecionamento vem de um parâmetro da requisição, "
                        "sem validação.",
                 fix="Recomenda-se aceitar apenas caminhos relativos ou destinos de uma "
                     "lista de domínios permitidos."),
        ),
    ),
    # ------------------------------------------------------------------ 8
    Category(
        number=8, key="upload", name="Upload e manipulação de arquivos",
        description=(
            "Upload sem validação de tipo e tamanho, armazenamento em bucket público, nome "
            "de arquivo usado direto no caminho (path traversal), ausência de verificação "
            "de conteúdo."),
        typical="Médio a Alto",
        impact=("Sem validação, o upload aceita qualquer tipo e tamanho de arquivo. Um "
                "atacante poderia enviar conteúdo executável ou malicioso, esgotar o "
                "armazenamento ou sobrescrever arquivos existentes."),
        beginner=("Todo arquivo enviado por um usuário deve ser tratado como suspeito: "
                  "confere-se o tipo, limita-se o tamanho e gera-se um nome novo no "
                  "servidor."),
        cwe=CWE_434, owasp=A04,
        rules=(
            Rule("upload-sem-validacao", "Upload sem validação de tipo e tamanho",
                 r"\bmulter\s*\(|\bformidable\b|\bbusboy\b|request\.files|\breq\.files?\b|"
                 r"formData\(\)|\bUploadFile\b|\.storage\s*\.from\([^)]*\)\s*\.upload\(|"
                 r"uploadBytes\s*\(|put_object\s*\(", "medium", vector=V_MEDIO,
                 server_only=True,
                 unless=r"mimetype|fileFilter|content_?type|allowed(?:Types|Ext|Mime)|"
                        r"\.size\s*[<>]|limits\s*:|maxFileSize|file\.type|magic",
                 detail="O arquivo recebe upload e o código não verifica tipo nem tamanho.",
                 fix="Recomenda-se validar o tipo pelo conteúdo, limitar o tamanho e "
                     "armazenar o arquivo com nome gerado no servidor, em bucket privado."),
            Rule("upload-nome-no-caminho", "Nome do arquivo enviado usado no caminho",
                 r"(?:path\.(?:join|resolve)\s*\(|\.upload\s*\(|writeFile\w*\s*\(|"
                 r"createWriteStream\s*\()[^;\n]{0,160}\.(?:originalname|filename|name)\b",
                 "high", vector=V_VAZAMENTO,
                 cwe=CWE_22, owasp=A01, server_only=True,
                 detail="O nome informado pelo cliente compõe o caminho de gravação, o que "
                        "permite sobrescrever arquivos ou sair do diretório previsto.",
                 fix="Recomenda-se gerar o nome no servidor (por exemplo um UUID) e "
                     "preservar apenas a extensão validada."),
        ),
    ),
    # ------------------------------------------------------------------ 9
    Category(
        number=9, key="exposicao", name="Exposição de dados e tratamento de erro",
        description=(
            "Stack traces e mensagens de erro detalhadas em produção, endpoints de debug "
            "expostos, console.log de segredos ou de dados pessoais, respostas de API "
            "devolvendo mais campos do que a tela usa (over-fetching de dados sensíveis)."),
        typical="Baixo a Alto, conforme o dado exposto",
        impact=("Mensagens de erro detalhadas e respostas com campos em excesso revelam "
                "estrutura interna e dados que a interface não exibe. Um atacante poderia "
                "usar essas informações para direcionar outros ataques ou obter dados "
                "pessoais diretamente da resposta."),
        beginner=("A API deve devolver só o que a tela precisa, e os erros mostrados ao "
                  "usuário não devem conter detalhes internos do sistema."),
        cwe=CWE_209, owasp=A05,
        rules=(
            Rule("erro-detalhado", "Detalhe interno do erro devolvido ao cliente",
                 r"\b(?:json|send|jsonify)\s*\(\s*\{?[^)]*\b(?:err|error|e|ex)\."
                 r"(?:stack|message)\b|\bstack\s*:\s*(?:err|error|e)\.stack", "medium",
                 vector=V_MEDIO, server_only=True,
                 detail="A resposta inclui a mensagem ou o stack trace da exceção.",
                 fix="Recomenda-se registrar o detalhe do erro no servidor e devolver ao "
                     "cliente uma mensagem genérica com um identificador de correlação."),
            Rule("exp-env-na-resposta", "Variáveis de ambiente devolvidas na resposta",
                 r"\b(?:json|send|end|write)\s*\(\s*\{?[^)]*\bprocess\.env\b(?!\s*[.\[])|"
                 r"JSON\.stringify\(\s*process\.env\s*[,)]|"
                 r"jsonify\([^)]*os\.environ\b(?!\s*[.\[])", "high", vector=V_VAZAMENTO,
                 confirmed=True, server_only=True,
                 cwe="CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
                 detail="A resposta devolve o conjunto de variáveis de ambiente do "
                        "processo, que costuma incluir credenciais de banco e de serviços.",
                 fix="Recomenda-se remover a rota ou restringi-la a ambiente de "
                     "desenvolvimento, sem devolver variáveis de ambiente."),
            Rule("log-sensivel", "Dado sensível registrado em log",
                 r"console\.(?:log|info|debug|warn|error)\s*\([^)]*\b(?:password|senha|"
                 r"secret|token|api[_-]?key|authorization|cpf|cart[aã]o|card)\w*|"
                 r"\b(?:print|logger\.\w+|logging\.\w+)\s*\([^)]*\b(?:password|senha|"
                 r"token|secret)\w*", "medium", vector=V_MEDIO, cwe=CWE_532, owasp=A09,
                 detail="O valor de uma credencial ou dado pessoal é escrito em log.",
                 fix="Recomenda-se remover o registro ou mascarar o valor."),
            Rule("debug-ligado", "Modo debug habilitado",
                 r"^\s*DEBUG\s*=\s*True\b|app\.run\([^)]*debug\s*=\s*True|"
                 r"app\.debug\s*=\s*True", "medium", vector=V_MEDIO, cwe=CWE_489,
                 confirmed=True, ext=PY,
                 detail="A aplicação é iniciada com o modo debug habilitado, que expõe "
                        "detalhes internos e, em alguns frameworks, um console interativo.",
                 fix="Recomenda-se controlar o modo debug por variável de ambiente e "
                     "mantê-lo desligado em produção."),
            Rule("overfetch", "Consulta devolvendo todas as colunas ao cliente",
                 r"\.select\(\s*(?:[\"']\*[\"'])?\s*\)", "low", vector=V_BAIXO,
                 cwe="CWE-213: Exposure of Sensitive Information Due to Incompatible Policies",
                 owasp=A01, server_only=True, requires=r"\bjson\s*\(|\bsend\s*\(",
                 detail="A consulta seleciona todas as colunas e o resultado é devolvido na "
                        "resposta, possivelmente incluindo campos que a tela não usa.",
                 fix="Recomenda-se selecionar explicitamente os campos necessários."),
        ),
        guidance="Verificar endpoints de debug, de teste ou de administração expostos sem "
                 "restrição.",
    ),
    # ----------------------------------------------------------------- 10
    Category(
        number=10, key="dependencias", name="Dependências e cadeia de suprimentos",
        description=(
            "Pacotes com CVE conhecido (cruzar com auditoria de dependências), ausência de "
            "lockfile, scripts de postinstall suspeitos, dependências abandonadas."),
        typical="Conforme o CVE",
        impact=("Componentes de terceiros com vulnerabilidade conhecida estendem a falha à "
                "aplicação que os utiliza. Um atacante poderia explorar a falha publicada "
                "sem precisar descobrir uma vulnerabilidade nova."),
        beginner=("Bibliotecas antigas podem ter falhas já publicadas, com instruções de "
                  "ataque disponíveis. Manter as dependências atualizadas elimina essas "
                  "falhas."),
        cwe=CWE_1395, owasp=A06,
        rules=(
            Rule("dep-script-instalacao", "Script de instalação no package.json",
                 r"\"(?:pre|post)?install\"\s*:\s*\"[^\"]*(?:curl|wget|node\s+-e|base64|"
                 r"eval|https?://)[^\"]*\"", "medium", vector=V_MEDIO,
                 cwe="CWE-829: Inclusion of Functionality from Untrusted Control Sphere",
                 owasp=A08, paths=r"(?:^|/)package\.json$",
                 detail="O package.json define um script de instalação que baixa ou avalia "
                        "conteúdo externo.",
                 fix="Recomenda-se remover o script ou substituir por passo de build "
                     "explícito e auditável."),
        ),
        guidance="A análise de CVEs usa o lockfile do projeto. Dependências abandonadas "
                 "exigem verificação manual.",
    ),
    # ----------------------------------------------------------------- 11
    Category(
        number=11, key="ia", name="Segurança das features de IA",
        description=(
            "Aplicações de vibecoding costumam embutir LLM. Checar: chave da API de LLM no "
            "cliente; prompt de sistema exposto no bundle do front; prompt injection, com "
            "entrada do usuário concatenada ao prompt sem separação e saída do modelo usada "
            "sem validação (renderizada como HTML, usada em query, executada); falta de "
            "limite de custo e de taxa nas chamadas ao modelo."),
        typical="Médio a Crítico",
        impact=("Uma chave de LLM exposta permite consumo do serviço às custas do titular. "
                "A concatenação de entrada ao prompt permite que um usuário altere as "
                "instruções do modelo, e a saída usada sem validação pode levar a injeção "
                "em outras camadas. Sem limites, as chamadas ficam sujeitas a abuso de "
                "custo."),
        beginner=("O modelo de IA obedece ao texto que recebe. Se o texto do usuário é "
                  "misturado às instruções, ele pode reescrever as regras. A chave do "
                  "modelo nunca deve ir para o navegador."),
        cwe=CWE_1427, owasp=LLM01,
        rules=(
            Rule("ia-chave-publica", "Chave de API de LLM em variável de ambiente pública",
                 PUBLICO + r"\w*(?:OPENAI|ANTHROPIC|CLAUDE|GEMINI|GOOGLE_AI|GROQ|MISTRAL|"
                 r"COHERE|OPENROUTER|DEEPSEEK|LLM)\w*KEY\w*", "critical", vector=V_VAZAMENTO,
                 confirmed=True, case=True, cwe=CWE_798, owasp=A07,
                 detail="A chave do provedor de LLM é carregada de uma variável com prefixo "
                        "público e entra no pacote entregue ao navegador.",
                 fix="Recomenda-se chamar o modelo a partir de uma rota de servidor e "
                     "rotacionar a chave exposta."),
            Rule("ia-sdk-no-navegador", "SDK de LLM habilitado para uso no navegador",
                 r"dangerouslyAllowBrowser\s*:\s*true", "high", vector=V_VAZAMENTO,
                 confirmed=True, cwe=CWE_798, owasp=A07,
                 detail="O SDK é configurado para funcionar no navegador, o que exige "
                        "enviar a chave de API ao cliente.",
                 fix="Recomenda-se mover as chamadas ao modelo para o servidor."),
            Rule("ia-prompt-concatenado", "Entrada do usuário concatenada ao prompt",
                 r"\b(?:prompt|system|systemPrompt|content|instructions)\b\s*[:=+]+\s*`"
                 r"[^`]*\$\{[^}]*(?:req\.|body|input|message|query|user\w*|question|"
                 r"pergunta|text)|\b(?:prompt|content)\b\s*[:=]\s*[\"'][^\"']*[\"']\s*\+"
                 r"\s*(?:req\.|body\.|\w*[iI]nput|\w*[mM]essage|question|pergunta)",
                 "medium", vector=V_MEDIO,
                 detail="O texto recebido do usuário é interpolado diretamente nas "
                        "instruções enviadas ao modelo, sem separação entre instrução e "
                        "dado.",
                 fix="Recomenda-se enviar a entrada do usuário em mensagem separada (papel "
                     "user), delimitá-la e validar a saída do modelo antes de usá-la."),
            Rule("ia-saida-html", "Saída do modelo inserida em HTML sem validação",
                 r"`[^`]*<[a-z][^`]*\$\{[^}]*(?:choices\[|\.message\.content|"
                 r"\.content\[\d+\]\.text|completion|\.output_text)|"
                 r"__html\s*:\s*[^}]*(?:choices\[|\.message\.content|completion|"
                 r"\.output_text)", "medium", vector=V_XSS, cwe=CWE_79, owasp=A03,
                 detail="O texto devolvido pelo modelo é inserido em HTML sem escape nem "
                        "sanitização. Um conteúdo induzido por prompt injection seria "
                        "interpretado como marcação pelo navegador.",
                 fix="Recomenda-se tratar a saída do modelo como dado não confiável: "
                     "exibi-la como texto ou sanitizá-la antes de inseri-la na página."),
            Rule("ia-prompt-no-cliente", "Prompt de sistema exposto no front",
                 r"\b(?:systemPrompt|SYSTEM_PROMPT|system_prompt)\b\s*[:=]\s*[`\"']",
                 "medium", vector=V_MEDIO, client_only=True, owasp=LLM07, ext=JS,
                 detail="O prompt de sistema está definido em código que chega ao "
                        "navegador e pode ser lido por qualquer usuário.",
                 fix="Recomenda-se manter o prompt de sistema apenas no servidor."),
        ),
        guidance="Chamadas ao modelo sem limite de tokens são verificadas por arquivo. "
                 "Confirmar também se a saída do modelo é renderizada como HTML, usada em "
                 "consulta ou executada.",
    ),
    # ----------------------------------------------------------------- 12
    Category(
        number=12, key="rate-limit", name="Rate limiting e abuso",
        description=(
            "Endpoints sensíveis (login, signup, recuperação de senha, envio de e-mail ou "
            "SMS, chamadas pagas) sem rate limit nem captcha; funções serverless sem teto "
            "de execução."),
        typical="Médio",
        impact=("Sem limite de requisições, endpoints sensíveis ficam sujeitos a "
                "tentativas automatizadas. Um atacante poderia testar senhas em volume, "
                "enviar mensagens em massa ou gerar custo com chamadas pagas."),
        beginner=("Sem um limite de tentativas, um robô consegue testar milhares de senhas "
                  "ou disparar milhares de e-mails pela sua aplicação."),
        cwe=CWE_770, owasp=A04,
        rules=(),
        guidance="A verificação é feita no conjunto do projeto: endpoints sensíveis "
                 "existentes e ausência de mecanismo de limite ou captcha.",
    ),
    # ----------------------------------------------------------------- 13
    Category(
        number=13, key="negocio", name="Lógica de negócio",
        description=(
            "Preço, total ou desconto calculado no cliente e aceito pelo backend; mass "
            "assignment (o corpo aceita campos arbitrários, inclusive role ou isAdmin); "
            "race condition em operação de saldo ou estoque; cupom sem limite de uso."),
        typical="Médio a Alto",
        impact=("Quando o servidor confia em valores calculados no cliente ou grava o "
                "corpo da requisição sem lista de campos, um atacante poderia alterar "
                "preços, conceder a si mesmo privilégios ou manipular saldos."),
        beginner=("O servidor nunca deve confiar em um preço ou em um cargo enviado pelo "
                  "navegador. Esses valores precisam ser calculados ou conferidos no "
                  "servidor."),
        cwe=CWE_915, owasp=A04,
        rules=(
            Rule("neg-atribuicao-em-massa",
                 "Corpo da requisição gravado sem lista de campos",
                 r"\.(?:insert|update|upsert|create|updateOne|updateMany|"
                 r"findOneAndUpdate|findByIdAndUpdate|set|merge)\s*\(\s*(?:\[?\s*\{?\s*"
                 r"\.\.\.\s*)?(?:req\.body|body|await\s+req(?:uest)?\.json\(\)|payload)"
                 r"\s*[,)}\]]|Object\.assign\(\s*\w+\s*,\s*req\.body|"
                 r"fields\s*=\s*[\"']__all__[\"']|\*\*request\.(?:json|data|POST)",
                 "high", vector=V_ALTO_AUTENTICADO, server_only=True,
                 detail="O objeto recebido na requisição é gravado diretamente, sem "
                        "seleção dos campos permitidos. Campos como papel ou saldo podem "
                        "ser definidos pelo cliente.",
                 fix="Recomenda-se copiar apenas os campos esperados, validados por "
                     "esquema, antes de gravar."),
            Rule("neg-valor-do-cliente", "Valor monetário aceito do cliente",
                 r"\b(?:price|amount|total|valor|preco|preço|unit_amount|discount|"
                 r"desconto)\b\s*[:=]\s*(?:req\.body|body|payload|input|json)\.\w+|"
                 r"\{\s*[^}]*\b(?:price|amount|total|valor|preco|discount|desconto)\b"
                 r"[^}]*\}\s*=\s*(?:req\.body|body|await\s+req(?:uest)?\.json\(\))",
                 "high", vector=V_ALTO_AUTENTICADO, cwe=CWE_602, server_only=True,
                 detail="O valor da operação é lido do corpo da requisição em vez de ser "
                        "calculado no servidor a partir do catálogo.",
                 fix="Recomenda-se calcular preço, total e desconto no servidor, a partir "
                     "dos identificadores dos itens."),
            Rule("neg-privilegio-do-corpo", "Campo privilegiado aceito do corpo da requisição",
                 r"\b(?:role|isAdmin|is_admin|plan|plano|credits|creditos|saldo|balance)"
                 r"\b\s*[:=]\s*(?:req\.body|body|payload|input)\.\w+", "high",
                 vector=V_ALTO_AUTENTICADO, server_only=True,
                 detail="Um campo que define privilégio ou saldo é lido diretamente do "
                        "corpo da requisição.",
                 fix="Recomenda-se definir esses campos apenas no servidor, a partir de "
                     "regras de negócio."),
        ),
        guidance="Condições de corrida em saldo ou estoque e cupons sem limite de uso "
                 "dependem de leitura do fluxo.",
    ),
    # ----------------------------------------------------------------- 14
    Category(
        number=14, key="build", name="Configuração de build e deploy",
        description=(
            "Variável NEXT_PUBLIC_ (ou VITE_, PUBLIC_) carregando segredo, source maps de "
            "produção expondo o código, modo debug ligado, rota de administrador acessível "
            "sem restrição de rede."),
        typical="Médio a Alto",
        impact=("Configurações de build inadequadas levam ao navegador informações que "
                "deveriam permanecer no servidor. Um atacante poderia obter segredos do "
                "pacote publicado ou reconstruir o código-fonte a partir dos source maps."),
        beginner=("Variáveis com prefixo público são copiadas para o JavaScript do site. "
                  "Qualquer segredo colocado nelas fica visível para todos."),
        cwe=CWE_540, owasp=A05,
        rules=(
            Rule("cfg-segredo-publico", "Segredo em variável de ambiente pública",
                 PUBLICO + r"\w*(?:SECRET|PRIVATE|PASSWORD|SENHA|ADMIN_KEY|DATABASE_URL|"
                 r"DB_URL|ACCESS_TOKEN)\w*", "high", vector=V_VAZAMENTO, confirmed=True,
                 case=True, cwe=CWE_798,
                 detail="Uma variável com prefixo público, incluída no pacote do "
                        "navegador, carrega um valor com nome de segredo.",
                 fix="Recomenda-se remover o prefixo público, ler o valor apenas no "
                     "servidor e rotacionar o segredo."),
            Rule("cfg-source-maps", "Source maps de produção habilitados",
                 r"productionBrowserSourceMaps\s*:\s*true|\bsourcemap\s*:\s*"
                 r"(?:true|[\"']inline[\"'])|devtool\s*:\s*[\"'](?:source-map|eval)",
                 "medium", vector=V_MEDIO, confirmed=True, paths=CONFIG_BUILD,
                 detail="A configuração de build publica source maps, que permitem "
                        "reconstruir o código-fonte original no navegador.",
                 fix="Recomenda-se desabilitar os source maps públicos em produção ou "
                     "enviá-los apenas ao serviço de monitoramento de erros."),
            Rule("cfg-erros-ignorados", "Erros de build e de tipagem ignorados",
                 r"ignoreBuildErrors\s*:\s*true|ignoreDuringBuilds\s*:\s*true", "low",
                 vector=V_BAIXO, paths=CONFIG_BUILD, cwe=CWE_693,
                 detail="O build ignora erros de tipagem ou de lint, o que reduz a chance "
                        "de detectar defeitos antes da publicação.",
                 fix="Recomenda-se corrigir os erros e manter as verificações ativas."),
        ),
        guidance="Confirmar se rotas de administrador têm restrição de acesso e se o modo "
                 "debug está desligado em produção.",
    ),
)

V_ALTO_SEM_AUTH = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"   # 8.2
V_CABECALHOS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N"      # 4.3
V_ABUSO = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"           # 5.3

# Verificações estruturais: não cabem em uma expressão por linha (dependem de vários
# arquivos ou da ausência de algo). A detecção está em patterns.py e deps.py; aqui ficam
# os textos e a classificação, no mesmo formato das regras do catálogo.
STRUCTURAL: dict[str, tuple[int, Rule]] = {
    "seg-env-versionado": (1, Rule(
        "seg-env-versionado", "Arquivo .env versionado com credenciais", "", "high",
        vector=V_VAZAMENTO, confirmed=True,
        cwe="CWE-538: Insertion of Sensitive Information into Externally-Accessible File or Directory",
        detail="O arquivo de variáveis de ambiente está presente no código versionado e "
               "contém valores preenchidos para variáveis com nome de credencial.",
        fix="Recomenda-se remover o arquivo do repositório e do histórico, incluí-lo no "
            ".gitignore e rotacionar todas as credenciais que ele contém.")),
    "seg-jwt-service-role": (2, Rule(
        "seg-jwt-service-role", "Chave service_role do Supabase em string literal", "",
        "critical", vector=V_CRITICO, confirmed=True, cwe=CWE_798, owasp=A07,
        detail="O código contém, em texto, um token cujo conteúdo declara o papel "
               "service_role. Essa chave ignora todas as políticas de RLS do projeto.",
        fix="Recomenda-se rotacionar a chave no painel do Supabase, removê-la do código e "
            "usá-la apenas em ambiente de servidor, por variável de ambiente.")),
    "seg-jwt-literal": (1, Rule(
        "seg-jwt-literal", "Token JWT em string literal", "", "medium", vector=V_MEDIO,
        detail="O código contém um token JWT fixo em string literal.",
        fix="Recomenda-se remover o token do código. Se ele ainda for válido, revogá-lo.")),
    "seg-ferramenta": (1, Rule(
        "seg-ferramenta", "Segredo identificado pela varredura de segredos", "", "high",
        vector=V_VAZAMENTO, confirmed=True,
        detail="A varredura de segredos identificou uma credencial no código versionado.",
        fix="Recomenda-se revogar a credencial, removê-la do código e do histórico e "
            "carregá-la de variável de ambiente ou de cofre de segredos.")),
    "baas-tabela-sem-rls": (2, Rule(
        "baas-tabela-sem-rls", "Tabela criada sem Row Level Security", "", "high",
        vector=V_ALTO_SEM_AUTH, confirmed=True,
        detail="A tabela é criada no esquema público e nenhuma migração habilita o Row "
               "Level Security para ela. No Supabase, tabelas públicas sem RLS ficam "
               "acessíveis pela API com a chave pública do projeto.",
        fix="Recomenda-se habilitar o RLS na tabela e criar políticas por operação, "
            "restritas ao dono do registro.")),
    "baas-politica-permissiva": (2, Rule(
        "baas-politica-permissiva", "Política de RLS permissiva (using true)", "", "high",
        vector=V_ALTO_SEM_AUTH,
        detail="A política de RLS usa a condição true, que libera a operação para "
               "qualquer cliente que alcance a tabela, sem relação com o dono do registro.",
        fix="Recomenda-se substituir a condição por uma verificação de propriedade, como "
            "auth.uid() igual ao identificador do dono do registro.")),
    "auth-rota-sem-sessao": (3, Rule(
        "auth-rota-sem-sessao", "Rota de API sem verificação de sessão", "", "high",
        vector=V_ALTO_SEM_AUTH,
        detail="A rota acessa ou altera dados e o arquivo não contém verificação de "
               "sessão, de token ou de usuário autenticado.",
        fix="Recomenda-se validar a sessão no início de cada rota e recusar a requisição "
            "quando não houver usuário autenticado.")),
    "auth-admin-sem-papel": (3, Rule(
        "auth-admin-sem-papel", "Rota administrativa sem verificação de papel", "", "high",
        vector=V_ALTO_AUTENTICADO,
        detail="A rota administrativa não verifica o papel do usuário. Qualquer conta "
               "autenticada alcança a operação.",
        fix="Recomenda-se verificar no servidor se o usuário tem o papel exigido antes de "
            "executar a operação.")),
    "hdr-ausentes": (6, Rule(
        "hdr-ausentes", "Cabeçalhos de segurança não configurados", "", "medium",
        vector=V_CABECALHOS, cwe=CWE_693,
        detail="O projeto não define Content-Security-Policy, Strict-Transport-Security, "
               "X-Frame-Options nem X-Content-Type-Options na configuração do framework, "
               "do servidor ou do deploy.",
        fix="Recomenda-se configurar os cabeçalhos de segurança no framework ou na "
            "plataforma de hospedagem.")),
    "exp-endpoint-debug": (9, Rule(
        "exp-endpoint-debug", "Endpoint de depuração exposto", "", "medium",
        vector=V_MEDIO, cwe=CWE_489,
        detail="O projeto publica uma rota de depuração ou de teste junto com as rotas "
               "da aplicação.",
        fix="Recomenda-se remover a rota do código de produção ou restringi-la ao "
            "ambiente de desenvolvimento.")),
    "dep-sem-lockfile": (10, Rule(
        "dep-sem-lockfile", "Projeto sem lockfile de dependências", "", "low",
        vector=V_BAIXO, confirmed=True,
        cwe="CWE-1357: Reliance on Insufficiently Trustworthy Component", owasp=A08,
        detail="O manifesto declara dependências por faixa de versão e não há lockfile "
               "versionado. Cada instalação pode resolver versões diferentes, inclusive "
               "uma versão comprometida publicada depois.",
        fix="Recomenda-se versionar o lockfile gerado pelo gerenciador de pacotes e "
            "instalar com o modo que respeita o lockfile.")),
    "dep-vulneravel": (10, Rule(
        "dep-vulneravel", "Dependência com vulnerabilidade conhecida", "", "high",
        vector="", confirmed=True,
        detail="A versão em uso da dependência tem vulnerabilidade publicada.",
        fix="Recomenda-se atualizar a dependência para uma versão corrigida.")),
    "ia-sem-limite": (11, Rule(
        "ia-sem-limite", "Chamada ao modelo sem limite de tokens", "", "medium",
        vector=V_ABUSO, cwe=CWE_770, owasp=LLM10,
        detail="A chamada ao modelo não define limite de tokens de saída. Combinada com "
               "a ausência de limite de requisições, permite gerar custo sem teto.",
        fix="Recomenda-se definir o limite de tokens em cada chamada e aplicar limite de "
            "requisições e de gasto por usuário.")),
    "rl-ausente": (12, Rule(
        "rl-ausente", "Endpoints sensíveis sem limite de requisições", "", "medium",
        vector=V_ABUSO,
        detail="O projeto tem endpoints sensíveis e não contém mecanismo de limite de "
               "requisições nem de captcha.",
        fix="Recomenda-se aplicar limite de requisições por IP e por conta nos endpoints "
            "sensíveis e, quando couber, um desafio do tipo captcha.")),
}

BY_NUMBER = {c.number: c for c in CATALOG}
ALL_RULES = {r.id: (c, r) for c in CATALOG for r in c.rules}
ALL_RULES.update({rid: (BY_NUMBER[n], r) for rid, (n, r) in STRUCTURAL.items()})


def category(number: int) -> Category | None:
    return BY_NUMBER.get(number)


def catalog_text() -> str:
    """Catálogo em texto compacto, para o prompt da IA."""
    linhas = []
    for c in CATALOG:
        extra = f" {c.guidance}" if c.guidance else ""
        linhas.append(f"{c.number}. {c.name} (severidade típica: {c.typical}). "
                      f"{c.description}{extra}")
    return "\n".join(linhas)


MAPA_DE_SEVERIDADE = """\
- Crítico: comprometimento de dados ou de contas sem autenticação (RLS desligado com dados
  sensíveis, service_role no front, SQL injection explorável, bypass de autenticação).
- Alto: falha séria que exige condição realista (IDOR autenticado, XSS armazenado, CORS
  curinga com credenciais).
- Médio: impacto limitado ou que depende de encadeamento (cabeçalhos ausentes, rate limit
  faltando, open redirect).
- Baixo: boa prática ou defesa em profundidade.
- Informativo: observação sem impacto direto."""
