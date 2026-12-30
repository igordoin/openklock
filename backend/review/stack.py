"""Identificação da stack do projeto (Fase 0 da metodologia).

Lê os manifestos e a estrutura de pastas para descobrir linguagens, frameworks, BaaS,
plataforma de vibecoding, uso de IA e destino de deploy. O resultado decide quais
verificações do catálogo se aplicam e aparece no escopo do relatório.

A leitura é só de arquivos: nada do projeto é executado.
"""

from __future__ import annotations

import json
import re

from .workspace import SourceFile, read_text

LINGUAGENS = {
    ".ts": "TypeScript", ".tsx": "TypeScript", ".js": "JavaScript", ".jsx": "JavaScript",
    ".mjs": "JavaScript", ".cjs": "JavaScript", ".py": "Python", ".sql": "SQL",
    ".vue": "Vue", ".svelte": "Svelte", ".astro": "Astro", ".go": "Go", ".rb": "Ruby",
    ".php": "PHP", ".java": "Java", ".kt": "Kotlin", ".cs": "C#", ".rs": "Rust",
    ".swift": "Swift", ".dart": "Dart", ".html": "HTML", ".css": "CSS", ".scss": "CSS",
    ".sh": "Shell",
}

# dependência (npm) -> (grupo, nome exibido)
NPM = {
    "next": ("frameworks", "Next.js"), "react": ("frameworks", "React"),
    "vue": ("frameworks", "Vue"), "nuxt": ("frameworks", "Nuxt"),
    "svelte": ("frameworks", "Svelte"), "@sveltejs/kit": ("frameworks", "SvelteKit"),
    "astro": ("frameworks", "Astro"), "@remix-run/react": ("frameworks", "Remix"),
    "@angular/core": ("frameworks", "Angular"), "express": ("frameworks", "Express"),
    "fastify": ("frameworks", "Fastify"), "hono": ("frameworks", "Hono"),
    "koa": ("frameworks", "Koa"), "@nestjs/core": ("frameworks", "NestJS"),
    "vite": ("frameworks", "Vite"), "expo": ("frameworks", "Expo"),
    "@supabase/supabase-js": ("baas", "Supabase"), "@supabase/ssr": ("baas", "Supabase"),
    "firebase": ("baas", "Firebase"), "firebase-admin": ("baas", "Firebase"),
    "appwrite": ("baas", "Appwrite"), "pocketbase": ("baas", "PocketBase"),
    "convex": ("baas", "Convex"), "aws-amplify": ("baas", "AWS Amplify"),
    "@clerk/nextjs": ("auth", "Clerk"), "next-auth": ("auth", "NextAuth"),
    "@auth/core": ("auth", "Auth.js"), "better-auth": ("auth", "Better Auth"),
    "jsonwebtoken": ("auth", "JWT (jsonwebtoken)"), "jose": ("auth", "JWT (jose)"),
    "passport": ("auth", "Passport"), "lucia": ("auth", "Lucia"),
    "prisma": ("dados", "Prisma"), "@prisma/client": ("dados", "Prisma"),
    "drizzle-orm": ("dados", "Drizzle"), "mongoose": ("dados", "MongoDB (Mongoose)"),
    "mongodb": ("dados", "MongoDB"), "pg": ("dados", "PostgreSQL (pg)"),
    "mysql2": ("dados", "MySQL"), "sequelize": ("dados", "Sequelize"),
    "typeorm": ("dados", "TypeORM"), "redis": ("dados", "Redis"),
    "openai": ("ia", "OpenAI"), "@anthropic-ai/sdk": ("ia", "Anthropic"),
    "ai": ("ia", "Vercel AI SDK"), "@ai-sdk/openai": ("ia", "Vercel AI SDK"),
    "@google/generative-ai": ("ia", "Google Gemini"), "langchain": ("ia", "LangChain"),
    "@langchain/core": ("ia", "LangChain"), "groq-sdk": ("ia", "Groq"),
    "replicate": ("ia", "Replicate"), "ollama": ("ia", "Ollama"),
    "stripe": ("pagamentos", "Stripe"), "mercadopago": ("pagamentos", "Mercado Pago"),
    "lovable-tagger": ("plataforma", "Lovable"),
}

PYPI = {
    "django": ("frameworks", "Django"), "flask": ("frameworks", "Flask"),
    "fastapi": ("frameworks", "FastAPI"), "starlette": ("frameworks", "Starlette"),
    "streamlit": ("frameworks", "Streamlit"), "gradio": ("frameworks", "Gradio"),
    "sqlalchemy": ("dados", "SQLAlchemy"), "psycopg2": ("dados", "PostgreSQL"),
    "psycopg2-binary": ("dados", "PostgreSQL"), "pymongo": ("dados", "MongoDB"),
    "supabase": ("baas", "Supabase"), "firebase-admin": ("baas", "Firebase"),
    "openai": ("ia", "OpenAI"), "anthropic": ("ia", "Anthropic"),
    "langchain": ("ia", "LangChain"), "google-generativeai": ("ia", "Google Gemini"),
    "pyjwt": ("auth", "JWT (PyJWT)"), "stripe": ("pagamentos", "Stripe"),
}

# arquivo ou pasta que denuncia a plataforma, o BaaS ou o deploy
MARCADORES = [
    (r"(?:^|/)\.lovable(?:/|$)|(?:^|/)lovable\.config", "plataforma", "Lovable"),
    (r"(?:^|/)\.bolt(?:/|$)", "plataforma", "Bolt"),
    (r"(?:^|/)\.cursor(?:/|$)|(?:^|/)\.cursorrules$", "plataforma", "Cursor"),
    (r"(?:^|/)\.replit$|(?:^|/)replit\.nix$", "plataforma", "Replit"),
    (r"(?:^|/)\.windsurfrules$|(?:^|/)\.windsurf(?:/|$)", "plataforma", "Windsurf"),
    (r"(?:^|/)\.idx(?:/|$)", "plataforma", "Firebase Studio"),
    (r"(?:^|/)CLAUDE\.md$|(?:^|/)\.claude(?:/|$)", "plataforma", "Claude Code"),
    (r"(?:^|/)\.github/copilot-instructions\.md$", "plataforma", "GitHub Copilot"),
    (r"(?:^|/)AGENTS\.md$", "plataforma", "Agente de código (AGENTS.md)"),
    (r"(?:^|/)supabase/(?:migrations|functions|config\.toml)", "baas", "Supabase"),
    (r"(?:^|/)(?:firebase\.json|firestore\.rules|storage\.rules|database\.rules\.json)$",
     "baas", "Firebase"),
    (r"(?:^|/)convex/", "baas", "Convex"),
    (r"(?:^|/)amplify/", "baas", "AWS Amplify"),
    (r"(?:^|/)vercel\.json$|(?:^|/)\.vercel(?:/|$)", "deploy", "Vercel"),
    (r"(?:^|/)netlify\.toml$", "deploy", "Netlify"),
    (r"(?:^|/)wrangler\.(?:toml|jsonc?)$", "deploy", "Cloudflare"),
    (r"(?:^|/)fly\.toml$", "deploy", "Fly.io"),
    (r"(?:^|/)railway\.(?:json|toml)$", "deploy", "Railway"),
    (r"(?:^|/)render\.yaml$", "deploy", "Render"),
    (r"(?:^|/)Dockerfile$|(?:^|/)docker-compose\.ya?ml$", "deploy", "Docker"),
    (r"(?:^|/)\.github/workflows/", "deploy", "GitHub Actions"),
    (r"(?:^|/)serverless\.ya?ml$", "deploy", "Serverless Framework"),
]


def _add(stack: dict, grupo: str, nome: str) -> None:
    lista = stack.setdefault(grupo, [])
    if nome not in lista:
        lista.append(nome)


def detect(files: list[SourceFile]) -> dict:
    """Devolve a stack identificada, pronta para a interface e para o relatório."""
    stack: dict = {"linguagens": [], "frameworks": [], "baas": [], "plataforma": [],
                   "ia": [], "auth": [], "dados": [], "pagamentos": [], "deploy": [],
                   "lockfiles": [], "manifestos": []}
    cont: dict[str, int] = {}
    for f in files:
        nome = LINGUAGENS.get(f.ext)
        if nome:
            cont[nome] = cont.get(nome, 0) + 1
        for rx, grupo, rotulo in MARCADORES:
            if re.search(rx, f.path):
                _add(stack, grupo, rotulo)
        base = f.name
        if base in ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock",
                    "pnpm-lock.yaml", "bun.lock", "bun.lockb", "poetry.lock", "uv.lock",
                    "Pipfile.lock", "composer.lock", "Gemfile.lock", "Cargo.lock", "go.sum",
                    "gradle.lockfile", "packages.lock.json", "pubspec.lock"):
            _add(stack, "lockfiles", f.path)
        if base in ("package.json", "requirements.txt", "pyproject.toml", "Pipfile",
                    "composer.json", "Gemfile", "go.mod", "Cargo.toml", "pom.xml",
                    "build.gradle", "build.gradle.kts", "packages.config", "pubspec.yaml") \
                or f.ext in (".csproj", ".fsproj", ".vbproj"):
            _add(stack, "manifestos", f.path)

    principais = sorted(cont.items(), key=lambda kv: kv[1], reverse=True)
    stack["linguagens"] = [{"nome": n, "arquivos": c} for n, c in principais
                           if n not in ("HTML", "CSS")][:6] or \
                          [{"nome": n, "arquivos": c} for n, c in principais][:3]

    for f in files:
        if f.name == "package.json" and f.path.count("/") <= 3:
            try:
                pkg = json.loads(read_text(f) or "{}")
            except ValueError:
                continue
            if not isinstance(pkg, dict):
                continue
            deps = {}
            for chave in ("dependencies", "devDependencies", "peerDependencies"):
                if isinstance(pkg.get(chave), dict):
                    deps.update(pkg[chave])
            for dep in deps:
                if dep in NPM:
                    _add(stack, *NPM[dep])
        elif f.name == "composer.json" and f.path.count("/") <= 2:
            texto = (read_text(f) or "").lower()
            for dep, rotulo in (("laravel/framework", "Laravel"), ("symfony/", "Symfony"),
                                ("slim/slim", "Slim")):
                if f'"{dep}' in texto:
                    _add(stack, "frameworks", rotulo)
        elif f.name in ("requirements.txt", "pyproject.toml", "Pipfile") \
                and f.path.count("/") <= 3:
            texto = (read_text(f) or "").lower()
            for dep, (grupo, rotulo) in PYPI.items():
                if re.search(rf"(?m)^\s*[\"']?{re.escape(dep)}\b", texto):
                    _add(stack, grupo, rotulo)

    # Projeto só de front (Vite ou CRA, sem framework com servidor): todo o código de
    # src/ chega ao navegador. Isso muda a leitura de várias regras.
    fw = set(stack["frameworks"])
    servidor = fw & {"Next.js", "Nuxt", "SvelteKit", "Remix", "Astro", "Express", "Fastify",
                     "Hono", "Koa", "NestJS", "Django", "Flask", "FastAPI", "Starlette",
                     "Laravel", "Symfony", "Slim"}
    stack["somente_front"] = bool(fw & {"Vite", "React", "Vue", "Svelte", "Angular"}) \
        and not servidor
    stack["web"] = bool(fw or stack["baas"]) or any(
        l["nome"] in ("TypeScript", "JavaScript", "PHP", "Ruby") for l in stack["linguagens"])
    return stack


def summary(stack: dict, relatorio: bool = False) -> str:
    """Stack em uma linha, para o log e para o prompt da IA.

    No texto do relatório ficam de fora as ferramentas usadas para escrever o código
    (assistentes de IA, agentes), que não fazem parte da aplicação; elas continuam na
    tabela de fingerprinting.
    """
    partes = []
    if stack.get("linguagens"):
        partes.append(", ".join(l["nome"] for l in stack["linguagens"][:4]))
    grupos = ["frameworks", "baas", "auth", "dados", "ia", "pagamentos", "plataforma",
              "deploy"]
    if relatorio:
        grupos.remove("plataforma")
    for grupo in grupos:
        if stack.get(grupo):
            partes.append(", ".join(stack[grupo][:5]))
    return "; ".join(partes) or "não identificada"


def fingerprint(stack: dict) -> list[dict]:
    """Tabela categoria/detalhe para a seção de superfície do relatório."""
    rotulos = [("linguagens", "Linguagens"), ("frameworks", "Frameworks"),
               ("baas", "Backend como serviço"), ("auth", "Autenticação"),
               ("dados", "Dados"), ("ia", "Recursos de IA"), ("pagamentos", "Pagamentos"),
               ("plataforma", "Plataforma de desenvolvimento"), ("deploy", "Deploy")]
    linhas = []
    for chave, rotulo in rotulos:
        valor = stack.get(chave) or []
        if chave == "linguagens":
            valor = [f"{l['nome']} ({l['arquivos']} arquivos)" for l in valor]
        if valor:
            linhas.append({"categoria": rotulo, "detalhe": ", ".join(valor)})
    return linhas
