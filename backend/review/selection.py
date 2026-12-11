"""Seleção dos arquivos que a IA lê.

Ler tudo custa tokens e tempo, então os arquivos são ordenados pelo que costuma concentrar
falhas de segurança: onde a busca por padrões apontou algo, rotas de API, migrações e
regras de banco, autenticação, pagamento, upload, configuração e uso de LLM. Componentes
de interface puros, testes, tipos gerados e estilos ficam para o fim.

A mesma seleção alimenta a pré-visualização da auditoria, que mostra o que seria lido e
uma estimativa de tokens antes de qualquer chamada ao modelo.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field

from .patterns import FileInfo, Hit
from .workspace import SourceFile

# Extensões que valem a leitura (código, banco, regras e configuração).
REVIEWABLE_EXT = {
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro", ".py",
    ".rb", ".php", ".go", ".java", ".kt", ".cs", ".rs", ".sql", ".rules", ".html",
    ".toml", ".yaml", ".yml", ".tf", ".sh", ".prisma", ".graphql", ".gql", ".dart",
    ".swift", ".ex", ".exs",
}
REVIEWABLE_NAMES = {
    "package.json", "vercel.json", "firebase.json", "netlify.toml", "Dockerfile",
    "docker-compose.yml", "docker-compose.yaml", "next.config.js", "next.config.mjs",
    "database.rules.json", "storage.rules", "firestore.rules", "nginx.conf", ".htaccess",
    "app.json", "staticwebapp.config.json", "_headers", "_redirects",
}

DEPTHS = {
    "rapida": {"label": "Rápida", "max_files": 15, "engine": False, "cross": False},
    "completa": {"label": "Completa", "max_files": 40, "engine": True, "cross": True},
    "profunda": {"label": "Profunda", "max_files": 120, "engine": True, "cross": True},
}
DEFAULT_DEPTH = "completa"

_PESOS = [
    (r"(?:^|/)(?:app/.*/route|pages/api/|server/api/|api/|routes?/|controllers?/|"
     r"handlers?/|supabase/functions/|functions/)", 50, "rota de API"),
    (r"\.sql$|\.rules$|(?:^|/)(?:firestore|storage|database)\.rules", 45,
     "banco e regras de acesso"),
    (r"auth|login|session|sessao|middleware|permission|guard|jwt|token|senha|password", 40,
     "autenticação"),
    (r"checkout|payment|pagamento|billing|stripe|webhook|upload|admin|cupom|coupon|order|"
     r"pedido", 35, "fluxo sensível"),
    (r"(?:^|/)(?:next|vite|nuxt|svelte|astro)\.config\.|vercel\.json$|firebase\.json$|"
     r"netlify\.toml$|Dockerfile$|docker-compose|(?:^|/)\.env|config\.toml$", 30,
     "configuração"),
    (r"openai|anthropic|llm|\bai\b|chat|prompt|completion|gemini|agent", 25, "uso de IA"),
    (r"supabase|firebase|prisma|db\.|database|client\.[jt]s$", 20, "acesso a dados"),
]
_REDUZ = [
    (r"\.d\.ts$|(?:^|/)types?/|\.types\.ts$|database\.types", -45),
    (r"(?:^|/)components/ui/|\.stories\.|\.css$|\.scss$|tailwind\.config|postcss\.config|"
     r"eslint|prettier|tsconfig|\.lock$", -45),
    (r"(?:^|/)(?:__tests__|tests?|e2e|cypress|fixtures|mocks?)/|\.(?:test|spec)\.", -35),
    (r"(?:^|/)(?:docs?|examples?|scripts|migrations/.*seed|public)/", -15),
]


@dataclass
class Choice:
    file: SourceFile
    score: int
    reasons: list[str] = field(default_factory=list)
    hits: int = 0

    @property
    def tokens(self) -> int:
        """Estimativa grosseira: cerca de 3,6 caracteres por token em código."""
        return int(min(self.file.size, max_chars()) / 3.6) + 60


def max_chars() -> int:
    try:
        return int(os.getenv("OPENKLOCK_REVIEW_MAX_CHARS", "24000"))
    except ValueError:
        return 24000


def max_files(depth: str) -> int:
    padrao = DEPTHS.get(depth, DEPTHS[DEFAULT_DEPTH])["max_files"]
    try:
        return int(os.getenv("OPENKLOCK_REVIEW_MAX_FILES", "") or padrao)
    except ValueError:
        return padrao


def reviewable(f: SourceFile) -> bool:
    return f.ext in REVIEWABLE_EXT or f.name in REVIEWABLE_NAMES or f.name.startswith(".env")


def rank(files: list[SourceFile], info: dict[str, FileInfo], hits: list[Hit],
         only: set[str] | None = None, boost: set[str] | None = None) -> list[Choice]:
    """Ordena os arquivos candidatos à leitura pela IA, do mais ao menos relevante."""
    por_arquivo: dict[str, list[Hit]] = {}
    for h in hits:
        por_arquivo.setdefault(h.file, []).append(h)
        for arq, _linha, _nota in h.occurrences:
            if arq != h.file:
                por_arquivo.setdefault(arq, []).append(h)
    escolhas: list[Choice] = []
    for f in files:
        if not reviewable(f) or (only is not None and f.path not in only):
            continue
        if f.size == 0 or f.name in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml"):
            continue
        fi = info.get(f.path)
        pontos, motivos = 0, []
        meus = por_arquivo.get(f.path, [])
        if meus:
            confirmados = sum(1 for h in meus if h.confirmed)
            pontos += min(100 * confirmados + 60 * (len(meus) - confirmados), 260)
            motivos.append(f"{len(meus)} indício(s)")
        for rx, peso, motivo in _PESOS:
            if re.search(rx, f.path, re.I):
                pontos += peso
                motivos.append(motivo)
        for rx, peso in _REDUZ:
            if re.search(rx, f.path, re.I):
                pontos += peso
        if fi:
            if fi.route:
                pontos += 30
                if "rota de API" not in motivos:
                    motivos.append("rota de API")
            if fi.side == "servidor":
                pontos += 10
            if fi.test:
                pontos -= 30
        if boost and f.path in boost:
            pontos += 80
            motivos.append("apontado pelo motor")
        if only is not None:
            pontos += 200
            motivos.append("alterado")
        if f.ext in (".yaml", ".yml", ".toml", ".html", ".sh") and not meus and pontos < 30:
            continue
        escolhas.append(Choice(file=f, score=pontos, reasons=motivos[:3], hits=len(meus)))
    escolhas.sort(key=lambda c: (-c.score, c.file.path))
    return escolhas


def pick(files: list[SourceFile], info: dict[str, FileInfo], hits: list[Hit], depth: str,
         only: set[str] | None = None, boost: set[str] | None = None
         ) -> tuple[list[Choice], list[Choice]]:
    """Devolve (selecionados, deixados de fora) conforme a profundidade escolhida."""
    ordenados = rank(files, info, hits, only, boost)
    limite = max_files(depth)
    # Arquivo sem nenhum sinal de relevância não entra só para completar a cota.
    uteis = [c for c in ordenados if c.score > 0 or only is not None]
    return uteis[:limite], uteis[limite:] + [c for c in ordenados if c not in uteis]
