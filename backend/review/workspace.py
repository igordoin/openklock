"""Obtenção do código a auditar.

O código pode chegar de quatro formas:

  - repositório Git (URL https), clonado em uma pasta temporária;
  - pasta local, dentro da área de trabalho do OpenKlock (OPENKLOCK_WORKSPACE);
  - arquivo .zip enviado pela interface;

O OpenKlock roda no computador do usuário e recebe código de terceiros, então este módulo
concentra as proteções dessa entrada:

  - clone só por https, sem credencial na URL, sem protocolos locais, sem hooks, sem
    seguir links simbólicos, com o endereço resolvido e conferido antes (nada de rede
    interna) e com limite de tempo e de tamanho;
  - o token de acesso, quando informado, vai por variável de ambiente do processo git
    (não aparece na linha de comando nem na URL) e vale só para o host do repositório;
  - pasta local nunca sai da área de trabalho;
  - .zip é extraído com proteção contra caminhos maliciosos (zip slip), links simbólicos
    e arquivos que se expandem além do limite (zip bomb);
  - nenhum comando git é executado em pastas que não foram clonadas pelo próprio
    OpenKlock, exceto a comparação de commits, que roda com as opções perigosas desligadas.

O código clonado ou enviado é apagado ao fim da auditoria.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import re
import secrets
import shutil
import time
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from .. import safety

ROOT = Path(__file__).resolve().parents[2]

IGNORED_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "bower_components", "vendor", ".venv", "venv",
    "env", "__pycache__", ".next", ".nuxt", ".svelte-kit", ".astro", ".output", "dist",
    "build", "out", "coverage", ".turbo", ".cache", ".parcel-cache", "target", ".idea",
    ".vscode", ".gradle", ".terraform", ".pytest_cache", ".mypy_cache", ".ruff_cache",
    "Pods", "DerivedData", ".dart_tool", ".expo", ".vercel", ".netlify", ".yarn",
    "storybook-static", ".angular", "tmp", "logs",
}
BINARY_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tiff", ".avif", ".heic",
    ".pdf", ".zip", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".tar", ".jar", ".war",
    ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp3", ".mp4", ".mov", ".avi", ".webm",
    ".wav", ".ogg", ".flac", ".exe", ".dll", ".so", ".dylib", ".bin", ".dat", ".class",
    ".pyc", ".pyo", ".o", ".a", ".wasm", ".psd", ".ai", ".sketch", ".fig", ".db",
    ".sqlite", ".sqlite3", ".icns", ".cur", ".glb", ".gltf", ".map",
}
LOCKFILES = {
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock",
    "bun.lockb", "gradle.lockfile", "packages.lock.json", "pubspec.lock",
    "poetry.lock", "uv.lock", "Pipfile.lock", "composer.lock", "Gemfile.lock",
    "Cargo.lock", "go.sum",
}
MAX_FILE_BYTES = 1_000_000      # arquivos maiores não são lidos (não costumam ser código)
MAX_FILES = 20_000
# Arquivo opcional, na raiz do projeto auditado, com caminhos a deixar fora da auditoria.
EXCLUDE_FILE = ".openklockignore"


class WorkspaceError(Exception):
    """Erro com mensagem pronta para a interface."""


def _int_env(nome: str, padrao: int) -> int:
    try:
        return int(os.getenv(nome, "") or padrao)
    except ValueError:
        return padrao


def workspace_root() -> Path:
    """Pasta onde o usuário coloca (ou monta) os projetos a auditar."""
    return Path(os.getenv("OPENKLOCK_WORKSPACE") or (ROOT / "workspace")).resolve()


def runs_root() -> Path:
    """Pasta de trabalho temporária (clones e arquivos enviados)."""
    return Path(os.getenv("OPENKLOCK_RUNS") or (ROOT / "scans" / "codigo")).resolve()


@dataclass
class SourceFile:
    path: str          # caminho relativo, com barras normais
    abs: Path
    size: int
    ext: str

    @property
    def name(self) -> str:
        return self.path.rsplit("/", 1)[-1]


@dataclass
class Checkout:
    root: Path
    label: str               # nome curto exibido como alvo (ex.: "empresa/loja")
    kind: str                # git | local | upload
    source: str              # origem em texto, sem credenciais
    ref: str = ""
    commit: str = ""
    temporary: bool = False  # apagar ao final
    versioned: bool = True   # os arquivos presentes fazem parte do que é versionado
    changed: list[str] | None = None   # arquivos alterados (modo diff)
    base_ref: str = ""                 # base do diff, já resolvida no repositório
    tracked: set[str] | None = None    # pasta local com git: o que entra na auditoria
    committed: set[str] | None = None  # pasta local com git: só o que já é versionado
    notes: list[str] = field(default_factory=list)


# --------------------------------------------------------------------------- git

_GIT_URL = re.compile(r"^https://([A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)"
                      r"(?::(\d{2,5}))?(/[A-Za-z0-9._~/%+-]{1,300})$")
_REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/@-]{0,199}$")


def validate_ref(ref: str) -> str:
    ref = (ref or "").strip()
    if not ref:
        return ""
    if not _REF.match(ref) or ".." in ref or ref.endswith((".lock", "/")) or "@{" in ref:
        raise WorkspaceError("Branch, tag ou commit inválido.")
    return ref


def parse_git_url(url: str) -> tuple[str, str, str]:
    """Valida a URL e devolve (url_normalizada, host, rótulo curto)."""
    url = (url or "").strip().strip("<>\"'")
    # Endereço colado sem protocolo, com ?aba=... ou #âncora, ou com www.
    if url and "://" not in url and not url.startswith("git@") \
            and re.match(r"^[A-Za-z0-9.-]+\.[A-Za-z]{2,}(:\d+)?/", url):
        url = "https://" + url
    url = re.split(r"[?#]", url, maxsplit=1)[0].rstrip("/")
    url = re.sub(r"^https://www\.(github\.com|gitlab\.com|bitbucket\.org)/", r"https://\1/",
                 url, flags=re.I)
    if url.startswith("git@") or url.startswith("ssh://"):
        raise WorkspaceError("Use a URL https do repositório (o acesso por SSH não é "
                             "suportado). Para repositório privado, informe um token.")
    if url.lower().startswith("http://"):
        url = "https://" + url[7:]
    if "@" in url.split("://", 1)[-1].split("/", 1)[0]:
        raise WorkspaceError("Não inclua usuário, senha ou token na URL. Use o campo de "
                             "token de acesso.")
    m = _GIT_URL.match(url)
    if not m:
        raise WorkspaceError("URL de repositório inválida. Exemplo: "
                             "https://github.com/empresa/projeto")
    host, _porta, caminho = m.group(1).lower(), m.group(2), m.group(3)
    if ".." in caminho or "//" in caminho:
        raise WorkspaceError("URL de repositório inválida.")
    partes = [p for p in caminho.strip("/").split("/") if p]
    if not partes:
        raise WorkspaceError("A URL precisa apontar para um repositório.")
    # Aceita URL copiada do navegador: .../tree/<branch>, .../blob/..., .../pull/N
    for marcador in ("tree", "blob", "pull", "commit", "commits", "-"):
        if marcador in partes[2:3]:
            partes = partes[:2]
            break
    rotulo = "/".join(partes[-2:]) if len(partes) >= 2 else partes[-1]
    rotulo = re.sub(r"\.git$", "", rotulo)
    porta = f":{m.group(2)}" if m.group(2) else ""
    return f"https://{host}{porta}/" + "/".join(partes), host, rotulo


def _usuario_do_token(host: str) -> str:
    if "gitlab" in host:
        return "oauth2"
    if "bitbucket" in host:
        return "x-token-auth"
    return "x-access-token"


def _git_env(host: str = "", token: str = "", pin: str = "") -> dict:
    """Ambiente mínimo para o git: sem prompts, sem credenciais salvas, sem herança."""
    env = {k: v for k, v in os.environ.items()
           if k in ("PATH", "LANG", "LC_ALL", "TMPDIR", "SSL_CERT_FILE", "SSL_CERT_DIR",
                    "GIT_SSL_CAINFO", "CURL_CA_BUNDLE", "HTTPS_PROXY", "https_proxy",
                    "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy", "SYSTEMROOT")}
    runs_root().mkdir(parents=True, exist_ok=True)
    env.update({
        "HOME": str(runs_root()),          # nenhum ~/.gitconfig do usuário é lido
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ASKPASS": "true",
        "GIT_LFS_SKIP_SMUDGE": "1",
        "GIT_OPTIONAL_LOCKS": "0",
    })
    pares: list[tuple[str, str]] = []
    if token and host:
        cred = base64.b64encode(f"{_usuario_do_token(host)}:{token}".encode()).decode()
        # A chave inclui o host: a credencial não acompanha redirecionamentos.
        pares.append((f"http.https://{host}/.extraheader", f"Authorization: Basic {cred}"))
    if pin:
        pares.append(("http.curloptResolve", pin))
    env["GIT_CONFIG_COUNT"] = str(len(pares))
    for i, (k, v) in enumerate(pares):
        env[f"GIT_CONFIG_KEY_{i}"] = k
        env[f"GIT_CONFIG_VALUE_{i}"] = v
    return env


_GIT_BASE = ["git", "-c", "protocol.file.allow=never", "-c", "protocol.ext.allow=never",
             "-c", "core.symlinks=false", "-c", "core.hooksPath=/dev/null",
             "-c", "credential.helper=", "-c", "core.fsmonitor=false",
             "-c", "advice.detachedHead=false"]


async def _run(args: list[str], env: dict, cwd: Path | None = None,
               timeout: int = 240, scrub: str = "") -> tuple[int, str, str]:
    try:
        proc = await asyncio.create_subprocess_exec(
            *args, cwd=str(cwd) if cwd else None, env=env,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    except FileNotFoundError:
        raise WorkspaceError("O git não está instalado neste ambiente.")
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        raise WorkspaceError("O repositório demorou demais para responder (tempo limite "
                             "atingido).")
    except asyncio.CancelledError:
        proc.kill()
        raise
    o, e = out.decode(errors="replace"), err.decode(errors="replace")
    if scrub:
        o, e = o.replace(scrub, "****"), e.replace(scrub, "****")
    return proc.returncode or 0, o, e


def _erro_de_clone(stderr: str, com_token: bool = False) -> str:
    s = stderr.lower()
    if "could not resolve host" in s:
        return "Não foi possível encontrar o servidor do repositório. Confira o endereço."
    if ("authentication failed" in s or "403" in s or "401" in s
            or "could not read username" in s or "terminal prompts disabled" in s):
        if com_token:
            return ("O acesso foi recusado. Confira se o endereço está certo e se o token "
                    "de acesso está correto, não expirou e tem permissão de leitura.")
        # O GitHub responde igual para repositório privado e para endereço inexistente.
        return ("Repositório não encontrado ou privado. Confira o endereço. Se ele for "
                "privado, informe um token de acesso com permissão de leitura.")
    if "remote branch" in s and "not found" in s:
        return "A branch ou tag informada não existe no repositório."
    if "not found" in s or "does not exist" in s:
        return ("Repositório não encontrado. Confira a URL. Se for privado, informe um "
                "token de acesso.")
    if "could not resolve host" in s or "failed to connect" in s or "timed out" in s:
        return "Não foi possível conectar ao servidor do repositório."
    linha = next((l.strip() for l in stderr.splitlines() if l.strip()), "")
    return "Não foi possível clonar o repositório. " + linha[:200]


def _check_host(host: str) -> str:
    """Confere se o host não aponta para rede interna. Devolve o IP para fixar no git."""
    if os.getenv("OPENKLOCK_ALLOW_PRIVATE") == "1":
        return ""
    ips = safety.resolve_host(host)
    if not ips:
        if any(os.getenv(v) for v in ("HTTPS_PROXY", "https_proxy")):
            return ""      # atrás de proxy quem resolve o nome é o proxy
        raise WorkspaceError(f"Não foi possível resolver o endereço '{host}'.")
    for ip in ips:
        if safety.is_blocked_ip(ip):
            raise WorkspaceError("O endereço do repositório aponta para rede interna e foi "
                                 "bloqueado. Defina OPENKLOCK_ALLOW_PRIVATE=1 apenas em "
                                 "ambiente controlado.")
    v4 = next((ip for ip in ips if ":" not in ip), ips[0])
    return v4


def _dir_size(path: Path, limite: int) -> int:
    total = 0
    for dirpath, dirnames, filenames in os.walk(path, followlinks=False):
        if ".git" in dirnames:
            dirnames.remove(".git")
        for fn in filenames:
            try:
                total += (Path(dirpath) / fn).lstat().st_size
            except OSError:
                pass
            if total > limite:
                return total
    return total


async def clone(url: str, ref: str = "", token: str = "", diff_base: str = "",
                history: bool = False) -> Checkout:
    """Clona o repositório em pasta temporária e devolve o checkout."""
    url, host, rotulo = parse_git_url(url)
    ref = validate_ref(ref)
    diff_base = validate_ref(diff_base)
    token = (token or "").strip()
    if token and not re.fullmatch(r"[\x21-\x7e]{8,400}", token):
        raise WorkspaceError("Token de acesso em formato inválido.")

    ip = await asyncio.to_thread(_check_host, host)
    porta = (re.search(r":(\d+)/", url[8:]) or [None, "443"])[1]
    env = _git_env(host, token, f"{host}:{porta}:{ip}" if ip else "")

    dest = runs_root() / "clones" / secrets.token_hex(8)
    dest.parent.mkdir(parents=True, exist_ok=True)
    limite_s = _int_env("OPENKLOCK_CLONE_TIMEOUT", 240)
    completo = bool(diff_base or history)

    async def tentar(com_branch: bool, raso: bool) -> tuple[int, str]:
        shutil.rmtree(dest, ignore_errors=True)
        args = _GIT_BASE + ["clone", "--quiet", "--no-tags"]
        if raso:
            args += ["--depth", "1", "--single-branch"]
        elif not diff_base and com_branch:
            args += ["--single-branch"]
        if com_branch and ref:
            args += ["--branch", ref]
        args += ["--", url, str(dest)]
        code, _o, err = await _run(args, env, timeout=limite_s, scrub=token)
        return code, err

    try:
        code, err = await tentar(com_branch=True, raso=not completo)
        if code != 0 and ref and "remote branch" in err.lower():
            # A referência pode ser um commit: clona tudo e faz o checkout dele.
            code, err = await tentar(com_branch=False, raso=False)
            if code == 0:
                c2, _o, e2 = await _run(_GIT_BASE + ["-C", str(dest), "checkout", "--quiet",
                                                     "--detach", ref, "--"], env, timeout=60)
                if c2 != 0:
                    raise WorkspaceError("A branch, tag ou commit informado não existe no "
                                         "repositório.")
        if code != 0:
            raise WorkspaceError(_erro_de_clone(err, bool(token)))

        limite_mb = _int_env("OPENKLOCK_REPO_MAX_MB", 300)
        if _dir_size(dest, limite_mb * 1024 * 1024) > limite_mb * 1024 * 1024:
            raise WorkspaceError(f"O repositório passa de {limite_mb} MB, que é o limite "
                                 "configurado (OPENKLOCK_REPO_MAX_MB).")

        _c, commit, _e = await _run(_GIT_BASE + ["-C", str(dest), "rev-parse", "--short=12",
                                                 "HEAD"], env, timeout=30)
        _c, branch, _e = await _run(_GIT_BASE + ["-C", str(dest), "rev-parse",
                                                 "--abbrev-ref", "HEAD"], env, timeout=30)
        co = Checkout(root=dest, label=rotulo, kind="git", source=url,
                      ref=ref or branch.strip().replace("HEAD", "") or "",
                      commit=commit.strip(), temporary=True, versioned=True)
        if diff_base:
            co.changed, co.base_ref = await changed_files(dest, diff_base, env)
        return co
    except BaseException:
        shutil.rmtree(dest, ignore_errors=True)
        raise


def git_args(root: Path) -> list[str]:
    """Prefixo de comando git com as opções perigosas desligadas, para uma pasta."""
    return _GIT_BASE + ["-c", f"safe.directory={root}", "--no-pager", "-C", str(root)]


async def git_show(root: Path, ref: str, path: str) -> str | None:
    """Conteúdo de um arquivo em um commit (sem filtros nem conversores)."""
    code, out, _err = await _run(git_args(root) + ["show", "--no-textconv",
                                                   f"{ref}:{path}"], _git_env(), timeout=30)
    return out if code == 0 else None


async def tracked_files(root: Path, untracked: bool = False) -> set[str] | None:
    """Arquivos versionados de uma pasta com git (None se não for possível listar).

    Com untracked=True, inclui também os arquivos novos que ainda não entraram em nenhum
    commit, desde que não estejam no .gitignore.
    """
    extra = ["--cached", "--others", "--exclude-standard"] if untracked else []
    try:
        code, out, _err = await _run(git_args(root) + ["ls-files", "-z"] + extra,
                                     _git_env(), timeout=60)
    except WorkspaceError:
        return None
    if code != 0:
        return None
    return {p for p in out.split("\0") if p}


async def merge_base(root: Path, base_ref: str) -> str:
    code, out, _err = await _run(git_args(root) + ["merge-base", base_ref, "HEAD"],
                                 _git_env(), timeout=30)
    return out.strip() if code == 0 else ""


async def changed_files(root: Path, base: str,
                        env: dict | None = None) -> tuple[list[str], str]:
    """Arquivos alterados entre a base e o commit atual, e a base já resolvida."""
    base = validate_ref(base)
    env = env or _git_env()
    args = git_args(root)
    for candidato in (base, f"origin/{base}"):
        code, _o, _e = await _run(args + ["rev-parse", "--verify", "--quiet",
                                          f"{candidato}^{{commit}}"], env, timeout=30)
        if code == 0:
            code, out, err = await _run(
                args + ["diff", "--name-only", "--no-ext-diff", "--no-textconv",
                        "--diff-filter=ACMR", f"{candidato}...HEAD", "--"], env, timeout=60)
            if code != 0:
                raise WorkspaceError("Não foi possível comparar com a base informada. "
                                     + err.strip()[:160])
            return [l.strip() for l in out.splitlines() if l.strip()], candidato
    raise WorkspaceError(f"A base '{base}' não existe no repositório.")


# ------------------------------------------------------------------ pasta local

def list_workspace() -> dict:
    """Pastas disponíveis na área de trabalho, para o seletor da interface."""
    base = workspace_root()
    itens: list[dict] = []
    tem_arquivos = False
    if base.is_dir():
        for p in sorted(base.iterdir(), key=lambda x: x.name.lower()):
            if p.name.startswith(".") or p.is_symlink():
                continue
            if p.is_dir() and p.name not in IGNORED_DIRS:
                itens.append({"name": p.name, "git": (p / ".git").exists()})
            elif p.is_file() and p.name != "LEIA-ME.txt":
                tem_arquivos = True
    return {"root": str(base), "exists": base.is_dir(), "folders": itens[:200],
            "root_is_project": tem_arquivos}


def resolve_local(nome: str, allow_any: bool = False) -> Path:
    """Resolve uma pasta local. Pela interface, só dentro da área de trabalho."""
    nome = (nome or "").strip()
    base = workspace_root()
    if allow_any:
        p = Path(nome or ".").expanduser().resolve()
    else:
        if "\x00" in nome:
            raise WorkspaceError("Caminho inválido.")
        p = (base / nome.lstrip("/\\")).resolve() if nome not in ("", ".") else base
        if p != base and base not in p.parents:
            raise WorkspaceError("A pasta precisa estar dentro da área de trabalho do "
                                 "OpenKlock.")
    if not p.is_dir():
        raise WorkspaceError("Pasta não encontrada.")
    return p


def _git_head(root: Path) -> tuple[str, str]:
    """Lê branch e commit direto dos arquivos do .git, sem executar o git."""
    try:
        head = (root / ".git" / "HEAD").read_text(errors="replace").strip()
    except OSError:
        return "", ""
    if head.startswith("ref:"):
        ref = head[4:].strip()
        branch = ref.rsplit("/", 1)[-1] if ref.startswith("refs/heads/") else ref
        commit = ""
        try:
            alvo = (root / ".git" / ref).resolve()
            if (root / ".git").resolve() in alvo.parents:
                commit = alvo.read_text(errors="replace").strip()
        except OSError:
            try:
                for linha in (root / ".git" / "packed-refs").read_text(
                        errors="replace").splitlines():
                    if linha.endswith(" " + ref):
                        commit = linha.split(" ", 1)[0]
                        break
            except OSError:
                pass
        if not re.fullmatch(r"[0-9a-f]{7,64}", commit):
            commit = ""
        return (branch if _REF.match(branch or "") else ""), commit[:12]
    return "", head[:12] if re.fullmatch(r"[0-9a-f]{7,64}", head) else ""


async def open_local(nome: str, diff_base: str = "", allow_any: bool = False) -> Checkout:
    root = resolve_local(nome, allow_any=allow_any)
    branch, commit = _git_head(root)
    rotulo = root.name if root != workspace_root() or allow_any else "área de trabalho"
    co = Checkout(root=root, label=rotulo, kind="local", source=str(root), ref=branch,
                  commit=commit, temporary=False, versioned=False)
    if (root / ".git").exists():
        # Com git, a auditoria olha o que está versionado e os arquivos novos que ainda
        # não entraram em um commit. O que o .gitignore cobre (o .env local, as pastas de
        # build) fica de fora.
        co.committed = await tracked_files(root)
        co.tracked = await tracked_files(root, untracked=True) or co.committed
        co.versioned = co.tracked is not None
    if diff_base:
        if not (root / ".git").exists():
            raise WorkspaceError("A revisão só das mudanças exige que a pasta seja um "
                                 "repositório git.")
        co.changed, co.base_ref = await changed_files(root, diff_base)
    return co


# ------------------------------------------------------------------------- zip

def uploads_dir() -> Path:
    return runs_root() / "uploads"


def new_upload_path() -> tuple[str, Path]:
    uid = secrets.token_hex(12)
    d = uploads_dir()
    d.mkdir(parents=True, exist_ok=True)
    return uid, d / f"{uid}.zip"


def extract_zip(zip_path: Path, dest: Path) -> dict:
    """Extrai o .zip com proteção contra zip slip, links simbólicos e zip bomb."""
    max_files = _int_env("OPENKLOCK_ZIP_MAX_FILES", MAX_FILES)
    max_bytes = _int_env("OPENKLOCK_ZIP_MAX_MB", 300) * 1024 * 1024
    dest.mkdir(parents=True, exist_ok=True)
    base = dest.resolve()
    extraidos = ignorados = total = 0
    try:
        zf = zipfile.ZipFile(zip_path)
    except (zipfile.BadZipFile, OSError):
        raise WorkspaceError("O arquivo enviado não é um .zip válido.")
    with zf:
        infos = zf.infolist()
        if len(infos) > max_files * 5:
            raise WorkspaceError("O .zip tem arquivos demais.")
        for info in infos:
            nome = info.filename.replace("\\", "/")
            if info.is_dir() or nome.endswith("/"):
                continue
            partes = PurePosixPath(nome).parts
            if (nome.startswith("/") or ".." in partes or not partes
                    or re.match(r"^[A-Za-z]:", partes[0]) or "\x00" in nome):
                raise WorkspaceError("O .zip contém caminhos inválidos e foi recusado.")
            tipo = (info.external_attr >> 16) & 0o170000
            if tipo == 0o120000:        # link simbólico
                ignorados += 1
                continue
            if any(p in IGNORED_DIRS for p in partes[:-1]) or partes[-1] == ".DS_Store" \
                    or partes[0] == "__MACOSX":
                ignorados += 1
                continue
            if PurePosixPath(nome).suffix.lower() in BINARY_EXT \
                    or info.file_size > 5 * MAX_FILE_BYTES:
                ignorados += 1
                continue
            if extraidos >= max_files:
                raise WorkspaceError("O .zip tem arquivos demais.")
            alvo = (base / PurePosixPath(*partes)).resolve()
            if base not in alvo.parents:
                raise WorkspaceError("O .zip contém caminhos inválidos e foi recusado.")
            if info.flag_bits & 0x1:
                raise WorkspaceError("O .zip está protegido por senha. Gere o .zip de novo "
                                     "sem senha e envie outra vez.")
            alvo.parent.mkdir(parents=True, exist_ok=True)
            # O tamanho declarado pode mentir: conta os bytes de fato extraídos.
            try:
                with zf.open(info) as origem, open(alvo, "wb") as saida:
                    while True:
                        bloco = origem.read(65536)
                        if not bloco:
                            break
                        total += len(bloco)
                        if total > max_bytes:
                            raise WorkspaceError("O conteúdo do .zip passa do limite de "
                                                 "tamanho permitido.")
                        saida.write(bloco)
            except WorkspaceError:
                raise
            except NotImplementedError:
                raise WorkspaceError("O .zip usa um tipo de compressão que não é suportado. "
                                     "Gere o .zip pelo próprio sistema (botão direito, "
                                     "Compactar) e envie de novo.")
            except (RuntimeError, zipfile.BadZipFile, zlib.error, EOFError, OSError,
                    ValueError):
                raise WorkspaceError("O .zip está danificado ou incompleto. Gere o arquivo "
                                     "de novo e envie outra vez.")
            extraidos += 1
    if extraidos == 0:
        raise WorkspaceError("O .zip não contém arquivos de código (só imagens, binários "
                             "ou pastas como node_modules). Confira se compactou a pasta "
                             "certa do projeto.")
    return {"files": extraidos, "skipped": ignorados, "bytes": total}


def register_upload(uid: str, nome_original: str, zip_path: Path) -> dict:
    """Extrai o arquivo enviado e grava os metadados. Apaga o .zip em seguida."""
    dest = uploads_dir() / uid
    try:
        info = extract_zip(zip_path, dest)
    except BaseException:
        shutil.rmtree(dest, ignore_errors=True)
        raise
    finally:
        try:
            zip_path.unlink()
        except OSError:
            pass
    nome = re.sub(r"[^\w .()\-]", "_", Path(nome_original or "codigo.zip").name)[:80]
    meta = {"id": uid, "name": nome or "codigo.zip", "created": time.time(), **info}
    (uploads_dir() / f"{uid}.json").write_text(json.dumps(meta))
    return meta


def open_upload(uid: str) -> Checkout:
    if not re.fullmatch(r"[0-9a-f]{24}", uid or ""):
        raise WorkspaceError("Envio não encontrado.")
    root = uploads_dir() / uid
    if not root.is_dir():
        raise WorkspaceError("Envio não encontrado ou expirado. Envie o arquivo de novo.")
    nome = "codigo.zip"
    try:
        nome = json.loads((uploads_dir() / f"{uid}.json").read_text()).get("name", nome)
    except (OSError, ValueError):
        pass
    # Um .zip baixado de um repositório traz tudo dentro de uma única pasta.
    entradas = [p for p in root.iterdir() if not p.name.startswith("__")]
    raiz = entradas[0] if len(entradas) == 1 and entradas[0].is_dir() else root
    return Checkout(root=raiz, label=re.sub(r"\.zip$", "", nome, flags=re.I), kind="upload",
                    source=f"arquivo enviado ({nome})", temporary=True, versioned=True)


def purge_old(max_age_h: float = 24.0) -> int:
    """Apaga clones e envios antigos que tenham ficado para trás."""
    limite = time.time() - max_age_h * 3600
    removidos = 0
    for sub in ("clones", "uploads"):
        d = runs_root() / sub
        if not d.is_dir():
            continue
        for p in d.iterdir():
            try:
                if p.stat().st_mtime < limite:
                    shutil.rmtree(p, ignore_errors=True) if p.is_dir() else p.unlink()
                    removidos += 1
            except OSError:
                pass
    return removidos


def cleanup(co: Checkout) -> None:
    """Apaga o código temporário (clone ou envio). Nunca toca em pasta do usuário."""
    if not co.temporary:
        return
    base = runs_root()
    alvo = co.root.resolve()
    for sub in ("clones", "uploads"):
        raiz = (base / sub).resolve()
        if raiz in alvo.parents:
            # Sobe até a pasta do envio/clone (a raiz pode ser uma subpasta dela).
            while alvo.parent != raiz:
                alvo = alvo.parent
            shutil.rmtree(alvo, ignore_errors=True)
            try:
                (raiz / f"{alvo.name}.json").unlink()
            except OSError:
                pass
            return


# --------------------------------------------------------------- inventário

def _glob_to_regex(pat: str) -> re.Pattern:
    i, out = 0, []
    while i < len(pat):
        c = pat[i]
        if pat.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pat.startswith("**", i):
            out.append(".*")
            i += 2
        elif c == "*":
            out.append("[^/]*")
            i += 1
        elif c == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(c))
            i += 1
    return re.compile("^" + "".join(out) + "(?:/.*)?$")


class _Glob:
    """Padrão de arquivo de ignore, com tempo de comparação previsível.

    Os padrões vêm do repositório auditado, que não é confiável. Uma expressão regular
    com vários curingas pode levar tempo explosivo em um nome de arquivo escolhido para
    isso. Por isso só os padrões com no máximo um curinga viram expressão regular; os
    demais são comparados por simulação de autômato, em tempo proporcional ao tamanho do
    padrão vezes o do caminho. As duas formas aceitam exatamente os mesmos caminhos.
    """

    def __init__(self, pat: str):
        self.tokens: list[tuple[str, str]] = []
        i = 0
        while i < len(pat):
            if pat.startswith("**/", i):
                self.tokens.append(("D", ""))
                i += 3
            elif pat.startswith("**", i):
                self.tokens.append(("G", ""))
                i += 2
            elif pat[i] == "*":
                self.tokens.append(("S", ""))
                i += 1
            elif pat[i] == "?":
                self.tokens.append(("Q", ""))
                i += 1
            else:
                self.tokens.append(("L", pat[i]))
                i += 1
        curingas = sum(1 for t, _c in self.tokens if t in "SGD")
        self.rx = _glob_to_regex(pat) if curingas <= 1 else None

    def _fecho(self, estados: set[int]) -> set[int]:
        # Estado 2*i: antes do token i. Estado 2*i+1: dentro de um "**/" já iniciado.
        total, pilha = len(self.tokens), list(estados)
        while pilha:
            e = pilha.pop()
            i = e // 2
            if e % 2 == 0 and i < total and self.tokens[i][0] in "SGD":
                prox = 2 * (i + 1)
                if prox not in estados:
                    estados.add(prox)
                    pilha.append(prox)
        return estados

    def match(self, texto: str) -> bool:
        if self.rx is not None:
            return self.rx.match(texto) is not None
        total = len(self.tokens)
        fim = 2 * total
        atuais = self._fecho({0})
        for c in texto:
            if fim in atuais and c == "/":
                return True                 # o padrão casou com uma pasta do caminho
            novos: set[int] = set()
            for e in atuais:
                i = e // 2
                if i >= total:
                    continue
                tipo, letra = self.tokens[i]
                if tipo == "D":
                    novos.add(2 * i + 1)
                    if c == "/":
                        novos.add(2 * (i + 1))
                elif e % 2:
                    continue
                elif tipo == "L":
                    if c == letra:
                        novos.add(2 * (i + 1))
                elif tipo == "Q":
                    if c != "/":
                        novos.add(2 * (i + 1))
                elif tipo == "S":
                    if c != "/":
                        novos.add(e)
                else:                       # G: "**" casa com qualquer coisa
                    novos.add(e)
            if not novos:
                return False
            atuais = self._fecho(novos)
        return fim in atuais


MAX_IGNORE_RULES = 400
MAX_IGNORE_PATTERN = 300
MAX_IGNORE_BYTES = 256 * 1024


class IgnoreRules:
    """Subconjunto da sintaxe do .gitignore: o suficiente para não auditar o que não é
    versionado (por exemplo o .env local e pastas de build) e para o .openklockignore."""

    def __init__(self, texto: str = ""):
        self.rules: list[tuple[bool, _Glob, bool, bool]] = []
        for linha in texto.splitlines():
            linha = linha.strip()
            if not linha or linha.startswith("#") or len(linha) > MAX_IGNORE_PATTERN:
                continue
            neg = linha.startswith("!")
            if neg:
                linha = linha[1:]
            so_dir = linha.endswith("/")
            linha = linha.rstrip("/")
            ancorada = "/" in linha
            linha = linha.lstrip("/")
            if not linha:
                continue
            self.rules.append((neg, _Glob(linha), so_dir, ancorada))
            if len(self.rules) >= MAX_IGNORE_RULES:
                break

    @classmethod
    def from_file(cls, caminho: Path) -> "IgnoreRules":
        """Lê um arquivo de regras do projeto auditado. Link simbólico e arquivo grande
        demais são tratados como ausentes."""
        try:
            if caminho.is_symlink() or not caminho.is_file() \
                    or caminho.stat().st_size > MAX_IGNORE_BYTES:
                return cls()
            return cls(caminho.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            return cls()

    def match(self, rel: str, is_dir: bool) -> bool:
        ignorado = False
        nome = rel.rsplit("/", 1)[-1]
        for neg, glob, so_dir, ancorada in self.rules:
            if so_dir and not is_dir:
                continue
            if glob.match(rel if ancorada else nome):
                ignorado = not neg
        return ignorado

    def covers(self, rel: str) -> bool:
        """O arquivo, ou alguma pasta acima dele, está nas regras?"""
        if not self.rules:
            return False
        partes = rel.split("/")
        for n in range(1, len(partes)):
            if self.match("/".join(partes[:n]), True):
                return True
        return self.match(rel, False)


def walk(co: Checkout) -> tuple[list[SourceFile], dict]:
    """Lista os arquivos de texto do projeto, pulando dependências, build e binários."""
    root = co.root
    regras = IgnoreRules()
    rastreados = co.tracked
    if not co.versioned:
        regras = IgnoreRules.from_file(root / ".gitignore")
    # Exclusões declaradas pelo próprio projeto. Como tiram arquivos da auditoria, tudo o
    # que for excluído por elas é contado e vai para as limitações do relatório.
    proprias = IgnoreRules.from_file(root / EXCLUDE_FILE)
    arquivos: list[SourceFile] = []
    stats = {"seen": 0, "binary": 0, "large": 0, "ignored": 0, "truncated": False,
             "excluded": [], "excluded_count": 0, "exclude_rules": proprias}

    def excluir(rel: str) -> None:
        stats["excluded_count"] += 1
        if len(stats["excluded"]) < 30:
            stats["excluded"].append(rel)

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        d = Path(dirpath)
        rel_dir = d.relative_to(root).as_posix()
        rel_dir = "" if rel_dir == "." else rel_dir
        manter = []
        for nome in sorted(dirnames):
            rel = f"{rel_dir}/{nome}" if rel_dir else nome
            if nome in IGNORED_DIRS or (d / nome).is_symlink():
                continue
            if regras.match(rel, True):
                stats["ignored"] += 1
                continue
            if proprias.match(rel, True):
                excluir(rel + "/")
                continue
            manter.append(nome)
        dirnames[:] = manter
        for nome in sorted(filenames):
            p = d / nome
            rel = f"{rel_dir}/{nome}" if rel_dir else nome
            if p.is_symlink():
                continue
            stats["seen"] += 1
            if regras.match(rel, False) or (rastreados is not None and rel not in rastreados):
                stats["ignored"] += 1
                continue
            if proprias.match(rel, False):
                excluir(rel)
                continue
            ext = p.suffix.lower()
            if ext in BINARY_EXT or nome.endswith((".min.js", ".min.css", ".bundle.js")):
                stats["binary"] += 1
                continue
            try:
                tamanho = p.stat().st_size
            except OSError:
                continue
            if tamanho > MAX_FILE_BYTES and nome not in LOCKFILES:
                stats["large"] += 1
                continue
            if len(arquivos) >= MAX_FILES:
                stats["truncated"] = True
                return arquivos, stats
            arquivos.append(SourceFile(path=rel, abs=p, size=tamanho, ext=ext))
    return arquivos, stats


def read_text(sf: SourceFile, limit: int = 8 * MAX_FILE_BYTES) -> str | None:
    """Conteúdo do arquivo como texto, ou None se for binário ou ilegível."""
    try:
        with open(sf.abs, "rb") as fh:
            dados = fh.read(limit)
    except OSError:
        return None
    if b"\x00" in dados[:4096]:
        return None
    return dados.decode("utf-8", errors="replace")
