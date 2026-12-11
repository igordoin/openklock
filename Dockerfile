# Imagem do OpenKlock: interface e auditoria de código em um contêiner.
#
# Nada aqui é obrigatório para a auditoria funcionar. O motor open-code-review, o gitleaks,
# o Trivy e o Opengrep são instalados quando possível; se algum download falhar, a
# construção segue e o OpenKlock pula a etapa correspondente.

FROM node:22-trixie-slim AS node

# Debian 13 (trixie): traz o Git 2.47. O motor open-code-review exige Git 2.41 ou superior.
FROM python:3.12-slim-trixie

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    DEBIAN_FRONTEND=noninteractive

# git: clonar repositórios. chromium: PDF do relatório. O headless shell é a variante do
# Chromium feita para rodar sem interface, preferida quando existe.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      git ca-certificates curl unzip chromium fonts-liberation \
 && (apt-get install -y --no-install-recommends chromium-headless-shell || true) \
 && rm -rf /var/lib/apt/lists/*

# Node.js, necessário para o motor open-code-review e para o npm audit.
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
 && ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt

# Opcionais: cada um pode falhar sem derrubar a construção.
RUN (npm install -g @alibaba-group/open-code-review && ocr --version) \
 || echo "aviso: motor open-code-review não instalado"
COPY scripts/fetch_tools.py scripts/fetch_tools.py
RUN python scripts/fetch_tools.py --dest /usr/local/bin

COPY backend backend
COPY frontend frontend
COPY LICENSE README.md ./

# Usuário sem privilégios. /data guarda o histórico; /workspace é a pasta do usuário.
RUN useradd --create-home --uid 10001 openklock \
 && mkdir -p /data /workspace \
 && chown -R openklock:openklock /data
USER openklock

ENV HOME=/home/openklock \
    OPENKLOCK_DB=/data/openklock.db \
    OPENKLOCK_WORKSPACE=/workspace \
    OPENKLOCK_RUNS=/tmp/openklock

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=4)" || exit 1

CMD ["uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8000"]
