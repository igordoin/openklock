#!/usr/bin/env sh
# Sobe o OpenKlock com Docker e abre o navegador.
set -e
cd "$(dirname "$0")"

if ! command -v docker >/dev/null 2>&1; then
  echo "Docker não encontrado. Instale o Docker Desktop (https://docs.docker.com/get-docker/)"
  echo "ou rode sem Docker:  pip install -r requirements.txt && python -m backend"
  exit 1
fi
if docker compose version >/dev/null 2>&1; then
  COMPOSE="docker compose"
elif command -v docker-compose >/dev/null 2>&1; then
  COMPOSE="docker-compose"
else
  echo "O plugin 'docker compose' não foi encontrado. Atualize o Docker Desktop."
  exit 1
fi
if ! docker info >/dev/null 2>&1; then
  echo "O Docker está instalado, mas não está aberto. Abra o Docker Desktop, espere"
  echo "ele terminar de iniciar e rode este script de novo."
  exit 1
fi

# A porta pode ter sido definida no .env, que o docker compose lê sozinho.
if [ -z "${OPENKLOCK_PORT:-}" ] && [ -f .env ]; then
  OPENKLOCK_PORT="$(sed -n 's/^OPENKLOCK_PORT=\([0-9][0-9]*\).*/\1/p' .env | head -n 1)"
fi
PORTA="${OPENKLOCK_PORT:-8000}"
mkdir -p workspace
# Usa a imagem pronta. Se ela não puder ser baixada (sem internet, versão ainda não
# publicada) ou se OPENKLOCK_BUILD=1, constrói a partir deste código.
falha_ao_subir() {
  echo
  echo "Não foi possível subir o OpenKlock. Causas comuns:"
  echo "- A porta ${PORTA} já está em uso por outro programa. Crie um arquivo .env nesta"
  echo "  pasta com a linha OPENKLOCK_PORT=8080 (ou outra porta livre) e rode de novo."
  echo "- Sem internet na primeira execução: o Docker precisa baixar a imagem."
  echo "Detalhes:  $COMPOSE logs"
  exit 1
}
if [ "${OPENKLOCK_BUILD:-0}" != "1" ] && $COMPOSE pull --quiet 2>/dev/null; then
  echo "Imagem pronta baixada. Subindo o OpenKlock."
  $COMPOSE up -d || falha_ao_subir
else
  echo "Construindo o OpenKlock a partir do código (na primeira vez leva alguns minutos)."
  $COMPOSE up -d --build || falha_ao_subir
fi

if ! command -v curl >/dev/null 2>&1; then
  echo "OpenKlock iniciado. Abra http://localhost:${PORTA} em instantes."
  exit 0
fi
echo "Aguardando o OpenKlock responder."
i=0
while [ "$i" -lt 90 ]; do
  if curl -fsS "http://localhost:${PORTA}/api/health" >/dev/null 2>&1; then
    echo "Pronto: http://localhost:${PORTA}"
    if command -v xdg-open >/dev/null 2>&1; then xdg-open "http://localhost:${PORTA}" >/dev/null 2>&1 || true
    elif command -v open >/dev/null 2>&1; then open "http://localhost:${PORTA}" || true
    fi
    exit 0
  fi
  i=$((i + 1))
  sleep 1
done
echo "O OpenKlock não respondeu a tempo. Veja o que houve com:  $COMPOSE logs"
exit 1
