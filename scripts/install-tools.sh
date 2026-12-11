#!/usr/bin/env sh
# Instala as ferramentas opcionais da auditoria para quem roda o OpenKlock sem Docker.
#
# A imagem Docker já traz todas. A auditoria funciona sem elas: a busca de senhas usa a
# busca própria do OpenKlock quando o gitleaks não existe, e a etapa do motor
# open-code-review é pulada quando ele não está instalado.
#
# Uso:  sh scripts/install-tools.sh [pasta de destino]
set -e
cd "$(dirname "$0")/.."

SISTEMA="$(uname -s)"
if [ "$SISTEMA" = "Linux" ]; then
  DESTINO="${1:-$HOME/.local/bin}"
  python3 scripts/fetch_tools.py --dest "$DESTINO"
  echo ""
  echo "gitleaks instalado em $DESTINO. Confira se essa pasta está no PATH."
  echo "Para o relatório em PDF (Debian e Ubuntu):  sudo apt install chromium"
elif [ "$SISTEMA" = "Darwin" ]; then
  echo "No macOS, instale pelo Homebrew:"
  echo "  brew install gitleaks"
else
  echo "Este script cobre Linux e macOS. No Windows, use o Docker (iniciar.bat)."
fi

echo ""
echo "Motor open-code-review (opcional, usado na auditoria de código com IA):"
echo "  npm install -g @alibaba-group/open-code-review"
