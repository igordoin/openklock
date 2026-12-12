#!/usr/bin/env sh
# macOS: clique duas vezes neste arquivo no Finder para subir o OpenKlock.
cd "$(dirname "$0")" || exit 1
if sh ./iniciar.sh; then
  echo
  echo "Pode fechar esta janela. O OpenKlock continua rodando em segundo plano."
else
  echo
  printf "Leia a mensagem acima. Aperte Enter para fechar esta janela. "
  read -r _
fi
