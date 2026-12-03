#!/bin/bash
# Gera trafego Telnet legitimo a partir do cliente (tp4-cliente), para o sniffer
# do atacante o poder capturar. Credenciais de LABORATORIO (conta seed da imagem
# SEED). Nunca usar credenciais reais num ensaio.
#
# Uso (dentro do cliente):
#   bash /ataques/telnet_sniffing/login_telnet.sh [utilizador] [password] [servidor]
#
# No perfil `defendida` o SYN do Telnet e descartado pela firewall (sem sessao,
# nada para capturar). No perfil `ensaio_telnet` a sessao abre e o sniffer ve a
# password em texto limpo.
set -u

UTILIZADOR=${1:-seed}
PASSWORD=${2:-dees}
SERVIDOR=${3:-10.44.30.10}

echo "[login_telnet] $(date -u +%H:%M:%S) Telnet para ${SERVIDOR} como ${UTILIZADOR}"

{
    sleep 2; printf '%s\r\n' "$UTILIZADOR"
    sleep 2; printf '%s\r\n' "$PASSWORD"
    sleep 2; printf 'id\r\n'
    sleep 2; printf 'exit\r\n'
    sleep 2
} | telnet "$SERVIDOR"

echo "[login_telnet] $(date -u +%H:%M:%S) sessao terminada"
