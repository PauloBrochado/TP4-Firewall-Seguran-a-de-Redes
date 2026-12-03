#!/bin/bash
# Trafego ICMP legitimo a partir do cliente (tp4-cliente), para medir a baseline
# e confirmar que o ping legitimo continua a funcionar durante o ataque.
#
# Uso (dentro do cliente):
#   bash /ataques/sniff_and_spoof/ping_legitimo.sh [servidor] [n]
#
# No modo LAN do atacante, o cliente passa a receber respostas forjadas ALEM das
# reais (duplicados / respostas extra). No modo firewall, o ping real continua a
# passar enquanto as respostas forjadas sao descartadas na fronteira.
set -u
SERVIDOR=${1:-10.44.30.10}
N=${2:-10}
echo "[ping_legitimo] $(date -u +%H:%M:%S) ping -c ${N} ${SERVIDOR}"
ping -c "$N" "$SERVIDOR"
