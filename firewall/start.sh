#!/bin/bash
# TP4 - Arranque da firewall (corre dentro do container tp4-firewall).
#
# 1. Envia todo o trafego encaminhado (FORWARD) para a NFQUEUE 0.
#    Sem --queue-bypass: se nenhum programa estiver a ler a fila, o kernel
#    descarta os pacotes (fail-closed).
# 2. Corre o firewall.py e, se ele terminar, volta a lanca-lo ao fim de 5 s.
#    Durante esses 5 s nao ha decisoes, por isso o trafego e descartado.

regra=(-j NFQUEUE --queue-num 0)

falhar() {
    printf '[start.sh] ERRO: %s\n' "$*" >&2
    exit 1
}

verificar_regra() {
    local cadeia primeira
    cadeia=$(iptables -w 5 -S FORWARD) || return 1
    [[ ${cadeia%%$'\n'*} == '-P FORWARD DROP' ]] || return 1
    primeira=$(iptables -w 5 -S FORWARD 1) || return 1
    case "$primeira" in
        '-A FORWARD -j NFQUEUE'|'-A FORWARD -j NFQUEUE --queue-num 0') ;;
        *) return 1 ;;
    esac
    iptables -w 5 -C FORWARD "${regra[@]}"
}

if [[ ${1:-} == --check ]]; then
    verificar_regra &&
        awk '$1 == 0 && $2 > 0 { leitor = 1 } END { exit !leitor }' \
            /proc/net/netfilter/nfnetlink_queue
    exit $?
fi

iptables -w 5 -P FORWARD DROP || falhar 'não foi possível definir FORWARD DROP'
if ! iptables -w 5 -C FORWARD "${regra[@]}" 2>/dev/null; then
    iptables -w 5 -I FORWARD 1 "${regra[@]}" || falhar 'não foi possível instalar a NFQUEUE 0'
fi

while true; do
    verificar_regra || falhar 'NFQUEUE 0 deve ser a primeira regra de FORWARD, sem bypass'
    python3 -u /app/firewall.py
    codigo=$?
    echo "[start.sh] $(date -u +%Y-%m-%dT%H:%M:%SZ) firewall.py terminou (codigo $codigo)." \
         "Trafego descartado ate reiniciar. A reiniciar em 5 s..."
    sleep 5
done
