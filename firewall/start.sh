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

# Binario de iptables escolhido por selecionar_backend. Todas as chamadas a
# 'iptables' no resto do script passam pela funcao abaixo, que usa este binario.
IPTABLES_BIN=iptables
iptables() { command "$IPTABLES_BIN" "$@"; }

selecionar_backend() {
    # Escolhe o binario de iptables que inicializa a tabela filter neste kernel,
    # usando o binario diretamente (nao depende de update-alternatives, que pode
    # nao estar registado na imagem). Em SEED aarch64 o backend 'legacy' falha
    # ("iptables who?") e e preciso o 'nft'; na referencia x86 funciona o legacy.
    local cand
    for cand in iptables-nft iptables-legacy iptables; do
        command -v "$cand" >/dev/null 2>&1 || continue
        if command "$cand" -w 5 -L FORWARD -n >/dev/null 2>&1; then
            IPTABLES_BIN=$cand
            return 0
        fi
    done
    # Nenhum backend inicializou a tabela: despeja diagnostico no log do contentor.
    {
        echo "[start.sh] DIAGNOSTICO: nenhum backend de iptables inicializou a tabela filter"
        ls -l /usr/sbin/iptables* 2>&1 | sed 's/^/[start.sh]   /'
        for cand in iptables-nft iptables-legacy iptables nft; do
            if ! command -v "$cand" >/dev/null 2>&1; then
                echo "[start.sh]   $cand: ausente"
                continue
            fi
            if [[ $cand == nft ]]; then
                echo "[start.sh]   nft list tables ->"
                command nft list tables 2>&1 | sed 's/^/[start.sh]     /'
            else
                echo "[start.sh]   $cand -L FORWARD ->"
                command "$cand" -w 5 -L FORWARD -n 2>&1 | sed 's/^/[start.sh]     /'
            fi
        done
    } >&2
    falhar 'nenhum backend de iptables inicializa a tabela filter neste kernel (ver diagnostico acima)'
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

selecionar_backend

if [[ ${1:-} == --check ]]; then
    verificar_regra &&
        awk '$1 == 0 && $2 > 0 { leitor = 1 } END { exit !leitor }' \
            /proc/net/netfilter/nfnetlink_queue
    exit $?
fi

echo "[start.sh] backend iptables: $IPTABLES_BIN"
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
