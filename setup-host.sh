#!/bin/bash
# Regras da VM SEED para trânsito dentro de cada bridge interna do TP4.
set -euo pipefail

bridges=(br-tp4-cli br-tp4-srv)
modo=${1:-apply}
adicionadas=()

regra() {
    local operacao=$1 bridge=$2
    local posicao=()
    [[ $operacao != -I ]] || posicao=(1)
    iptables -w 5 "$operacao" DOCKER-USER "${posicao[@]}" -i "$bridge" -o "$bridge" \
        -m comment --comment "tp4:$bridge" -j ACCEPT
}

reverter_aplicacao() {
    local bridge
    for bridge in "${adicionadas[@]}"; do
        regra -D "$bridge" || printf 'ERRO: não foi possível reverter %s\n' "$bridge" >&2
    done
}

case "$modo" in
    apply|remove|status) ;;
    *)
        printf 'Uso: %s [apply|remove|status]\n' "$0" >&2
        exit 2
        ;;
esac
iptables -w 5 -S DOCKER-USER >/dev/null

if [[ $modo == apply ]]; then
    for bridge in "${bridges[@]}"; do
        if ! interface=$(ip -o link show dev "$bridge" type bridge 2>/dev/null) ||
            [[ -z $interface ]]; then
            printf 'ERRO: a bridge %s não existe. Arranca primeiro o Compose.\n' "$bridge" >&2
            exit 1
        fi
    done
fi

for bridge in "${bridges[@]}"; do
    case "$modo" in
        apply)
            if ! regra -C "$bridge" 2>/dev/null; then
                if ! regra -I "$bridge"; then
                    reverter_aplicacao
                    exit 1
                fi
                adicionadas+=("$bridge")
            fi
            if ! regra -C "$bridge"; then
                reverter_aplicacao
                exit 1
            fi
            ;;
        remove)
            if regra -C "$bridge" 2>/dev/null; then
                regra -D "$bridge"
            fi
            ;;
    esac

    if iptables -w 5 -C DOCKER-USER -i "$bridge" -o "$bridge" -j ACCEPT 2>/dev/null; then
        printf 'AVISO: existe uma regra antiga sem etiqueta em %s. Rever antes de testar a reversão.\n' \
            "$bridge" >&2
    fi
done

iptables -w 5 -L DOCKER-USER -v -n -x
