#!/bin/bash
# Testes de lógica do arranque. Todas as operações de rede são simuladas.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
estado=$(mktemp -d)
trap 'rm -f -- "$estado/br-tp4-cli" "$estado/br-tp4-srv" "$estado/acoes"; rmdir -- "$estado"' EXIT

iptables() {
    shift 2 # -w 5
    local acao=$1 cadeia=$2 operacao=$*
    printf '%s\n' "$operacao" >> "$estado/acoes"
    if [[ $cadeia == FORWARD ]]; then
        case "$acao" in
            -P) return 0 ;;
            -C) [[ $cenario != falha-instalacao ]] ;;
            -I) [[ $cenario != falha-instalacao ]] ;;
            -S)
                if [[ ${3:-} != 1 ]]; then
                    echo '-P FORWARD DROP'
                elif [[ $cenario == bypass ]]; then
                    echo '-A FORWARD -j NFQUEUE --queue-bypass'
                else
                    echo '-A FORWARD -j NFQUEUE --queue-num 0'
                fi
                ;;
        esac
        return
    fi
    case "$acao" in
        -S|-L) return 0 ;;
    esac
    [[ $operacao == *" --comment tp4:"* ]] || return 1
    local bridge=${operacao#* --comment tp4:}
    bridge=${bridge%% *}
    case "$acao" in
        -C) [[ -f $estado/$bridge ]] ;;
        -I)
            [[ $cenario != falha-segunda-bridge || $bridge != br-tp4-srv ]] || return 1
            : > "$estado/$bridge"
            ;;
        -D) rm -f -- "$estado/$bridge" ;;
    esac
}

python3() {
    echo python >> "$estado/acoes"
    exit 0
}

awk() {
    [[ $cenario != sem-leitor ]]
}

ip() {
    [[ $cenario != falta-bridge || $5 != br-tp4-srv ]] || return 1
    echo "$5"
}

executar() {
    local espera=$1
    shift
    local codigo=0
    (source "$@") || codigo=$?
    if [[ $codigo != "$espera" ]]; then
        printf 'ERRO: %s terminou com %s, esperava %s\n' "$*" "$codigo" "$espera" >&2
        exit 1
    fi
}

cenario=falha-instalacao
executar 1 firewall/start.sh
if grep -qx python "$estado/acoes"; then exit 1; fi
cenario=bypass
executar 1 firewall/start.sh
if grep -qx python "$estado/acoes"; then exit 1; fi
cenario=normal
executar 0 firewall/start.sh
grep -qx python "$estado/acoes"
executar 0 firewall/start.sh --check
cenario=sem-leitor
executar 1 firewall/start.sh --check

cenario=falta-bridge
executar 1 setup-host.sh apply
[[ ! -e $estado/br-tp4-cli && ! -e $estado/br-tp4-srv ]]
cenario=falha-segunda-bridge
executar 1 setup-host.sh apply
[[ ! -e $estado/br-tp4-cli && ! -e $estado/br-tp4-srv ]]
cenario=normal
executar 0 setup-host.sh apply
executar 0 setup-host.sh apply
[[ -e $estado/br-tp4-cli && -e $estado/br-tp4-srv ]]
[[ $(grep -c '^-I DOCKER-USER .*tp4:br-tp4-cli' "$estado/acoes") == 2 ]]
executar 0 setup-host.sh remove
[[ ! -e $estado/br-tp4-cli && ! -e $estado/br-tp4-srv ]]
echo 'Testes simulados de infraestrutura passaram.'
