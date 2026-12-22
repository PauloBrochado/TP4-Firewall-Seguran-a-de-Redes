#!/bin/bash
# Regras IPv4 de origem no host da VM SEED, na bridge dos clientes do TP4.
set -euo pipefail

bridge=br-tp4-cli
tabela=tp4_origem

porta_host() {
    local contentor=$1 endereco=$2 interfaces interface indice portas
    interfaces=$(docker exec "$contentor" ip -o -4 addr show) || return 1
    interface=$(awk -v ip="$endereco" '
        $3 == "inet" { split($4, endereco, "/") }
        $3 == "inet" && endereco[1] == ip { split($2, nome, "@"); print nome[1] }
    ' <<< "$interfaces")
    [[ $interface =~ ^[[:alnum:]_.-]+$ ]] || return 1
    indice=$(docker exec "$contentor" cat "/sys/class/net/$interface/iflink") || return 1
    [[ $indice =~ ^[1-9][0-9]*$ ]] || return 1
    portas=$(ip -o link show master "$bridge") || return 1
    awk -v indice="$indice:" '$1 == indice { encontrado = 1 } END { exit !encontrado }' \
        <<< "$portas" || return 1
    printf '%s\n' "$indice"
}

aplicar() {
    local cliente atacante firewall
    cliente=$(porta_host tp4-cliente 10.44.10.10) || {
        printf 'Não encontrei a porta do cliente em %s.\n' "$bridge" >&2
        return 1
    }
    atacante=$(porta_host tp4-atacante 10.44.10.20) || {
        printf 'Não encontrei a porta do atacante em %s.\n' "$bridge" >&2
        return 1
    }
    firewall=$(porta_host tp4-firewall 10.44.10.254) || {
        printf 'Não encontrei a porta da firewall em %s.\n' "$bridge" >&2
        return 1
    }
    if [[ $cliente == "$atacante" || $cliente == "$firewall" || $atacante == "$firewall" ]]; then
        printf 'Os três contentores têm de ter portas distintas em %s.\n' "$bridge" >&2
        return 1
    fi

    # Substitui apenas a tabela do TP4 numa transação, mesmo quando já existe.
    nft -f - <<EOF
add table bridge $tabela
delete table bridge $tabela
table bridge $tabela {
    chain entrada {
        type filter hook prerouting priority -300; policy accept;
        meta ibrname "$bridge" ip saddr 10.44.10.0/24 jump origem_clientes
    }
    chain origem_clientes {
        meta iif $cliente ip saddr 10.44.10.10 return
        meta iif $atacante ip saddr 10.44.10.20 return
        meta iif $firewall ip saddr 10.44.10.254 return
        limit rate 5/second log prefix "TP4 origem IPv4: "
        counter drop
    }
}
EOF
}

case ${1:-apply} in
    apply) aplicar ;;
    status) nft list table bridge "$tabela" ;;
    remove)
        nft -f - <<EOF
add table bridge $tabela
delete table bridge $tabela
EOF
        ;;
    *)
        printf 'Uso: %s [apply|status|remove]\n' "$0" >&2
        exit 2
        ;;
esac
