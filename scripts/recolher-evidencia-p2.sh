#!/bin/bash
# Recolhe sondas legítimas e metadados de um ensaio já ativo na SEED.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

baseline=false
if [[ $# == 2 && $1 == --baseline ]]; then
    baseline=true
    ensaio="P2-baseline-http-$(date -u '+%Y%m%dT%H%M%SZ')-$$"
    ataque=baseline_http
    perfil=$2
elif [[ $# == 3 ]]; then
    ensaio=$1
    ataque=$2
    perfil=$3
else
    printf 'Uso: bash scripts/recolher-evidencia-p2.sh TRIAL_ID ATAQUE PERFIL\n' >&2
    printf '     bash scripts/recolher-evidencia-p2.sh --baseline PERFIL\n' >&2
    exit 2
fi

if [[ ! $ensaio =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ || $ensaio == sem-ensaio ||
      ( $baseline == false && $ataque != syn_flooding && $ataque != icmp_spoofing ) ||
      ( $perfil != defendida && $perfil != p2_observacao ) ]]; then
    printf 'Usa um ID de ensaio ativo, syn_flooding ou icmp_spoofing e um perfil da Pessoa 2.\n' >&2
    exit 2
fi

if [[ $baseline == false && ( ! -r logs/trial_atual || $(< logs/trial_atual) != "$ensaio" ) ]]; then
    printf 'O ID %s ainda não está ativo em logs/trial_atual.\n' "$ensaio" >&2
    exit 2
fi
perfil_ativo=$(docker exec tp4-firewall sh -c 'printf "%s" "${TP4_PERFIL:-defendida}"')
if [[ $perfil_ativo != "$perfil" ]]; then
    printf 'Perfil ativo: %s. Perfil pedido: %s.\n' "$perfil_ativo" "$perfil" >&2
    exit 2
fi
docker exec tp4-firewall bash /app/start.sh --check
identidade=$(docker inspect --format '{{.Id}} {{.Image}} {{.State.StartedAt}}' tp4-firewall)

publicar_id() {
    local temporario
    temporario=$(mktemp logs/.trial_atual.XXXXXX) || return
    printf '%s\n' "$1" > "$temporario" && mv -- "$temporario" logs/trial_atual
}

fechar_baseline() {
    if [[ -r logs/trial_atual && $(< logs/trial_atual) == "$ensaio" ]]; then
        publicar_id sem-ensaio
    fi
}

if [[ $baseline == true ]]; then
    if [[ -e logs/trial_atual && ( ! -r logs/trial_atual || $(< logs/trial_atual) != sem-ensaio ) ]]; then
        printf 'Já existe um ensaio ativo. Aguarda pelo respetivo fecho.\n' >&2
        exit 2
    fi
    trap fechar_baseline EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    publicar_id "$ensaio"
fi

pasta="logs/evidencia-p2/$ensaio"
mkdir -p -- logs/evidencia-p2
if ! mkdir -- "$pasta"; then
    printf 'Usa um ID novo para guardar a evidência de outra repetição.\n' >&2
    exit 2
fi
docker exec tp4-firewall cat /app/politica.json > "$pasta/politica.json"

recolher() {
    local estado=0 fim
    printf 'Ensaio: %s\nCenário: %s\nPerfil: %s\n' "$ensaio" "$ataque" "$perfil"
    printf 'Contentor, imagem e arranque: %s\n' "$identidade"
    printf 'Início da medição: %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    printf 'NFQUEUE antes da sonda:\n'
    docker exec tp4-firewall cat /proc/net/netfilter/nfnetlink_queue || return 2

    case "$ataque" in
        syn_flooding|baseline_http) python3 scripts/medir-http-p2.py || estado=$? ;;
        icmp_spoofing) docker exec tp4-cliente ping -c 3 -W 1 10.44.30.10 || estado=$? ;;
    esac

    printf 'NFQUEUE depois da sonda:\n'
    docker exec tp4-firewall cat /proc/net/netfilter/nfnetlink_queue || return 2
    printf 'Fim da medição: %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    fim=$(docker inspect --format '{{.Id}} {{.Image}} {{.State.StartedAt}}' tp4-firewall) || return 2
    if [[ ! -r logs/trial_atual || $(< logs/trial_atual) != "$ensaio" || $fim != "$identidade" ]]; then
        printf 'Medição inconclusiva: o ensaio ou a firewall mudou durante a recolha.\n'
        return 2
    fi
    printf 'Estado da sonda: %s (0 indica sucesso).\n' "$estado"
    return "$estado"
}

recolher 2>&1 | tee "$pasta/sonda.txt"
printf 'Evidência guardada em %s/\n' "$pasta"
