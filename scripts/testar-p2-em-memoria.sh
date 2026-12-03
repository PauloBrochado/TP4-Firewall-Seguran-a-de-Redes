#!/bin/bash
# Corre os testes Python da Pessoa 2 num contentor sem rede.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

opcoes=()
case "${1:-todos}" in
    syn) opcoes=(-k syn_flooding) ;;
    icmp) opcoes=(-k icmp_spoofing) ;;
    todos) ;;
    *)
        printf 'Uso: bash scripts/testar-p2-em-memoria.sh [syn|icmp|todos]\n' >&2
        exit 2
        ;;
esac

imagem=$(docker inspect --format '{{.Image}}' tp4-firewall)
docker run --rm --network none --cap-drop ALL \
    --user "$(id -u):$(id -g)" --env HOME=/tmp \
    --volume "$PWD:/workspace:ro" --workdir /workspace --entrypoint python3 \
    "$imagem" -B -m unittest discover -s tests -v "${opcoes[@]}"
