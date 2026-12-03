#!/bin/bash
# Valida os detetores em memória e confirma o tráfego legítimo na VM SEED.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

printf '\n=== Testes dos detetores em memória ===\n'
bash scripts/testar-p2-em-memoria.sh todos

printf '\n=== Verificação da firewall e HTTP legítimo ===\n'
bash scripts/verificar-vm.sh

printf '\n=== Ping legítimo a partir do cliente ===\n'
docker exec tp4-cliente ping -c 3 -W 1 10.44.30.10
