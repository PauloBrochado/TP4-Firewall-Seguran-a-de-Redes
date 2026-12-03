#!/bin/bash
# Marca um ensaio nos eventos da firewall. Define logs/trial_atual por
# substituicao atomica, corre o comando do ensaio e repoe sem-ensaio no fim
# (mesmo em erro). Assim os eventos do JSONL ficam associados ao trial_id certo.
#
# Uso (na raiz do projeto, na VM):
#   bash scripts/ensaio.sh <trial_id> -- <comando...>
#   bash scripts/ensaio.sh T31-reverse_shell-defended-1 -- \
#       docker exec tp4-servidor bash /ataques/reverse_shell/dial_back.sh
#
# O formato do trial_id esta em docs/contrato-eventos.md (§7), por exemplo
#   T31-reverse_shell-defended-1   (T<n>-<ataque>-<cenario>-<repeticao>)
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

if [[ $# -lt 3 || $2 != -- ]]; then
    echo "Uso: $0 <trial_id> -- <comando...>" >&2
    exit 2
fi
TRIAL=$1
shift 2

definir_ensaio() {
    local temporario
    temporario=$(mktemp logs/.trial_atual.XXXXXX)
    printf '%s\n' "$1" > "$temporario"
    mv "$temporario" logs/trial_atual
}

# So arranca se nao houver outro ensaio ativo.
if [[ -e logs/trial_atual && "$(cat logs/trial_atual)" != sem-ensaio ]]; then
    echo "ERRO: ja ha um ensaio ativo ($(cat logs/trial_atual)). Aguarda o fecho." >&2
    exit 1
fi

trap 'definir_ensaio sem-ensaio' EXIT
definir_ensaio "$TRIAL"
echo "[ensaio] $(date -u +%H:%M:%S) trial_id=${TRIAL}"
"$@"
estado=$?
echo "[ensaio] $(date -u +%H:%M:%S) comando terminou (codigo ${estado}). A repor sem-ensaio."
exit "$estado"
