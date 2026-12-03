#!/bin/bash
# Executa uma repetição ICMP na topologia fechada do TP4 e guarda a evidência.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

if [[ $# != 1 || ( $1 != defendida && $1 != p2_observacao ) ]]; then
    printf 'Uso: bash scripts/ensaiar-icmp-p2.sh [defendida|p2_observacao]\n' >&2
    exit 2
fi
perfil=$1
if [[ -e logs/trial_atual && $(< logs/trial_atual) != sem-ensaio ]]; then
    printf 'Já existe um ensaio ativo em logs/trial_atual.\n' >&2
    exit 2
fi
command -v tcpdump >/dev/null || { printf 'Instala tcpdump na VM para observar o servidor.\n' >&2; exit 2; }
command -v nsenter >/dev/null || { printf 'Falta nsenter na VM.\n' >&2; exit 2; }
sudo -v

TP4_PERFIL="$perfil" docker-compose up -d
sudo bash setup-host.sh apply >/dev/null
TP4_PERFIL="$perfil" docker-compose up -d --no-deps --force-recreate firewall
pronta=false
for _ in {1..30}; do
    if docker exec tp4-firewall bash /app/start.sh --check >/dev/null 2>&1; then
        pronta=true
        break
    fi
    sleep 1
done
if [[ $pronta != true ]]; then
    printf 'A firewall não ficou pronta após 30 s. Últimos logs:\n' >&2
    docker logs --tail 30 tp4-firewall >&2
    exit 2
fi
for contentor in tp4-cliente tp4-atacante tp4-servidor; do
    if ! docker exec "$contentor" true >/dev/null 2>&1; then
        printf 'O contentor %s está parado. Últimos logs:\n' "$contentor" >&2
        docker logs --tail 20 "$contentor" >&2
        exit 2
    fi
done
docker cp scripts/icmpp2.py tp4-atacante:/tmp/icmpp2.py
id="P2-ICMP-${perfil}-$(date -u +%Y%m%dT%H%M%SZ)-$$"
pasta="logs/evidencia-p2/$id"
mkdir -p logs/evidencia-p2

publicar_id() {
    local temporario
    temporario=$(mktemp logs/.trial_atual.XXXXXX)
    printf '%s\n' "$1" > "$temporario"
    mv -- "$temporario" logs/trial_atual
}

fechar() {
    if [[ -r logs/trial_atual && $(< logs/trial_atual) == "$id" ]]; then
        publicar_id sem-ensaio
    fi
}
trap fechar EXIT
publicar_id "$id"

bash scripts/recolher-evidencia-p2.sh "$id" icmp_spoofing "$perfil" &
sonda=$!
for _ in {1..20}; do
    [[ -d $pasta ]] && break
    sleep 0.1
done
if [[ ! -d $pasta ]]; then
    wait "$sonda" || true
    printf 'A sonda não iniciou a recolha.\n' >&2
    exit 2
fi

pid_servidor=$(docker inspect --format '{{.State.Pid}}' tp4-servidor)
sudo timeout --signal=INT 8 nsenter --target "$pid_servidor" --net \
    tcpdump -p -nn -l -i eth0 -Q in \
    'icmp and src host 10.44.30.11 and dst host 10.44.30.10' \
    > "$pasta/chegada-servidor.txt" 2>&1 &
captura=$!
sleep 1
docker exec tp4-atacante python3 /tmp/icmpp2.py --count 3 | tee "$pasta/emissao.txt"
wait "$sonda"
wait "$captura" || estado_captura=$?
if [[ ${estado_captura:-0} != 0 && ${estado_captura:-0} != 124 ]]; then
    printf 'Falha na captura do servidor. Confirma %s/chegada-servidor.txt.\n' "$pasta" >&2
    exit 2
fi
if ! grep -q '^0 packets captured$' "$pasta/chegada-servidor.txt"; then
    printf 'A captura não confirmou zero pacotes falsificados no servidor. Revê %s.\n' "$pasta" >&2
    exit 2
fi
if ! grep -q '3 packets transmitted, 3 received' "$pasta/sonda.txt"; then
    printf 'O ping legítimo não teve três respostas. Revê %s.\n' "$pasta" >&2
    exit 2
fi
fechar
trap - EXIT

# O produtor fecha a janela quando observa a mudança do ID.
for _ in {1..10}; do
    if grep -F '"trial_id": "'"$id"'"' logs/eventos.jsonl | grep -q '"final": true'; then
        break
    fi
    sleep 1
done
python3 scripts/validar-evidencia-p2.py "$id" icmp_spoofing "$perfil" \
    --exportar "$pasta/eventos.jsonl" | tee "$pasta/verificacao.txt"
printf 'ID DO ENSAIO: %s\nEvidência: %s/\n' "$id" "$pasta"
