#!/bin/bash
# Ensaio na VM SEED da proteção de origem por porta da bridge (proteger-origem-tp4.sh).
#
# Demonstra o caso que só o host apanha: o atacante (10.44.10.20) falsifica o IP
# do cliente (10.44.10.10), dentro da própria sub-rede. Compara duas condições:
#
#   sem proteção  -> o pacote falsificado atravessa a firewall e chega ao servidor
#   com proteção  -> a regra na bridge descarta o pacote antes da firewall
#
# A evidência (capturas, contador da regra, log do kernel e ping legítimo) fica
# em logs/evidencia-p2/<id>/.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

COUNT=3
PERFIL=defendida

# --- Pré-requisitos ---------------------------------------------------------
for cmd in docker docker-compose nft tcpdump nsenter; do
    command -v "$cmd" >/dev/null || { printf 'Falta %s na VM.\n' "$cmd" >&2; exit 2; }
done
sudo -v

# --- Laboratório ------------------------------------------------------------
TP4_PERFIL="$PERFIL" docker-compose up -d
sudo bash setup-host.sh apply >/dev/null
TP4_PERFIL="$PERFIL" docker-compose up -d --no-deps --force-recreate firewall

pronta=false
for _ in {1..30}; do
    if docker exec tp4-firewall bash /app/start.sh --check >/dev/null 2>&1; then
        pronta=true; break
    fi
    sleep 1
done
if [[ $pronta != true ]]; then
    printf 'A firewall não ficou pronta após 30 s. Últimos logs:\n' >&2
    docker logs --tail 30 tp4-firewall >&2
    exit 2
fi
for contentor in tp4-cliente tp4-atacante tp4-servidor; do
    docker exec "$contentor" true >/dev/null 2>&1 || {
        printf 'O contentor %s está parado.\n' "$contentor" >&2; exit 2; }
done

docker cp scripts/spoof-intra-p2.py tp4-atacante:/tmp/spoof-intra-p2.py

id="P2-SPOOF-INTRA-$(date -u +%Y%m%dT%H%M%SZ)-$$"
pasta="logs/evidencia-p2/$id"
mkdir -p "$pasta"
pid_servidor=$(docker inspect --format '{{.State.Pid}}' tp4-servidor)

# A regra é artefacto do ensaio: removê-la no fim, aconteça o que acontecer.
limpar() { sudo bash scripts/proteger-origem-tp4.sh remove >/dev/null 2>&1 || true; }
trap limpar EXIT

# Captura ICMP falsificado no servidor enquanto o atacante emite. Devolve o
# número de pedidos que chegaram ao servidor.
ensaiar() {
    local ficheiro=$1
    sudo timeout --signal=INT 8 nsenter --target "$pid_servidor" --net \
        tcpdump -p -nn -l -i eth0 -Q in 'icmp and src host 10.44.10.10' \
        > "$ficheiro" 2>&1 &
    local captura=$!
    sleep 1
    docker exec tp4-atacante python3 /tmp/spoof-intra-p2.py --count "$COUNT" >/dev/null
    local estado=0
    wait "$captura" || estado=$?
    if [[ $estado != 0 && $estado != 124 ]]; then
        printf 'Falha na captura do servidor. Revê %s.\n' "$ficheiro" >&2
        exit 2
    fi
    grep -oE '[0-9]+ packets captured' "$ficheiro" | grep -oE '^[0-9]+' || echo 0
}

# --- Condição 1: sem proteção (buraco) --------------------------------------
printf '\n=== Sem proteção: o pacote falsificado deve chegar ao servidor ===\n'
sudo bash scripts/proteger-origem-tp4.sh remove >/dev/null 2>&1 || true
sem_protecao=$(ensaiar "$pasta/sem-protecao.txt")
printf 'Pedidos falsificados recebidos no servidor: %s de %s\n' "$sem_protecao" "$COUNT"

# --- Condição 2: com proteção (defesa) --------------------------------------
printf '\n=== Com proteção: o pacote falsificado deve ser descartado na bridge ===\n'
sudo bash scripts/proteger-origem-tp4.sh apply   # recria a tabela e zera o contador
com_protecao=$(ensaiar "$pasta/com-protecao.txt")
printf 'Pedidos falsificados recebidos no servidor: %s de %s\n' "$com_protecao" "$COUNT"

sudo bash scripts/proteger-origem-tp4.sh status > "$pasta/protecao-status.txt"
contador=$(grep -oE 'counter packets [0-9]+' "$pasta/protecao-status.txt" \
    | grep -oE '[0-9]+$' || echo 0)
sudo journalctl -k -g 'TP4 origem IPv4' --since '2 min ago' > "$pasta/kernel.txt" 2>&1 || true

# --- Tráfego legítimo -------------------------------------------------------
printf '\n=== Ping legítimo do cliente (deve continuar a passar) ===\n'
docker exec tp4-cliente ping -c "$COUNT" -W 1 10.44.30.10 | tee "$pasta/ping.txt"
pong=$(grep -oE '[0-9]+ received' "$pasta/ping.txt" | grep -oE '^[0-9]+' || echo 0)

# --- Veredito ---------------------------------------------------------------
printf '\n=== Resumo ===\n'
printf 'Sem proteção : %s/%s chegaram ao servidor\n' "$sem_protecao" "$COUNT"
printf 'Com proteção : %s/%s chegaram ao servidor (contador de descarte: %s)\n' \
    "$com_protecao" "$COUNT" "$contador"
printf 'Ping legítimo: %s/%s respostas\n' "$pong" "$COUNT"
printf 'Evidência    : %s/\n' "$pasta"

if [[ $sem_protecao -gt 0 && $com_protecao -eq 0 && $contador -ge $COUNT && $pong -eq $COUNT ]]; then
    printf '\nOK: a proteção fecha o buraco e não afeta o tráfego legítimo.\n'
    exit 0
fi
printf '\nATENÇÃO: o resultado não bateu certo. Revê os ficheiros em %s/.\n' "$pasta" >&2
exit 1
