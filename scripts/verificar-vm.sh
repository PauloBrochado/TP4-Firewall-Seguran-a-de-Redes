#!/bin/bash
# Recolhe evidência do laboratório sem alterar as regras nem os contentores.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

printf '\n=== Revisão e ambiente ===\n'
date -u '+%Y-%m-%dT%H:%M:%SZ'
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    git rev-parse HEAD
    git status --short --untracked-files=no
fi
uname -m
uname -r
docker --version
docker-compose --version
docker-compose config --quiet
docker-compose ps
docker inspect --format 'imagem={{.Image}} estado={{.State.Status}} saúde={{if .State.Health}}{{.State.Health.Status}}{{else}}sem-healthcheck{{end}}' tp4-firewall
docker logs --tail 30 tp4-firewall 2>&1 | awk '/^Perfil:|^Firewall a escutar/'

printf '\n=== Rotas, redes e capacidades ===\n'
docker network inspect --format '{{.Name}} internal={{.Internal}} {{range .IPAM.Config}}{{.Subnet}}{{end}}' \
    tp4-lan-clientes tp4-lan-servidores
docker exec tp4-cliente ip -4 route get 10.44.30.10
docker exec tp4-servidor ip -4 route get 10.44.10.10
docker exec tp4-firewall ip -o -4 addr show
for contentor in tp4-cliente tp4-atacante tp4-firewall tp4-servidor; do
    printf '\n%s\n' "$contentor"
    docker exec "$contentor" sh -c 'grep "^CapEff:" /proc/1/status'
done
docker exec tp4-firewall iptables --version
sudo bash setup-host.sh status

printf '\n=== FORWARD e leitor antes do pedido ===\n'
docker exec tp4-firewall bash /app/start.sh --check
docker exec tp4-firewall iptables -L FORWARD -v -n -x
docker exec tp4-firewall cat /proc/net/netfilter/nfnetlink_queue

printf '\n=== Pedido legítimo a partir do cliente ===\n'
estado_http=0
resposta=$(docker exec tp4-cliente curl -fsS -m 3 -w '\nHTTP %{http_code} em %{time_total} s\n' \
    http://10.44.30.10/) || estado_http=$?
printf '%s\n' "$resposta"

printf '\n=== FORWARD e leitor depois do pedido ===\n'
docker exec tp4-firewall iptables -L FORWARD -v -n -x
docker exec tp4-firewall cat /proc/net/netfilter/nfnetlink_queue
if [[ $estado_http != 0 || $resposta != *'TP4 servidor OK'* || $resposta != *'HTTP 200 '* ]]; then
    printf 'ERRO: o cliente não recebeu HTTP 200 com o conteúdo esperado.\n' >&2
    exit 1
fi
