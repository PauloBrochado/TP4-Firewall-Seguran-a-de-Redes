# Monitorização (Pessoa 5)

Dashboard ao longo do tempo, vigilância dos serviços e executor de ensaios. Segue o [contrato de eventos](../docs/contrato-eventos.md).

| Peça | Papel |
|---|---|
| **Promtail** | Lê `logs/eventos.jsonl` (firewall + executor), usa a hora de cada nota e cria as etiquetas `type`, `attack` e `trial_id` |
| **Loki** | Guarda as notas e responde às pesquisas |
| **sonda + blackbox** | De 5 em 5 s, testa o HTTP (80) e o Telnet (23) do servidor **do lado dos clientes, através da firewall** (sonda em 10.44.10.30) |
| **Prometheus** | Guarda os resultados do blackbox ao longo do tempo |
| **Grafana** | Dashboard **TP4 - Firewall** (pasta TP4), em UTC, criado a partir de ficheiros |
| **`ensaio.py`** | Executor de ensaios a partir das fichas em [`ensaios/`](ensaios/LEIA-ME.md) |

## Arranque

O laboratório tem de estar ligado antes (a sonda liga-se à rede `tp4-lan-clientes`). Na raiz do repositório:

```bash
touch logs/eventos.jsonl            # só na primeira vez, ANTES de arrancar a firewall
TP4_PERFIL=defendida docker-compose up -d
sudo bash setup-host.sh apply

cd monitorizacao
docker-compose up -d
```

Grafana: Firefox **da VM** em `http://localhost:3000` (utilizador `admin`, password `tp4admin`). O Firefox original da SEED é demasiado antigo para o Grafana 10: atualizar com `sudo apt install -y firefox`.

As imagens usadas têm versões fixas: `grafana/grafana:10.4.2`, `grafana/loki:2.9.8`, `grafana/promtail:2.9.8`, `prom/prometheus:v2.53.0`, `prom/blackbox-exporter:v0.25.0`.

## Ensaios

```bash
python3 monitorizacao/ensaio.py benign baseline
python3 monitorizacao/ensaio.py exemplo_icmp_rajada unmitigated    # perfil diagnostico_observacao
python3 monitorizacao/ensaio.py exemplo_icmp_rajada defended --vezes 3    # perfil diagnostico_defesa
```

Guia das fichas e da decisão do resultado: [`ensaios/LEIA-ME.md`](ensaios/LEIA-ME.md).

## Verificar

```bash
docker exec tp4-loki wget -qO- http://localhost:3100/ready                                   # ready
docker exec tp4-prometheus wget -qO- "http://localhost:9090/api/v1/query?query=probe_success"
```

## Notas

- No perfil `defendida`, o Telnet aparece **vermelho** no painel dos serviços: a política bloqueia-o de propósito. O painel mostra se o serviço é **acessível a um cliente através da firewall**.
- A sonda só tem rota para os servidores através da firewall e não encaminha pacotes, por isso não é um caminho alternativo.
- O Loki guarda uma cópia das notas. O original fica sempre em `logs/eventos.jsonl`.
