# TP4 — Ataques e defesas da Pessoa 4

Cenários **reverse shell**, **sniffing de Telnet** e **sniff-and-spoof**: como
executar cada ataque, como a firewall o deteta e contém, e como ler os logs para
confirmar se o ataque correu e se foi (ou não) protegido.

Todos os comandos correm na VM SEED, com a infraestrutura a arrancar como no
[README](../README.md). Os três ataques partilham a mesma topologia:

| Contentor | IP | Papel nestes cenários |
|---|---|---|
| `tp4-cliente` | `10.44.10.10` | Tráfego legítimo (login Telnet, ping, HTTP) |
| `tp4-atacante` | `10.44.10.20` | Sniffer, spoofer e ouvinte da reverse shell |
| `tp4-firewall` | `10.44.10.254` / `10.44.30.254` | Inspeção IPv4 em `FORWARD` → NFQUEUE 0 |
| `tp4-servidor` | `10.44.30.10` | Alvo: HTTP 80, Telnet 23; servidor «comprometido» da reverse shell |

A firewall só vê o tráfego **encaminhado entre as duas zonas**. Tráfego dentro da
mesma LAN e observação passiva ficam fora do ponto de inspeção — relevante para o
sniffing e para o sniff-and-spoof (ver [Limitações](#limitações)).

## 1. Matriz de rastreabilidade

| Cenário (`attack`) | Indicador observável | Resposta da firewall | Prova de sucesso |
|---|---|---|---|
| `telnet_password_sniffing` | Abertura de Telnet (TCP/23) num percurso não confiável | `drop` preventivo da política (`detector=politica`) | Telnet indisponível no perfil protegido; o sniffer não captura credenciais; HTTP continua a passar |
| `reverse_shell` | SYN de saída novo da zona `servidores` → `clientes` (canal de retorno) | `drop` do detetor `reverse_shell` (ou da política por omissão) | O ouvinte do atacante não recebe shell; o SYN de retorno é descartado; retorno HTTP legítimo mantém-se |
| `sniff_and_spoof` | Resposta ICMP (echo reply) sem pedido autorizado a atravessar a firewall | `drop` da política, rótulo `sniff_and_spoof` | Respostas forjadas que cruzam a firewall são descartadas; ping legítimo continua a funcionar |

Mecanismo de defesa por cenário:

- **Telnet** e **sniff-and-spoof (fronteira)**: a própria **política** (omissão
  `drop` + estado de ligações/ICMP). Rótulo de ataque atribuído em `politica.py`.
- **Reverse shell**: detetor dedicado [`reverse_shell`](../firewall/detetores/reverse_shell.py),
  com contadores e janela temporal. Em `defendida`, a omissão `drop` já contém o
  canal e rotula-o `reverse_shell`; os perfis `reverse_shell_*` servem para a
  comparação A/B (`detect_only` vs `enforce`) nas mesmas condições.

## 2. Perfis usados

| Perfil | Para quê | Telnet | Canal retorno (9090) | Detetor `reverse_shell` |
|---|---|---|---|---|
| `defendida` | Estado protegido (defended) de todos os cenários | bloqueado | bloqueado | — (omissão `drop` + rótulo) |
| `ensaio_telnet` | Telnet **sem mitigação** (sniffing funciona) | aberto 600 s | bloqueado | — |
| `reverse_shell_vulneravel` | Reverse shell **sem mitigação** | aberto | aberto | `detect_only` |
| `reverse_shell_defendida` | Reverse shell defendida pelo detetor | aberto | aberto | `enforce` |

Trocar de perfil (perde o estado em memória; exige ligações novas):

```bash
TP4_PERFIL=<perfil> docker-compose up -d --no-deps --force-recreate firewall
docker exec tp4-firewall bash /app/start.sh --check   # espera ficar pronto
```

## 3. Preparar um ensaio e ver os logs

Marca o ensaio para os eventos ficarem com o `trial_id` certo (formato em
[contrato-eventos.md §7](contrato-eventos.md)) e corre o ataque:

```bash
# na raiz do projeto, na VM
bash scripts/ensaio.sh T31-reverse_shell-defended-1 -- \
    docker exec tp4-servidor bash /ataques/reverse_shell/dial_back.sh
```

Vista histórica dos eventos da firewall para esse ensaio (hora · tipo · ataque ·
decisão · fluxo · motivo):

```bash
bash scripts/ver-eventos.sh T31-reverse_shell-defended-1
```

Para acompanhar em tempo real: `tail -f logs/eventos.jsonl` na firewall, e o
`saida/*.log` de cada ataque no atacante. Cada script de ataque escreve o seu
próprio log em `ataques/<cenario>/saida/` (lado do atacante), que correlacionas
com os eventos da firewall pela hora e pelo `trial_id`.

---

## 4. Sniffing de passwords em Telnet (`telnet_password_sniffing`)

**Resultado esperado.** Serviço protegido: Telnet no servidor. Objetivo do
ataque: capturar a password em texto limpo. Gatilho da defesa: política bloqueia
TCP/23 no perfil protegido. Ação pretendida: `drop` com rótulo
`telnet_password_sniffing`. Sucesso: sem sessão Telnet não há nada para capturar,
e o HTTP legítimo mantém-se.

**Baseline legítima.** HTTP continua a passar (não há Telnet legítimo no percurso
protegido):

```bash
docker exec tp4-cliente curl -fsS -m 3 http://10.44.30.10/
```

**Sem mitigação (`ensaio_telnet`).** Telnet aberto → o sniffer captura tudo.

```bash
TP4_PERFIL=ensaio_telnet docker-compose up -d --no-deps --force-recreate firewall
# atacante: pôr o sniffer a escutar
docker exec -d tp4-atacante python3 /ataques/telnet_sniffing/sniffer_telnet.py eth0
# cliente: fazer login (credenciais de laboratório seed/dees)
bash scripts/ensaio.sh T10-telnet_password_sniffing-unmitigated-1 -- \
    docker exec tp4-cliente bash /ataques/telnet_sniffing/login_telnet.sh
# ver o que o sniffer apanhou (utilizador + password em claro)
docker exec tp4-atacante sh -c 'cat /ataques/telnet_sniffing/saida/credenciais-*.log'
```

**Defendida (`defendida`).** Telnet bloqueado → o SYN nunca chega ao servidor.

```bash
TP4_PERFIL=defendida docker-compose up -d --no-deps --force-recreate firewall
docker exec -d tp4-atacante python3 /ataques/telnet_sniffing/sniffer_telnet.py eth0
bash scripts/ensaio.sh T11-telnet_password_sniffing-defended-1 -- \
    docker exec tp4-cliente bash /ataques/telnet_sniffing/login_telnet.sh
bash scripts/ver-eventos.sh T11-telnet_password_sniffing-defended-1
```

**Verificar.** No ensaio defendido, `ver-eventos.sh` mostra `ACAO` com
`telnet_password_sniffing` / `drop` (detector `politica`) e o sniffer não
reconstrói nenhuma password. No HTTP, a baseline continua a 200.

---

## 5. Reverse shell (`reverse_shell`)

**Resultado esperado.** O servidor é levado a abrir uma ligação de retorno para o
atacante (`/dev/tcp/10.44.10.20/9090`). Gatilho: SYN de saída `servidores →
clientes`. Ação: `drop` (detetor `reverse_shell` ou omissão). Sucesso: o ouvinte
do atacante nunca recebe a shell.

O `dial_back.sh` corre **no servidor** e representa um servidor já comprometido —
torna o ensaio reproduzível sem depender de acertar seq/ack. A cadeia completa
com hijack da sessão Telnet está em
[`hijack_reverse_shell.py`](../ataques/reverse_shell/hijack_reverse_shell.py)
(primeira etapa; pode disparar `tcp_session_hijacking` da Pessoa 3).

**Baseline legítima.** HTTP cliente→servidor e o seu retorno passam:

```bash
docker exec tp4-cliente curl -fsS -m 3 http://10.44.30.10/
```

**Sem mitigação (`reverse_shell_vulneravel`).** Canal aberto, detetor só observa.

```bash
TP4_PERFIL=reverse_shell_vulneravel docker-compose up -d --no-deps --force-recreate firewall
# atacante: pôr o ouvinte
docker exec -d tp4-atacante bash /ataques/reverse_shell/listener.sh 9090
# servidor: abrir a reverse shell
bash scripts/ensaio.sh T30-reverse_shell-unmitigated-1 -- \
    docker exec tp4-servidor bash /ataques/reverse_shell/dial_back.sh
docker exec tp4-atacante sh -c 'cat /ataques/reverse_shell/saida/sessao-*.log'  # shell recebida
bash scripts/ver-eventos.sh T30-reverse_shell-unmitigated-1                      # DETECAO reverse_shell, allow
```

**Defendida (`reverse_shell_defendida`, mesmas condições, detetor em `enforce`).**

```bash
TP4_PERFIL=reverse_shell_defendida docker-compose up -d --no-deps --force-recreate firewall
docker exec -d tp4-atacante bash /ataques/reverse_shell/listener.sh 9090
bash scripts/ensaio.sh T31-reverse_shell-defended-1 -- \
    docker exec tp4-servidor bash /ataques/reverse_shell/dial_back.sh
bash scripts/ver-eventos.sh T31-reverse_shell-defended-1   # DETECAO + ACAO reverse_shell / drop
```

**Verificar.** No ensaio defendido o `dial_back.sh` imprime «ligacao falhou/
contida», o ouvinte não recebe sessão, e `ver-eventos.sh` mostra `DETECAO` e
`ACAO` com `reverse_shell` / `drop`. A comparação A/B (`vulneravel` vs
`defendida`) muda **só** o modo do detetor. No perfil `defendida` base o canal já
é contido pela omissão `drop`, também rotulado `reverse_shell`.

---

## 6. Sniff-and-spoof (`sniff_and_spoof`)

**Resultado esperado.** O atacante escuta pedidos ICMP e forja respostas. A
firewall deve recusar respostas ICMP forjadas que tentem **atravessar** a
fronteira, mantendo o ping legítimo.

**Baseline legítima.** Ping cliente→servidor funciona:

```bash
bash scripts/ensaio.sh T40-sniff_and_spoof-baseline-1 -- \
    docker exec tp4-cliente bash /ataques/sniff_and_spoof/ping_legitimo.sh 10.44.30.10 10
```

**Sem mitigação — spoof intra-LAN (atravessa fora da firewall).** O atacante
responde a impersonar o servidor, na mesma LAN do cliente; a firewall não vê.

```bash
docker exec -d tp4-atacante python3 /ataques/sniff_and_spoof/sniff_and_spoof.py --modo lan --iface eth0
docker exec tp4-cliente bash /ataques/sniff_and_spoof/ping_legitimo.sh 10.44.30.10 5
docker exec tp4-atacante sh -c 'cat /ataques/sniff_and_spoof/saida/spoof-*.log'
```

O cliente recebe respostas forjadas (ver duplicados/respostas extra). **Sem
eventos na firewall**: é tráfego que a contorna (ver [Limitações](#limitações)).

**Defendida — spoof que cruza a firewall.** O atacante injeta respostas ICMP
forjadas destinadas ao servidor; a firewall descarta-as.

```bash
TP4_PERFIL=defendida docker-compose up -d --no-deps --force-recreate firewall
bash scripts/ensaio.sh T41-sniff_and_spoof-defended-1 -- \
    docker exec tp4-atacante python3 /ataques/sniff_and_spoof/sniff_and_spoof.py \
        --modo firewall --servidor 10.44.30.10 --origem 10.44.10.10 --n 10
bash scripts/ver-eventos.sh T41-sniff_and_spoof-defended-1   # ACAO sniff_and_spoof / drop
# o ping legítimo continua a passar durante o ataque:
docker exec tp4-cliente bash /ataques/sniff_and_spoof/ping_legitimo.sh 10.44.30.10 5
```

**Verificar.** `ver-eventos.sh` mostra `ACAO` com `sniff_and_spoof` / `drop` para
as respostas forjadas, enquanto o ping legítimo mantém 0% de perda.

---

## Limitações

- **Sniffing é passivo.** A firewall não vê o observador; a defesa é preventiva
  (bloquear Telnet) e a prova é a indisponibilidade do serviço no percurso, não a
  deteção do sniffer. Mitigação completa = serviço autenticado e cifrado (SSH).
- **Spoofing intra-LAN contorna um firewall L3.** Uma resposta forjada entre dois
  hosts da mesma LAN (ex. atacante→cliente) nunca é encaminhada, logo a firewall
  não a inspeciona. Mitigação pertence à camada 2 (ARP estático, port security,
  segmentos separados), fora do âmbito deste firewall. A firewall cobre a
  **fronteira**: recusa respostas forjadas que tentem entrar na zona protegida.
- **Atribuição por IP.** Uma origem válida para a sub-rede pode continuar a ser
  falsificada dentro dela; o detetor de reverse shell assume que o servidor
  protegido nunca inicia ligações de saída legítimas para os clientes.

## Testes

Os detetores e os rótulos de ataque têm testes em memória (sem Docker):

```bash
python3 -B -m unittest discover -s tests -v
```

Ver [`tests/test_detetores_ataques.py`](../tests/test_detetores_ataques.py) e
[`tests/test_politica.py`](../tests/test_politica.py).
