# TP4 — Deteção de TCP RST forjado (fatia do Nelson)

Guia completo da parte do **ataque TCP RST** e do seu detetor, já integrados na
firewall do grupo. Serve para reproduzires tudo do zero, saberes o que mexer
para obter cada resultado, e teres o material para o relatório e a oral.

---

## 1. Objetivo

Um atacante na mesma LAN forja um pacote **TCP RST** com a origem falsificada
(finge ser o cliente ou o servidor) para **derrubar** uma sessão Telnet
estabelecida. O objetivo da nossa parte é **detetar e descartar** esse RST
forjado, deixando a sessão legítima sobreviver.

**Indicador principal:** o `seq` do RST tem de bater **exatamente** com o próximo
`seq` esperado naquele sentido (espírito da RFC 5961). Um RST com `seq` fora
disso é forjado → `drop`. (O TTL é um sinal secundário, fraco nesta topologia.)

---

## 2. O que está feito

| Ficheiro | O que é | Onde vive |
|---|---|---|
| `firewall/detetores/tcp_rst.py` | O detetor (classe `TcpRst`) | dentro do repo da firewall |
| `ataques/arp_spoof.py` | ARP spoofing: põe o atacante em MITM | pasta `ataques/` (montada no atacante) |
| `ataques/rst_attack.py` | Fareja a sessão e forja o RST | pasta `ataques/` |

Estado: detetor **integrado e validado** na firewall real, nos modos `enforce`
(bloqueia) e `detect_only` (só regista). Baseline Telnet a passar.

---

## 3. Como funciona a deteção (para a oral)

O detetor mantém uma **tabela de ligações**: por cada sentido de cada ligação TCP
guarda o próximo `seq` esperado e o TTL normal. Vê 100% do tráfego porque a
firewall encaminha tudo.

- Segmento normal (dados/SYN/FIN) → atualiza o `seq` esperado desse sentido.
- Chega um **RST** → compara o `seq` do RST com o esperado:
  - **bate exatamente** → RST legítimo (fecho normal) → deixa passar;
  - **não bate** → RST forjado → `Deteccao(acao="drop", severidade="high")`.
- `limpar()` (≈1x/s) esquece ligações paradas (memória controlada) e fecha os
  alertas terminados.

**Porque é `drop` e nunca `block`:** a origem do RST está falsificada; bloquear o
IP de origem bloquearia o **cliente legítimo**. Por isso descartamos só aquele
pacote e **não** apagamos o estado da ligação — a sessão real continua.

---

## Os terminais que vais usar

Para não te perderes, usa **4 terminais** (abre 4 abas na VM):

| Terminal | Onde | Para quê |
|---|---|---|
| **T1 — VM** | shell normal da VM (na raiz do repo) | `docker-compose`, `setup-host.sh`, ver logs/eventos |
| **T2 — Vítima** | sessão Telnet do cliente | abrir e usar o Telnet |
| **T3 — Atacante (ARP)** | container atacante | correr o `arp_spoof.py` |
| **T4 — Atacante (RST)** | container atacante | correr o `rst_attack.py` |

> Tudo o que começa por `docker-compose`, `sudo bash setup-host.sh` ou `docker exec ...`
> corre na **T1** (shell da VM). O `telnet` abre a **T2**. As T3/T4 são comandos
> lançados a partir da VM mas que entram no atacante.

---

## 4. Setup inicial (fazer uma vez por arranque da VM) — **T1 (VM)**

```bash
cd ~/.../TP4-Firewall-Seguran-a-de-Redes
docker-compose build firewall
TP4_PERFIL=defendida docker-compose up -d
sudo bash setup-host.sh apply
```

> **Importante:** `sudo bash setup-host.sh apply` tem de correr a seguir a cada
> `up`/`--force-recreate` e a cada reboot da VM — as redes são `internal: true` e
> sem estas regras o tráfego entre as duas redes **não passa**.

---

## 5. Reproduzir o ataque e a deteção (passo a passo)

### 5.1 — **T1 (VM)** — arrancar a firewall com Telnet permitido
```bash
TP4_PERFIL=ensaio_telnet docker-compose up -d --no-deps --force-recreate firewall
sudo bash setup-host.sh apply
```
> O perfil `ensaio_telnet` só deixa o Telnet aberto nos **primeiros 600 s** do
> processo. Se demorares, repete este passo na T1 para reabrir a janela.

#### Perfis de observação vs defesa (trocar sem editar o ficheiro)

Existe um **par de perfis** que fixa o modo dos detetores, para trocares de postura
só com a variável `TP4_PERFIL`, sem mexer no `politica.json`:

| Perfil | `tcp_rst` / `tcp_session_hijacking` | Para quê |
|---|---|---|
| `ensaio_telnet` | `enforce` | **defesa** — deteta e descarta |
| `ensaio_telnet_observacao` | `detect_only` | **observação** — só regista, deixa passar |

```bash
# modo observação (só regista; a sessão cai):
TP4_PERFIL=ensaio_telnet_observacao docker-compose up -d --no-deps --force-recreate firewall
sudo bash setup-host.sh apply
```

### 5.2 — **T2 (Vítima)** — abrir a sessão Telnet legítima
```bash
docker exec -it tp4-cliente telnet 10.44.30.10        # login: seed / senha: dees
# escreve 2-3 comandos (ls, pwd) e DEIXA esta sessão aberta
```

### 5.3 — **T3 (Atacante)** — pôr o atacante em MITM (ARP spoofing)
```bash
docker exec -it tp4-atacante python3 /ataques/arp_spoof.py \
    --cliente 10.44.10.10 --gateway 10.44.10.254 --iface eth0
# deixa a correr. Fecha SEMPRE com Ctrl+C (ele repõe o ARP ao sair).
```

### 5.4 — lançar o RST
```bash
# (T2, Vítima) primeiro escreve mais um comando (ex.: ls) -> o seq avança
# (T4, Atacante) depois lança o ataque:
docker exec -it tp4-atacante python3 /ataques/rst_attack.py --iface eth0 --port 23
```

### 5.5 — **T1 (VM)** — ver os eventos do teu detetor
```bash
docker exec -u 0 tp4-firewall sh -c "grep tcp_rst /logs/eventos.jsonl | tail"
```

---

## 6. O que modificar para cada resultado

### 6.1 Modo do detetor — `firewall/politica.json`, secção `detetores`
```json
"tcp_rst": { "modo": "enforce", "ttl_tolerancia": 3, "expira_s": 120, "max_fluxos": 4096 }
```

| `modo` | Comportamento | Para que serve |
|---|---|---|
| `enforce` | deteta **e** descarta o RST | ataque **com defesa** (a sessão sobrevive) |
| `detect_only` | deteta mas **deixa passar** | ataque **sem defesa** (a sessão cai, mas fica provado que era detetável) |
| `off` | desligado (nem corre) | baseline puro / medir falsos positivos sem o detetor |

> Depois de mudar o `politica.json`, **recria a firewall** (na **T1**) para ela
> reler o ficheiro: `... --force-recreate firewall` + `setup-host.sh apply`. No
> fim dos testes, volta a `"enforce"`.

Outros parâmetros:
- `ttl_tolerancia` — variação de TTL tolerada antes de contar como sinal (secundário).
- `expira_s` — segundos sem tráfego até a ligação sair da tabela.
- `max_fluxos` — teto de ligações seguidas (limite de memória).

### 6.2 Direção do ataque — `rst_attack.py` (corre na **T4**)
```bash
# derruba mesmo a sessão (forja nos dois sentidos) — default
python3 /ataques/rst_attack.py --iface eth0 --port 23

# só o sentido cliente->servidor (o que atravessa a firewall) -> demo de defesa limpa
python3 /ataques/rst_attack.py --iface eth0 --port 23 --direcao para-servidor
```

### 6.3 Deteção garantida ("atacante ingénuo") — `--desfasar N`

Numa sessão parada, um RST com o `seq` exato (o default, `--desfasar 0`) é
indistinguível pelo `seq` — é a limitação de fundo (ver secção 9). Para obter uma
**captura de deteção fiável** para o relatório, simula um atacante menos cuidadoso
que erra o `seq`: `--desfasar N` (N>0) soma `N` ao `seq` forjado, que assim **não
bate** com o esperado e o detetor dispara de forma garantida.

```bash
# RST propositadamente desfasado -> o tcp_rst deteta (e, em enforce, descarta)
python3 /ataques/rst_attack.py --iface eth0 --port 23 --direcao para-servidor --desfasar 100
```

---

## 7. Como ler os eventos (`/logs/eventos.jsonl`)

| `type` | Quando aparece | O que te diz |
|---|---|---|
| `detection` | o detetor disparou | tem `reason`, `proposed_action`, `mode` e os `counters` (seq esperado vs. recebido) |
| `enforcement` | a ação foi aplicada | `"decision": "drop"` — **só aparece em `enforce`** |
| `detection_clear` | o alerta terminou | o teu `limpar()` fechou o acompanhamento |
| `traffic_stats` | a cada 5 s | contagem por decisão e por ataque (`by_attack: {"tcp_rst": 1}`) |

**A diferença chave entre os dois modos:**
- `enforce` → aparece `detection` **e** `enforcement` (drop). RST bloqueado.
- `detect_only` → aparece `detection` **sem** `enforcement`. RST passou, sessão caiu.

---

## 8. Problemas comuns e soluções

| Sintoma | Causa | Solução |
|---|---|---|
| Telnet liga mas não aparece login | ARP spoofing que ficou do ataque anterior | `docker-compose up -d --force-recreate cliente atacante`; fecha o `arp_spoof.py` com Ctrl+C |
| Tudo é descartado pela `politica` ("sem ligação autorizada") | a janela de 600 s do `ensaio_telnet` expirou | recria a firewall e corre o teste dentro dos 600 s |
| Tráfego não passa de todo (100% perda) | faltou `setup-host.sh apply` | corre `sudo bash setup-host.sh apply` |
| `tcpdump: Operation not permitted` | o container não tem capacidade de captura | não uses tcpdump na firewall; usa os contadores do iptables e o `eventos.jsonl` |
| Scapy "Operation not permitted" no atacante | falta `NET_RAW` | pedir ao Paulo para acrescentar `NET_RAW` ao `atacante` no compose |

---

## Limites de cobertura (honesto)

Confirmado nos nossos ensaios:

- **RST com `seq` exatamente igual ao esperado (atacante "perfeito"):** o detetor
  **não o distingue** de um fecho legítimo — o `seq` bate, logo não dispara — e a
  sessão **cai, mesmo em `enforce`**. O `seq`/`ack` não autenticam o emissor. Só
  apanhamos o atacante **"ingénuo"**, que erra o `seq` (ver `--desfasar N`, secção
  6.3): aí o `tcp_rst` deteta e, em `enforce`, descarta — e a sessão sobrevive.
- **Sentido servidor→cliente:** um RST injetado diretamente na LAN do cliente pode
  ser **off-path** consoante a topologia do MITM — não atravessa a firewall, e ela
  não o vê nem o pode descartar.

## 9. Pontos para a oral

1. **Porque é que um RST com `seq` na janela é aceite, e como a RFC 5961 ajuda** — o
   TCP aceita um RST com `seq` dentro da janela; a RFC 5961 aperta para exigir o
   `seq` exato, reduzindo a janela de ataque.
2. **O `seq`/`ack` não autenticam o emissor** — é a limitação de fundo. Um atacante
   que fareja o `seq` exato (sessão parada) consegue um RST que nem a firewall nem
   o servidor distinguem só pelo `seq`.
3. **Porque precisas da topologia de mesma LAN** — o atacante tem de ver a sessão
   para forjar o `seq`. Em redes comutadas isso exige ARP spoofing (MITM).
4. **Limitação arquitetural** — a firewall só defende o tráfego que a atravessa
   (cliente→servidor). Um RST forjado no sentido servidor→cliente, injetado
   diretamente na LAN do cliente, **não passa pela firewall** e ela não o vê.

---

## 10. A seguir
Session hijacking: mesmo molde, **mesma tabela de ligações**, mas a regra muda —
em vez do RST, deteta-se a **dessincronização** (o cliente real continua a enviar
`seq` fora da janela depois da injeção). Nome oficial do contrato:
`tcp_session_hijacking`.
