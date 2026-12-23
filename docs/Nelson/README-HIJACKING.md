# TP4 — Session Hijacking (fatia do Nelson)

## 1. O que é / objetivo
O atacante (em MITM por ARP spoofing) **injeta** um comando numa sessão Telnet,
fingindo ser o cliente, com `seq`/`ack` corretos. O servidor **executa** o
comando. O teu detetor apanha a **dessincronização** que a injeção provoca e põe
a ligação em quarentena.

## 2. Ficheiros
| Ficheiro | O que é |
|---|---|
| `firewall/detetores/tcp_session_hijacking.py` | o detetor |
| `ataques/session_hijack.py` | injeta `touch /tmp/HACKED` (prova de execução) |
| `ataques/arp_spoof.py` | ARP spoofing (o mesmo do RST) |

## 3. Como deteta (1 frase para a oral)
Cada `seq` só deve ter **um** conteúdo. Se a firewall vê **dois segmentos com o
mesmo `seq` mas conteúdo diferente**, houve injeção (uma retransmissão normal
repete o mesmo conteúdo).

> **Nuance importante:** o comando injetado tem `seq` válido, por isso **executa**
> antes de ser detetado (só a colisão seguinte o denuncia). A defesa contém o
> **resto** da sessão. No relatório: `reduced` / `detected_only`, não `stopped`.

---

## 4. Integrar (na tua branch)
**a)** copiar `tcp_session_hijacking.py` para `firewall/detetores/`

**b)** registar em `firewall/detetores/__init__.py`:
```python
from .tcp_session_hijacking import TcpSessionHijacking
# e dentro de DISPONIVEIS:
    TcpSessionHijacking.nome: TcpSessionHijacking,
```

**c)** configurar em `firewall/politica.json`, secção `detetores`:
```json
"tcp_session_hijacking": { "modo": "enforce", "expira_s": 120, "max_fluxos": 4096, "max_seqs_por_fluxo": 512 }
```

### O que muda com o `modo` (o importante)
| `modo` | O que acontece |
|---|---|
| `enforce` | deteta **e** descarta o tráfego da ligação (quarentena). O atacante perde o canal e o Telnet "congela". **Ataque com defesa.** |
| `detect_only` | deteta mas **deixa passar**. O comando executa e a sessão continua. **Ataque sem defesa.** |
| `off` | detetor desligado (baseline). |

> Depois de mudares o `politica.json`, **recria a firewall** (T1) para reler:
> `... --force-recreate firewall` + `sudo bash setup-host.sh apply`. No fim, volta a `enforce`.

### Perfis de observação vs defesa (trocar sem editar o ficheiro)
Em vez de editares o `modo` no `politica.json`, podes trocar de postura só com a
variável `TP4_PERFIL`:

| Perfil | `tcp_session_hijacking` (e `tcp_rst`) | Para quê |
|---|---|---|
| `ensaio_telnet` | `enforce` | **defesa** — quarentena da ligação |
| `ensaio_telnet_observacao` | `detect_only` | **observação** — só regista |

```bash
TP4_PERFIL=ensaio_telnet_observacao docker-compose up -d --no-deps --force-recreate firewall
sudo bash setup-host.sh apply
```

---

## 5. Os 4 terminais
| T1 — VM | T2 — Vítima | T3 — Atacante | T4 — Atacante |
|---|---|---|---|
| docker-compose, logs | Telnet | `arp_spoof.py` | `session_hijack.py` |

## 6. Passo a passo
```bash
# T1 (VM) — arrancar com Telnet permitido
TP4_PERFIL=ensaio_telnet docker-compose up -d --no-deps --force-recreate firewall
sudo bash setup-host.sh apply

# T2 (Vítima) — abrir Telnet (seed/dees), escreve "ls", deixa aberto
docker exec -it tp4-cliente telnet 10.44.30.10

# T3 (Atacante) — ARP spoofing (fecha sempre com Ctrl+C)
docker exec -it tp4-atacante python3 /ataques/arp_spoof.py --cliente 10.44.10.10 --gateway 10.44.10.254 --iface eth0

# T4 (Atacante) — injetar o comando
docker exec -it tp4-atacante python3 /ataques/session_hijack.py --iface eth0 --port 23

# T2 (Vítima) — escreve mais um comando -> gera a colisão que o detetor apanha
```

## 7. Verificar (T1)
```bash
# o comando executou?
docker exec tp4-servidor ls -l /tmp/HACKED

# os teus eventos:
docker exec -u 0 tp4-firewall sh -c "grep tcp_session_hijacking /logs/eventos.jsonl | tail"
```
- **enforce:** vês `detection` + muitos `enforcement` (`drop`) → quarentena. O Telnet congela.
- **detect_only:** vês só `detection` (sem `enforcement`) → o comando executa e a sessão segue.

## 8. Problemas comuns
| Sintoma | Solução |
|---|---|
| Telnet liga mas sem login | ARP preso: `docker-compose up -d --force-recreate cliente atacante`; Ctrl+C no `arp_spoof.py` |
| Tudo descartado pela `politica` | janela de 600 s expirou: recria a firewall e corre dentro dos 600 s |
| Deteção não dispara | faltou escrever na vítima (T2) **depois** de injetar |
| Scapy "Operation not permitted" | falta `NET_RAW` no atacante (compose do Paulo) |

## Limites de cobertura (honesto)

Confirmado nos nossos ensaios: o hijacking é **detetado e contido, não evitado**.

- O comando injetado tem `seq`/`ack` válidos, por isso **executa antes** da deteção
  (que é **pós-colisão**: só o segmento real seguinte, com o mesmo `seq` e conteúdo
  diferente, denuncia a injeção). Por isso o `/tmp/HACKED` **chega a ser criado**,
  mesmo em `enforce`.
- Em `enforce`, assim que deteta, a firewall põe a ligação comprometida em
  **quarentena** e descarta o resto do tráfego dessa ligação (ambos os sentidos) —
  contém o atacante, mas corta também a sessão legítima.
- Em `detect_only`, apenas **regista** a deteção; não corta nada.

## 9. Oral (3 pontos)
1. A **dessincronização** é a pegada do hijacking (mesmo `seq`, conteúdo diferente).
2. O `seq`/`ack` **não autenticam** o emissor → a injeção com `seq` válido passa.
3. Precisas da mesma LAN: o atacante tem de ver a sessão (MITM) para forjar `seq`/`ack`.
