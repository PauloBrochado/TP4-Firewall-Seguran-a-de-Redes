# Ensaios — como testar o teu ataque

Guia para as pessoas 2, 3 e 4. Responsável: Pessoa 5 (monitorização).

O script `monitorizacao/ensaio.py` corre um ensaio completo e escreve o resultado, seguindo a secção 7 do `docs/contrato-eventos.md`.
Cada ataque tem uma **ficha** nesta pasta (`<ataque>.json`). Tu escreves a ficha do teu ataque **uma vez**, e depois cada ensaio é um comando.

---

## 1. Correr um ensaio

Na raiz do repositório:

```bash
python3 monitorizacao/ensaio.py <ataque> <cenario>              # um ensaio
python3 monitorizacao/ensaio.py <ataque> <cenario> --vezes 3    # três repetições seguidas
```

| Cenário | Para quê | O teu detetor deve estar em | Resultado esperado |
|---|---|---|---|
| `baseline` | Só tráfego legítimo (usar com `benign`) | (qualquer) | `benign` |
| `unmitigated` | O ataque **sem defesa** | `detect_only` | `detected_only` |
| `defended` | O ataque **com defesa** | `enforce` | `stopped` ou `reduced` |

O modo dos detetores é escolhido pelo **perfil** da firewall (`firewall/politica.json`, secção `perfis`). Para mudar de perfil, na raiz do repositório:

```bash
TP4_PERFIL=<perfil> docker-compose up -d --no-deps --force-recreate firewall
docker exec tp4-firewall bash /app/start.sh --check
```

Se a ficha tiver o campo `perfis`, o script confirma que a firewall está no perfil certo antes de começar e, se não estiver, diz o comando para mudar.

### Antes de cada sessão de ensaios

- [ ] O `logs/eventos.jsonl` pertence ao teu utilizador (criar com `touch logs/eventos.jsonl` **antes** de arrancar a firewall)
- [ ] Laboratório ligado (README da raiz): `TP4_PERFIL=<perfil> docker-compose up -d && sudo bash setup-host.sh apply`
- [ ] Monitorização ligada: `cd monitorizacao && docker-compose up -d`
- [ ] Perfil da firewall certo para o cenário

---

---

## Fichas já escritas (7 ataques + baseline)

| Ficha | Ataque | Responsável | Corre pelo `ensaio.py`? |
|---|---|---|---|
| `benign.json` | — (baseline) | P5 | Sim (`benign baseline`) |
| `exemplo_icmp_rajada.json` | rajada de pings (teste) | P5 | Sim |
| `syn_flooding.json` | SYN flood | P2 Afonso | Sim |
| `icmp_spoofing.json` | ICMP spoofing | P2 Afonso | Sim |
| `sniff_and_spoof.json` | sniff-and-spoof | P4 Paulo | Sim |
| `tcp_rst.json` | TCP RST | P3 Nelson | **Manual** (Telnet + ARP) |
| `tcp_session_hijacking.json` | session hijacking | P3 Nelson | **Manual** (Telnet + ARP) |
| `telnet_password_sniffing.json` | sniffing Telnet | P4 Paulo | **Manual** |
| `reverse_shell.json` | reverse shell | P4 Paulo | **Manual** (Telnet + ARP) |

**Manual** = o ataque precisa de uma sessão Telnet aberta e de ARP spoofing em terminais à parte, por isso não corre sozinho pelo `ensaio.py`. Segue o guia `docs/GUIA-TESTES-ATAQUES.md` e marca o `trial_id` à mão (ver README). O campo `_nota` de cada ficha diz o que é preciso.

**Depende da integração.** As fichas correm quando os detetores e os scripts de ataque de cada colega estiverem no mesmo ramo da firewall, com os scripts em `/ataques/` e os perfis no `politica.json`. Hoje (22 dez 2026) cada parte está no seu ramo.


## 2. O que o script faz

1. (opcional) Corre o comando `preparar` da ficha.
2. Confirma que não há outro ensaio em curso e que a firewall está no perfil certo.
3. Dá um nome ao ensaio (ex. `T07-syn_flooding-defended-3`), escreve `trial_start` com o resultado esperado e publica o nome em `logs/trial_atual`. A firewall passa a atribuir os pacotes a este ensaio.
4. Põe o **cliente legítimo** a pedir o site de segundo a segundo (antes, durante e depois). Conta como sucesso um HTTP 200 com `TP4 servidor OK`.
5. Espera `antes_s` segundos, lança o **teu comando** no container `tp4-atacante` durante `duracao_s` segundos, e espera `depois_s` segundos.
6. Escreve `trial_end`, repõe `sem-ensaio` e espera pela última janela da firewall (`final: true`). Sem ela, o ensaio fica **inconclusivo** e deve ser repetido.
7. Lê as notas da firewall deste ensaio e decide o resultado:

| A firewall detetou o teu ataque? | O ataque conseguiu o objetivo? | Resultado |
|---|---|---|
| Não | — | `not_detected` |
| Sim | Sim | `detected_only` |
| Sim | Não | `stopped` |

8. Escreve `trial_outcome` e mostra o resumo no terminal.
9. (opcional) Corre o comando `limpar` da ficha.

Se interromperes o ensaio (Ctrl+C), o script escreve `trial_end` com uma nota e repõe `sem-ensaio`. Esse ensaio fica sem resultado.

"Detetou" quer dizer: houve uma nota `detection` com **o nome do teu ataque** no campo `attack`. Usa os nomes oficiais do `docs/contrato-eventos.md`, secção 3.

---

## 3. A ficha

Copia `exemplo_icmp_rajada.json` para `<o_teu_ataque>.json` e muda os valores.

| Campo | Obrigatório | O que é |
|---|---|---|
| `ataque` | Sim | Nome oficial do ataque (igual ao que o teu detetor escreve em `attack`) |
| `responsavel` | Sim | O teu nome |
| `perfis` | Não | Perfil da firewall para cada cenário, ex. `{"unmitigated": "...", "defended": "..."}` |
| `descricao` | Não | Uma frase sobre o ataque |
| `comando` | Sim | O comando do ataque, corrido **dentro do `tp4-atacante`** |
| `verificar` | Não | Comando que responde "o ataque conseguiu?" (ver secção 4) |
| `metrica` | Se houver `verificar` | A regra do `verificar`, escrita em português (vai para o relatório e para o Grafana) |
| `acao_esperada` | Não | O que a firewall deve fazer: `limit`, `drop`, `block`... |
| `antes_s` / `duracao_s` / `depois_s` | Não | Tempos do ensaio (por omissão 10 / 30 / 10) |
| `limite_http` | Não | Só sem `verificar`: o ataque falhou se o site responder a pelo menos esta % (por omissão 95) |
| `preparar` / `limpar` | Não | Comandos corridos **na VM** antes e depois do ensaio |

**Os teus scripts de ataque** vão para a pasta `ataques/` do repositório, que dentro do atacante é a pasta `/ataques`. Exemplo: `"comando": "python3 /ataques/synflood.py"`.

**Mantém sempre a mesma ficha** para os cenários `unmitigated` e `defended`. O enunciado exige a mesma duração e intensidade nos dois.

---

## 4. Como escrever o `verificar`

É um comando corrido **na VM** no fim do ensaio. Se terminar **com sucesso** (código 0), o script considera que **o ataque conseguiu o objetivo**. O `{saida}` é substituído pelo ficheiro com tudo o que o teu ataque escreveu no ecrã (fica em `logs/ataques/<ensaio>.txt`).

Ideias por tipo de ataque (a confirmar por cada responsável):

| Ataque | Objetivo do ataque | Ideia de `verificar` |
|---|---|---|
| `syn_flooding` | Deitar o site abaixo | Não pôr `verificar`: o script usa o critério do site (`limite_http`) |
| `tcp_session_hijacking` | Correr um comando no servidor (precisa do Telnet aberto: perfil `ensaio_telnet`) | O comando injetado cria um ficheiro, ex. `touch /tmp/tp4_hijack_ok`. `"verificar": "docker exec tp4-servidor test -f /tmp/tp4_hijack_ok"` e `"preparar": "docker exec tp4-servidor rm -f /tmp/tp4_hijack_ok"` |
| `tcp_rst` | Cortar a sessão Telnet | Ver se a sessão aberta no `preparar` ainda existe no fim |
| `reverse_shell` | Abrir uma shell do servidor para o atacante | Procurar sinal da ligação na saída do `nc` à escuta, ex. `grep -q "Connection received" {saida}` |
| `icmp_spoofing` / `sniff_and_spoof` | Fazer chegar o pacote forjado | Procurar a resposta na saída do ataque com `grep` |
| `exemplo_icmp_rajada` | Passar todos os pings | `grep -q ' 0% packet loss' {saida}` |

Antes de confiares no `verificar`, testa-o à mão nos dois sentidos: deve dar sucesso quando o ataque resulta e falhar quando não resulta. Para ver o código de saída de um comando: `<comando>; echo $?` (0 = sucesso).

---

## 5. Ver os resultados

- **No terminal**, no fim de cada ensaio (e um resumo no fim das repetições)
- **No Grafana** (`http://localhost:3000`, no Firefox da VM): painel **Resultados dos ensaios**, e escolhe o ensaio na caixa **Ensaio** para ver só esse
- **Nos ficheiros**: `logs/eventos.jsonl` (as notas da firewall e as do script, juntas) e `logs/ataques/<ensaio>.txt` (o que o ataque escreveu)

Dúvidas: falar com a Pessoa 5.
