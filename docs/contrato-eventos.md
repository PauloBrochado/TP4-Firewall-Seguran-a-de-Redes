# TP4 — Contrato de eventos

**Versão:** 1.1 (proposta de revisão) · **Data:** 26/11/2026
**Responsáveis:** Pessoa 1 (firewall, escreve os eventos da firewall) e Pessoa 5 (monitorização, lê os eventos e escreve os eventos de ensaio)
**Estado:** revisão autorizada pela Pessoa 1 (Infraestrutura + Firewall), para validação conjunta com a Pessoa 5 (Monitorização).

Este documento define o formato de **todos os eventos** do projeto. A firewall, o script de ensaios e o Grafana dependem dele.
As Pessoas 1 e 5 acordam e versionam as alterações antes da adoção. Esta versão mantém os oito tipos e os nomes dos cenários da v1.0. Clarifica a atribuição de pacotes a cada ensaio, altera a chave de agregação e propõe um marcador de fecho em `traffic_stats`. O executor pode anotar uma interrupção em `trial_end.notes`. Guardar a versão do contrato com a configuração de cada execução para interpretar também os registos antigos. A secção 9 indica o que falta verificar no protótipo.

---

## 1. Quem escreve o quê

| Quem escreve | Sobre o quê | Tipos de evento |
|---|---|---|
| **Firewall** (Pessoa 1, com os detetores das pessoas 2, 3 e 4) | Pacotes: o que viu e o que fez | `detection`, `detection_clear`, `enforcement`, `traffic_stats`, `error` |
| **Script de ensaios** (Pessoa 5) | Experiências: início, fim e resultado | `trial_start`, `trial_end`, `trial_outcome` |

A Pessoa 5 obtém o estado dos serviços através das sondas previstas no Prometheus + blackbox_exporter. Uma sonda que falha, uma sonda sem dados e uma janela com zero pacotes têm significados distintos no dashboard.

---

## 2. Formato geral

- **Ficheiro:** `logs/eventos.jsonl`
- **Formato:** JSON Lines, ou seja, **um objeto JSON por linha**
- **Codificação:** UTF-8
- Usar os nomes e valores exatos das tabelas, incluindo `politica`, `sem-ensaio` e `pacotes_agregados`. Os detetores podem definir chaves próprias em `counters`. Os textos livres podem ser em português.
- Ambos os produtores acrescentam linhas completas ao mesmo ficheiro. Cada linha deve continuar a ser JSON válido durante escrita concorrente. O coletor pode receber um agregado depois de outros eventos mais recentes. Ordenar pela hora da observação e correlacionar por `trial_id`. Em caso de empate ao milissegundo, a diferença de tempo tem a resolução de 1 ms.

### Campos comuns a todos os eventos

| Campo | Tipo | Exemplo | Regra |
|---|---|---|---|
| `time` | texto | `2026-11-19T10:24:13.402+00:00` | UTC ISO 8601, com milissegundos. Hora da observação ou transição. Num agregado de ações, hora da primeira ação representada. Em `traffic_stats`, fim da janela. |
| `trial_id` | texto | `T07-syn_flooding-defended-3` | Identifica a experiência à qual a observação pertence, mesmo que seja escrita mais tarde. Usar `sem-ensaio` fora de uma experiência. Ver §7. |
| `type` | texto | `detection` | Um dos tipos da secção 4 |

---

## 3. Nomes oficiais dos ataques (campo `attack`)

| `attack` | Nome nas aulas | Origem | Responsável |
|---|---|---|---|
| `icmp_spoofing` | Spoofing ICMP Packets | TP1, tasks 1.2 e 2.2 | Pessoa 2 |
| `sniff_and_spoof` | Sniffing and-then Spoofing | TP1, tasks 1.4 e 2.3 | Pessoa 4 |
| `telnet_password_sniffing` | Sniffing passwords (Telnet) | TP1, task 2.1C | Pessoa 4 |
| `syn_flooding` | SYN Flooding Attack | TP2, task 1 | Pessoa 2 |
| `tcp_rst` | TCP RST Attacks on telnet Connections | TP2, task 2 | Pessoa 3 |
| `tcp_session_hijacking` | TCP Session Hijacking | TP2, task 3 | Pessoa 3 |
| `reverse_shell` | Creating Reverse Shell using TCP Session Hijacking | TP2, task 4 | Pessoa 4 |
| `benign` | (ensaios só com tráfego legítimo) | — | Pessoa 5 |
| `exemplo_icmp_rajada` | (detetor de exemplo do protótipo, a remover) | — | — |

**Casos especiais**
- **Reverse shell.** O ensaio completo usa `attack=reverse_shell`. Quando observada, a primeira etapa pode produzir `detection` com `attack=tcp_session_hijacking`. A contenção da ligação de retorno pode produzir `enforcement` com `attack=reverse_shell`. Relacionar apenas as etapas observadas pelo mesmo `trial_id`. Uma primeira ação eficaz pode impedir a segunda etapa.
- **Sniffing de passwords.** A escuta passiva não produz um pacote que permita à firewall identificar o observador. Uma ação preventiva sobre Telnet usa `attack=telnet_password_sniffing` e `detector=politica`. Este rótulo identifica a finalidade da regra. A prova de prevenção é o resultado da tentativa de acesso no percurso protegido.
- **Decisões da política** sem ataque associado: `attack` é `null` e `detector` é `politica`.

---

## 4. Tipos de evento

Os exemplos JSON são ilustrativos. Os valores de ensaio e de disponibilidade servem para testar a leitura dos campos.

### 4.1 `detection` — um detetor disparou

Escrito **uma vez por alerta** (no primeiro pacote), não em todos os pacotes.

| Campo | Tipo | Descrição |
|---|---|---|
| `attack` | texto | Nome oficial do ataque (secção 3) |
| `detector` | texto | Nome do detetor |
| `severity` | texto | `low`, `medium` ou `high` |
| `mode` | texto | `enforce` ou `detect_only` |
| `traffic` | objeto | Ver secção 5 |
| `reason` | texto | Porque disparou, em linguagem clara |
| `proposed_action` | texto | `allow`, `limit`, `reject`, `drop` ou `block` |
| `counters` | objeto | Valores que justificam a deteção (livres por detetor) |

```json
{"time": "2026-11-19T10:24:13.402+00:00", "trial_id": "T01-exemplo_icmp_rajada-defended-1", "type": "detection", "attack": "exemplo_icmp_rajada", "detector": "exemplo_icmp_rajada", "severity": "low", "mode": "enforce", "traffic": {"src": "10.44.10.10", "dst": "10.44.30.10", "proto": "icmp", "in_if": "eth0", "out_if": "eth1", "direction": "clientes->servidores"}, "reason": "21 ICMP echo request de 10.44.10.10 em 5 s (limite 20)", "proposed_action": "limit", "counters": {"echo_requests_na_janela": 21, "limite": 20, "janela_s": 5}}
```

### 4.2 `detection_clear` — o alerta terminou

| Campo | Tipo | Descrição |
|---|---|---|
| `attack` | texto | Nome oficial do ataque |
| `detector` | texto | Nome do detetor |
| `target` | texto | Alvo cujo alerta terminou (normalmente um IP) |
| `reason` | texto | Porque terminou |

```json
{"time": "2026-11-19T10:24:19.936+00:00", "trial_id": "T01-exemplo_icmp_rajada-defended-1", "type": "detection_clear", "attack": "exemplo_icmp_rajada", "detector": "exemplo_icmp_rajada", "target": "10.44.10.10", "reason": "indicador voltou abaixo do limite"}
```

### 4.3 `enforcement` — a firewall aplicou uma ação

Cada registo de ação agrega as decisões da mesma janela de 1 s com o mesmo `trial_id`, `detector`, `attack`, `decision` e os mesmos campos de `traffic`. Há no máximo um registo por chave e janela. Assim, dois destinos ou duas ações da mesma origem podem produzir linhas distintas no mesmo segundo. `reason` e os contadores do detetor descrevem a primeira decisão representada. `pacotes_agregados` conta todos os pacotes representados, uma única vez.

Fechar a janela mesmo em silêncio e descarregar o saldo ao terminar um ensaio. O `time` da primeira decisão permite medir o atraso de reação mesmo quando a linha só é escrita no fecho. `unblock` é emitido individualmente quando expira o bloqueio e mantém o identificador do ensaio que o criou. As permissões entram em `traffic_stats.counters.by_decision.allow`.

| Campo | Tipo | Descrição |
|---|---|---|
| `attack` | texto ou `null` | Nome do cenário quando a ação lhe é atribuível. Usar `null` para política geral. |
| `detector` | texto | Detetor que causou a decisão, ou `politica` |
| `traffic` | objeto | Ver secção 5 (no `unblock` tem só `src`) |
| `decision` | texto | `limit`, `reject`, `drop`, `block` ou `unblock` |
| `reason` | texto | Porque foi tomada a decisão |
| `counters` | objeto | Valores do detetor + **`pacotes_agregados`** (obrigatório, exceto no `unblock`) |

```json
{"time": "2026-11-19T10:24:13.402+00:00", "trial_id": "T01-exemplo_icmp_rajada-defended-1", "type": "enforcement", "attack": "exemplo_icmp_rajada", "detector": "exemplo_icmp_rajada", "traffic": {"src": "10.44.10.10", "dst": "10.44.30.10", "proto": "icmp", "in_if": "eth0", "out_if": "eth1", "direction": "clientes->servidores"}, "decision": "limit", "reason": "21 ICMP echo request de 10.44.10.10 em 5 s (limite 20)", "counters": {"echo_requests_na_janela": 21, "limite": 20, "janela_s": 5, "pacotes_agregados": 3}}
```

Usar `reject` quando houver rejeição explícita na rede. Na revisão `d319ede`, essa ação ainda resulta num descarte silencioso. Até haver rejeição observável, a política deve usar `drop` para esse comportamento.

### 4.4 `traffic_stats` — volume de tráfego

A firewall publica janelas consecutivas de 5 s, incluindo as vazias, com contagens do motor nos dois sentidos. A mudança de ensaio fecha a janela em curso na fronteira, mesmo que tenha durado menos de 5 s. A ausência de uma janela esperada significa falta de dados. O gráfico de volume soma os pacotes em `by_decision`. Somar também os eventos de ação duplicaria o mesmo tráfego.

| Campo | Tipo | Descrição |
|---|---|---|
| `window_s` | número | Duração efetivamente coberta em segundos. Uma janela parcial pode ter duração fracionária. |
| `final` | booleano opcional | `true` identifica a última janela de um ensaio. Omitido nas janelas periódicas. Emitir um fecho vazio de duração zero se toda a duração já tiver sido contabilizada. Excluir essa linha dos cálculos de taxa. |
| `counters.by_decision` | objeto | Inteiros por decisão sobre pacotes: `allow`, `limit`, `reject`, `drop`, `block`. Omitir chaves com zero é permitido. |
| `counters.by_attack` | objeto | Pacotes sujeitos a uma ação diferente de `allow`, atribuídos ao cenário da decisão final. Usar a chave `politica` para política geral (`attack=null` no evento de ação). |

```json
{"time": "2026-11-19T10:24:16.716+00:00", "trial_id": "T01-exemplo_icmp_rajada-defended-1", "type": "traffic_stats", "window_s": 5, "counters": {"by_decision": {"allow": 40, "limit": 3}, "by_attack": {"exemplo_icmp_rajada": 3}}}
```

Em cada janela, a soma de `by_attack` deve igualar a soma das decisões `limit`, `reject`, `drop` e `block`. A expiração de um bloqueio não representa um pacote. Estes totais cobrem decisões registadas pelo motor. Perdas no kernel e erros internos devem ser analisados separadamente.

Exemplo de fecho parcial após o último pacote. A janela cobre os 0,8 s seguintes à última estatística periódica.

```json
{"time":"2026-11-19T10:24:17.516+00:00","trial_id":"T01-exemplo_icmp_rajada-defended-1","type":"traffic_stats","window_s":0.8,"final":true,"counters":{"by_decision":{},"by_attack":{}}}
```

### 4.5 `error` — erro interno da firewall

| Campo | Tipo | Descrição |
|---|---|---|
| `reason` | texto | Descrição da falha. Num erro ao tratar um pacote, a política de falha prevê o descarte. O evento identifica o erro e não conta como uma deteção. |

```json
{"time":"2026-11-19T10:25:08.000+00:00","trial_id":"sem-ensaio","type":"error","reason":"falha ao interpretar os dados de um pacote"}
```

### 4.6 `trial_start` — início de um ensaio

| Campo | Tipo | Descrição |
|---|---|---|
| `attack` | texto | Nome oficial do ataque, ou `benign` |
| `scenario` | texto | `baseline`, `unmitigated` ou `defended` |
| `repetition` | número | Número da repetição (1, 2, 3...) |
| `params` | objeto | Condições para comparar as execuções, como serviço, alvo, duração, perfil e carga prevista. Na baseline, descrever o tráfego legítimo. |
| `expected.detector` | texto ou `null` | Nome do detetor esperado. Usar `null` na baseline e no controlo preventivo de Telnet. Para um cenário composto, indicar o primeiro detetor esperado e descrever as etapas aplicáveis em `params`. |
| `expected.action` | texto | Decisão esperada para o tráfego avaliado: `allow`, `limit`, `reject`, `drop` ou `block`. No modo exclusivamente de observação, pode ser `allow` mesmo que o detetor proponha uma ação. |
| `expected.success_metric` | texto | Regra para decidir o resultado, definida **antes** do ensaio |

```json
{"time": "2026-12-01T10:00:00.000+00:00", "trial_id": "T07-syn_flooding-defended-3", "type": "trial_start", "attack": "syn_flooding", "scenario": "defended", "repetition": 3, "params": {"target": "10.44.30.10:80", "duration_s": 60}, "expected": {"detector": "syn_flooding", "action": "limit", "success_metric": "Pelo menos 95% de respostas HTTP 200 com o conteúdo esperado durante o ensaio, tendo a comparação sem mitigação ficado abaixo de 95% em condições equivalentes"}}
```

### 4.7 `trial_end` — fim de um ensaio

| Campo | Tipo | Descrição |
|---|---|---|
| `attack` | texto | Nome oficial do ataque, ou `benign` |
| `duration_s` | número | Duração real da janela de observação iniciada em `trial_start`, em segundos. |
| `notes` | texto opcional | Motivo de interrupção ou de falta de evidência, quando conhecido no fecho. |

```json
{"time": "2026-12-01T10:01:00.000+00:00", "trial_id": "T07-syn_flooding-defended-3", "type": "trial_end", "attack": "syn_flooding", "duration_s": 60}
```

### 4.8 `trial_outcome` — resultado de um ensaio

| Campo | Tipo | Descrição |
|---|---|---|
| `attack` | texto | Nome oficial do ataque, ou `benign` |
| `scenario` | texto | `baseline`, `unmitigated` ou `defended` |
| `outcome` | texto | `stopped`, `reduced`, `detected_only`, `not_detected` ou `benign` |
| `success_metric` | texto | A mesma regra do `trial_start` |
| `measured` | objeto | Valores medidos (ver abaixo) |
| `notes` | texto | Observações (pode ficar vazio) |

Campos habituais em `measured`:

| Campo | Descrição |
|---|---|
| `http_success_pct` | Percentagem de pedidos legítimos que satisfazem o critério HTTP definido em `expected.success_metric`. Registar tentativas e sucessos quando usados no cálculo. Com zero tentativas, o valor é `null`. |
| `http_latency_avg_ms` | Latência média desses pedidos |
| `detection_delay_s` | Tempo de `trial_start` até ao primeiro alerta relevante durante a janela do mesmo ensaio. No cenário composto, admitir o rótulo da etapa prevista no §3. Usar `null` quando ausente ou inaplicável. |
| `enforcement_delay_s` | Tempo de `trial_start` até à primeira ação relevante durante a janela do mesmo ensaio, conforme §4.3. Excluir `unblock`. Usar `null` quando ausente ou inaplicável. |
| + métricas do ataque | Ex. `sessao_telnet_caiu: false`, `comando_injetado_executou: false` |

```json
{"time": "2026-12-01T10:01:05.000+00:00", "trial_id": "T07-syn_flooding-defended-3", "type": "trial_outcome", "attack": "syn_flooding", "scenario": "defended", "outcome": "stopped", "success_metric": "Pelo menos 95% de respostas HTTP 200 com o conteúdo esperado durante o ensaio, tendo a comparação sem mitigação ficado abaixo de 95% em condições equivalentes", "measured": {"http_attempts": 250, "http_successes": 248, "http_success_pct": 99.2, "http_latency_avg_ms": 4.1, "detection_delay_s": 1.8, "enforcement_delay_s": 1.8}, "notes": "Comparação ilustrativa T06-syn_flooding-unmitigated-3: 160 de 250 pedidos (64%). Mesma sonda, serviço, duração e carga; apenas a defesa específica mudou."}
```

**O `outcome` nunca é decidido só porque houve um alerta.** É a comparação entre `measured` e `success_metric`:

| Outcome | Significado (secção 5.2 do enunciado) |
|---|---|
| `stopped` | O ataque não atingiu o objetivo, e a evidência mostra que foi graças à firewall |
| `reduced` | A defesa limitou o ataque de forma mensurável, mas não o impediu completamente |
| `detected_only` | Houve um alerta válido, mas a resposta não reduziu o ataque |
| `not_detected` | O ataque ocorreu sem alerta válido nem evidência de contenção eficaz. Registar se era esperada uma deteção. |
| `benign` | Ensaio só com tráfego legítimo (`baseline`) |

Resultado esperado por cenário:

| Cenário | Outcome esperado | Se não for... |
|---|---|---|
| `baseline` | `benign`, sem nenhum `detection` | Uma deteção aqui é um **falso positivo** |
| `unmitigated` | `detected_only` se houve alerta válido e o objetivo foi atingido sem redução mensurável | Contar falso negativo apenas se a ocorrência foi confirmada e havia um detetor do qual se esperava alerta. O caso passivo deve ser identificado na análise. |
| `defended` | `stopped` ou `reduced` | Explicar porquê no relatório |

---

A Pessoa 5 atribui `stopped` ou `reduced` quando a medição do serviço ou do objetivo e uma condição de comparação sustentam o efeito da defesa. Um controlo preventivo de Telnet pode receber `stopped` sem `detection` se a evidência demonstrar que impediu a exposição. Na baseline, manter `benign` e contabilizar à parte os alertas falsos. Se faltar evidência para classificar uma execução, conservar os registos, identificar a lacuna no registo de ensaios e repetir com novo ID. O painel apresenta um ensaio sem `trial_outcome` como pendente ou inconclusivo e exclui-o das taxas de eficácia até haver evidência.

## 5. O objeto

| Campo | Tipo | Exemplo | Obrigatório |
|---|---|---|---|
| `src` | texto | `10.44.10.10` | Sim |
| `dst` | texto | `10.44.30.10` | Sim (exceto no `unblock`) |
| `proto` | texto | `tcp`, `udp`, `icmp` (ou o número) | Sim (exceto no `unblock`) |
| `sport` / `dport` | número | `52344` / `80` | Quando o cabeçalho TCP ou UDP está disponível |
| `flags` | texto | `S`, `SA`, `R`, `PA` | Quando o cabeçalho TCP está disponível |
| `in_if` / `out_if` | texto | `eth0` / `eth1` | Quando disponível |
| `direction` | texto | `clientes->servidores` ou `servidores->clientes` | Incluir quando ambas as zonas forem conhecidas. Omitir campos de interface ou direção desconhecidos. O leitor de registos antigos trata `?` e direções com `?` como indisponíveis. |

---

## 6. Listas de valores permitidos (resumo)

| Campo | Valores |
|---|---|
| `type` | `detection`, `detection_clear`, `enforcement`, `traffic_stats`, `error`, `trial_start`, `trial_end`, `trial_outcome` |
| `attack` | Secção 3 (ou `null` na política) |
| `enforcement.decision` | `limit`, `reject`, `drop`, `block`, `unblock` |
| `proposed_action` | `allow`, `limit`, `reject`, `drop`, `block` |
| `severity` | `low`, `medium`, `high` |
| `mode` | `enforce`, `detect_only` |
| `scenario` | `baseline`, `unmitigated`, `defended` |
| `outcome` | `stopped`, `reduced`, `detected_only`, `not_detected`, `benign` |
| `traffic.direction` | `clientes->servidores`, `servidores->clientes` |

---

## 7. Formato do `trial_id`

```
T07-syn_flooding-defended-3
│   │            │        └── repetição
│   │            └── cenário (baseline / unmitigated / defended)
│   └── ataque (nome oficial)
└── número sequencial do ensaio (T01, T02, ...)
```

O ficheiro `logs/trial_atual` na VM é visível como `/logs/trial_atual` na firewall. Há um ensaio ativo de cada vez. Os leitores aceitam identificadores históricos como texto opaco. Para novos ensaios, o executor usa o formato acima e escreve `attack`, `scenario` e `repetition` nos campos próprios de `trial_start`.

1. A Pessoa 5 prepara a configuração e as sondas, regista `trial_start` no início da janela de medição, publica o ID por substituição atómica na mesma pasta e só depois inicia o tráfego do ensaio. Os eventos `trial_*` recebem o ID explícito do executor.
2. A firewall associa o ID ao pacote quando o observa. Um alerta e um bloqueio guardam o ID de abertura para o respetivo `detection_clear` e `unblock`. Os pacotes contam para o ensaio em que foram decididos. Um bloqueio residual que afetaria a experiência seguinte deve expirar ou ser removido na preparação.
3. No fim da medição, a Pessoa 5 emite `trial_end` e repõe `sem-ensaio` atomicamente, inclusive após interrupção. A firewall verifica transições também em repouso. Ao observar a mudança, escreve primeiro os agregados de ação pendentes e depois a última janela com `final=true`, usando o ID anterior.
4. Antes de classificar a execução ou iniciar a seguinte, o executor aguarda o fecho do ID que terminou. Se não chegar dentro do tempo de espera acordado, assinala a lacuna e verifica o produtor. O marcador confirma a contabilização dos pacotes observados. A avaliação do efeito no serviço continua dependente das sondas. Nos registos da v1.0, a ausência do marcador é esperada.

---

## 8. Correspondência com o enunciado

| Enunciado | Onde está |
|---|---|
| 6.2 Time | `time` |
| 6.2 Attack | `attack` |
| 6.2 Traffic | `traffic` |
| 6.2 Decision | `decision` / `proposed_action` |
| 6.2 Reason | `reason` + `detector` |
| 6.2 Counters | `counters` |
| 6.2 Outcome | `trial_outcome.outcome` |
| 6.1 Allowed vs blocked | `traffic_stats` |
| 6.1 Detections labeled by attack | `detection` |
| 6.1 Enforcement separate from detections | `enforcement` (tipo diferente) |
| 6.1 Outcome per trial | `trial_outcome` |
| 5.1 passo 1 (resultado esperado antes) | `trial_start.expected` |
| 5.1 passo 5 (início, deteção, ação, fim) | `trial_start`, `detection`, `enforcement`, `trial_end` |
| 5.1 passo 7 (repetir) | `repetition` |

---

## 9. Adoção e verificação entre firewall e monitorização

**Falha de escrita, para validar com a Pessoa 5.** O produtor usa o tipo `error` existente para assinalar a recuperação. O campo `reason` regista o início e fim observados da indisponibilidade e a última escrita bem-sucedida. Um ensaio com dados interrompidos fica sem `final: true` e segue o tratamento de lacuna do §7. As contagens publicadas antes e depois podem ser consultadas como evidência parcial. [Prova do produtor na SEED](firewall/VALIDACAO-FIREWALL.md#26-falha-de-escrita-do-jsonl)

**Limites de estado, para validar com a Pessoa 5.** Se o limite de agregados for atingido, mantém-se a contagem em `traffic_stats`. Um `error` assinala a primeira omissão de novas chaves naquela janela, e a confirmação `final: true` fica ausente nesse ensaio. O motivo de `detection_clear` distingue fim da condição identificada pelo detetor de fecho por capacidade ou prazo do acompanhamento. [Decisões da política](Daniel/PLANO-PESSOAL-INFRAESTRUTURA-FIREWALL.md#8-diário-de-implementação-da-política-por-serviço)

Na revisão `d319ede`, o motor produz alertas, decisões e estatísticas periódicas. Na verificação em memória do exemplo ICMP, três pacotes limitados apareceram em `traffic_stats`, mas só um ficou representado em `enforcement` após silêncio. A mudança de A para B também permitiu publicar sob B uma janela com pacotes de ambos. A v1.1 especifica como corrigir estes dois desvios. [Motor](../firewall/motor.py) · [Produtor de eventos](../firewall/eventos.py) · [Verificação documentada](ESTRATEGIA-TP4.md)

| Caso de aceitação | Evidência que a Pessoa 1 produz e a Pessoa 5 deve conseguir ler |
|---|---|
| 20 permissões, três limitações e depois silêncio | Uma deteção do exemplo, três pacotes representados em ações e três limites nas estatísticas. A primeira hora de ação continua a corresponder ao primeiro limite. |
| Mesma origem, dois destinos ou duas decisões num segundo | Atribuições distintas e total conservado para cada uma. Uma chave de política geral aparece como `politica` em `by_attack`. |
| Um pacote em A, outro em B e tempo em repouso | Uma unidade em cada ensaio, uma última janela identificável por ensaio e contagens vazias nas janelas periódicas sem tráfego. Um fecho tardio de alerta conserva o ID de abertura. |
| Ação preventiva ou cenário composto | Telnet admite atraso de deteção nulo. O ensaio composto reúne as etapas efetivamente observadas e mantém separadas ações e resultados. |
| Dois produtores e uma falha de recolha | Todas as linhas completas são JSON válido. O painel distingue uma série ausente de uma janela vazia e mantém visível a lacuna de evidência. |

**Acordo pendente.** A Pessoa 1 verifica estes casos no produtor e a Pessoa 5 verifica a leitura e a classificação. Registar aqui a data da adoção conjunta e a revisão testada quando ambas estiverem confirmadas.
