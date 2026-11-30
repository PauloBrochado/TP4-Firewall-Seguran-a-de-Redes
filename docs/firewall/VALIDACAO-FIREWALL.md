# Validação da firewall do TP4

A validação tem duas partes. Os testes no Windows exercitam a lógica e os caminhos de erro com relógio controlado e operações simuladas. Os ensaios na VM SEED verificam o percurso com Docker, iptables e NFQUEUE reais. Os resultados da VM abaixo foram observados em **30/11/2026**.

## 1. Testes no Windows

Na raiz do repositório, com Python e Scapy instalados, executar:

```powershell
python -B -m unittest discover -s tests -v
```

No Git Bash, também na raiz, executar:

```bash
bash tests/test_infra.sh
```

| Prova | Resultado observado e interpretação |
|---|---|
| Política por serviço | **14 testes passaram.** Exercitam HTTP e o retorno associado, confirmação do estado só após `accept()`, eco ICMP, exceção Telnet com prazo, precedência entre regras e detetores, validação de configuração e limites de estado. [Testes de política](../../tests/test_politica.py) |
| Telemetria e vereditos | **17 testes passaram.** As ações pendentes são publicadas mesmo em silêncio, os ensaios mantêm IDs e contagens próprios e os alertas tardios conservam o ID de abertura. Foram verificados um único veredito por pacote, a suspensão das permissões quando a escrita falha e a retoma após gravar o evento de recuperação. [Testes de telemetria](../../tests/test_telemetria.py) |
| Infraestrutura simulada | O guião passou. A instalação falhada da regra ou a presença de bypass impede o arranque do Python. Foram exercitados a falta de leitor, uma bridge ausente, reversão após falha parcial, reaplicação sem duplicados e remoção das duas regras. As mensagens de erro no início da saída são esperadas. [Testes de infraestrutura](../../tests/test_infra.sh) |

O caso inicial que motivou a correção da agregação enviava 23 pedidos ICMP em memória. Em `enforce`, o resultado verificado foi de 20 permissões, três limitações, um alerta e três pacotes representados no agregado. Em `detect_only`, os 23 pedidos foram permitidos e o alerta foi registado. Estes ensaios usam pacotes em memória e comandos simulados. A prova de encaminhamento está na secção seguinte.

## 2. Ensaios na VM SEED

| Referência | Valor |
|---|---|
| Ambiente | SEED Ubuntu 20.04, x86_64, kernel `5.4.0-54-generic`, Docker `19.03.8`, docker-compose `1.27.4`, iptables `1.8.4 (legacy)` |
| Cópia transferida | `TP4.zip`, SHA-256 `b72fea65afb92c212db3a3b736c849102f2d5b6639ee6f9a5bc51cd04c1fdb9e` do ZIP no Windows. A cópia usada na VM foi extraída sem metadados Git. |
| Imagem da firewall | `sha256:523beebcc4787ba7b5d19f1c1f311c1a4d22498348debda2d6ddb82e9bf9dc18` |
| Perfis | `defendida` como referência. `ensaio_telnet` usado apenas na prova TCP/23. |

### 2.1 Arranque, isolamento base e percurso

Na raiz do projeto, arrancar conforme o README. A recolha mostra as rotas, as capacidades efetivas, a regra e os contadores da fila antes e depois do pedido HTTP. [Instruções de arranque](../../README.md#arranque-na-vm-seed)

```bash
set -o pipefail
bash scripts/verificar-vm.sh 2>&1 | tee logs/infraestrutura-vm.txt
```

**Observado.** Os quatro contentores arrancaram. Ambas as redes tinham `internal=true`. A ida usou `10.44.10.254` e o retorno `10.44.30.254`. Dentro da firewall, `FORWARD` tinha política `DROP`, primeira regra para a NFQUEUE 0 e leitor presente. O cliente recebeu `TP4 servidor OK` com HTTP 200 em **4,676 ms**. O contador da regra avançou de 0 para 10 pacotes e 811 bytes, com zero descartes reportados pela fila. A firewall atingiu `Up (healthy)`. Isto confirma que o pedido legítimo passou pela firewall naquele momento.

As máscaras efetivas do PID 1 foram `0x3000` no cliente, `0xa80435fb` no atacante, `0x3002` na firewall e `0xa80415fb` no servidor. O cliente tem `NET_ADMIN` e `NET_RAW`. A firewall tem essas duas e `DAC_OVERRIDE`. A diferença entre o atacante e o servidor é o bit `NET_RAW`. [Topologia e privilégios](../../docker-compose.yml)

### 2.2 Reaplicação e reversão das regras da VM

```bash
sudo bash setup-host.sh apply &&
sudo bash setup-host.sh apply &&
sudo bash setup-host.sh status
```

Para verificar a remoção e repor as regras ao terminar o teste:

```bash
sudo -v && (
  set -e
  trap 'sudo bash setup-host.sh apply' EXIT
  sudo bash setup-host.sh remove
) && docker exec tp4-cliente curl -fsS -m 3 http://10.44.30.10/
```

**Observado.** A reaplicação manteve exatamente uma regra etiquetada por bridge e preservou os seus contadores. A remoção deixou `RETURN`. A reposição voltou a instalar uma regra por bridge e o HTTP respondeu. A prova cobre as regras na topologia base. O isolamento com a monitorização ligada depende da instalação dos componentes finais.

### 2.3 Política em funcionamento

```bash
docker exec tp4-cliente ping -c 3 -W 1 10.44.30.10
docker exec tp4-cliente timeout 3 bash -ec 'exec 3<>/dev/tcp/10.44.30.10/23'
echo "Código da tentativa TCP/23: $?"
grep 'telnet_password_sniffing' logs/eventos.jsonl | tail -n 2
```

**Observado em `defendida`.** O HTTP passou. O ping teve 3 respostas em 3 e latência média de **4,034 ms**. TCP/23 terminou com código 124. O JSONL registou `enforcement`, `detector=politica` e `decision=drop`, com um descarte nas estatísticas.

**Observado em `ensaio_telnet`.** A mesma tentativa TCP/23 estabeleceu ligação, sem enviar credenciais. Para repetir, selecionar esse perfil conforme o README, confirmar que a fila tem leitor e executar a mesma tentativa. Depois repor `defendida`. As duas provas mostram que o acesso à porta é controlado pelo perfil. O rótulo `telnet_password_sniffing` no evento identifica a finalidade preventiva da regra. [Perfis](../../README.md#perfis-da-firewall) · [Contrato](../contrato-eventos.md)

### 2.4 Dois ensaios consecutivos

Usar o procedimento de substituição atómica de `logs/trial_atual` do README. Para o primeiro ID, fazer um pedido HTTP. Repor `sem-ensaio` e aguardar o fecho. Para o segundo ID, fazer um ping com `-c 1` e aguardar o respetivo fecho após repor `sem-ensaio`. [Procedimento e comandos](../../README.md#associar-os-eventos-a-um-ensaio)

| Ensaio | Tráfego e resultado | Evento de fecho |
|---|---|---|
| `T91-benign-baseline-1` | HTTP devolveu `TP4 servidor OK` | 21:18:05,993 UTC · `allow: 10` · `final: true` |
| `T92-benign-baseline-2` | Um ping transmitido e uma resposta, 2,26 ms | 21:18:07,292 UTC · `allow: 2` · `final: true` |

Ambos tinham `by_attack` vazio. Foi verificada a associação das janelas a cada ensaio no produtor. A interpretação pelo coletor e o resultado do ensaio no dashboard são provas de integração.

### 2.5 Interrupção do leitor, relançamento e reinícios

Na VM isolada, medir HTTP antes, imediatamente após a interrupção e depois do relançamento:

```bash
docker exec tp4-cliente curl -fsS -m 2 http://10.44.30.10/
docker exec tp4-firewall pkill -TERM -f '^python3 -u /app/firewall.py$' &&
  docker exec tp4-cliente curl -fsS -m 1 http://10.44.30.10/
sleep 6
docker exec tp4-cliente curl -fsS -m 3 http://10.44.30.10/
docker logs --timestamps tp4-firewall 2>&1 |
  grep -E '\[start\.sh\]|Firewall a escutar a NFQUEUE' | tail -n 8
```

**Observado.** O pedido inicial passou, o pedido durante a falha atingiu o timeout ao fim de 1002 ms e o HTTP voltou após o relançamento. Os logs marcaram **5,60 s** entre a saída do Python e o novo leitor. Numa medição separada, 18 sondas sucessivas com timeout de 0,8 s e pausa de 0,4 s mostraram quatro timeouts consecutivos. O primeiro HTTP 200 foi observado **5,630 s** após a marca de envio de `SIGTERM`. O segundo valor depende da cadência de amostragem.

Depois de `docker-compose restart firewall`, repetir `bash scripts/verificar-vm.sh`. Após reiniciar a VM, voltar a arrancar o Compose, aplicar `sudo bash setup-host.sh apply` e repetir o guião. As provas devolveram HTTP 200 em **5,078 ms** e **6,308 ms**, respetivamente. Nos dois casos havia leitor ativo na NFQUEUE.

### 2.6 Falha de escrita do JSONL

O teste foi feito em `sem-ensaio` e com o laboratório livre de outros ensaios. Guardou-se o ficheiro original, substituiu-se temporariamente o caminho de destino por uma ligação a um diretório e tentou-se o mesmo pedido HTTP. O bloco seguinte permite repetir a prova sem truncar o log:

```bash
sudo -v && (
  set -e
  log=logs/eventos.jsonl
  [ -f "$log" ] && [ ! -L "$log" ] || exit 1
  reserva=$(mktemp -d logs/.teste-jsonl.XXXXXX)
  restaurar() {
    if [ -f "$reserva/original" ]; then
      sudo mv -Tf "$reserva/original" "$log"
    fi
    rmdir "$reserva"
  }
  trap restaurar EXIT
  sudo ln "$log" "$reserva/original"
  ln -s . "$reserva/bloqueio"
  mv -Tf "$reserva/bloqueio" "$log"
  sleep 6
  if docker exec tp4-cliente curl -fsS -m 2 http://10.44.30.10/; then
    echo "Inesperado: o HTTP respondeu durante a falha"
    exit 1
  fi
  restaurar
  trap - EXIT
  sleep 2
  docker exec tp4-cliente curl -fsS -m 3 http://10.44.30.10/
  docker logs --since 30s tp4-firewall 2>&1 |
    grep -Ei 'Telemetria indisponivel|Lacuna de telemetria'
)
```

**Observado.** O escritor reportou `IsADirectoryError` às 21:20:47,420 UTC. O cliente atingiu o timeout em 2002 ms. Após a reposição do ficheiro, o HTTP voltou e o JSONL recebeu o evento de recuperação às 21:20:54,196 UTC. Os **6,776 s** medem o intervalo entre a deteção da falha de escrita e a recuperação registada. A prova valida a suspensão e retoma do produtor. A classificação pelo coletor requer um teste com ID ativo.

### 2.7 Referência de carga HTTP ligeira

Recolher `/proc/net/netfilter/nfnetlink_queue` e o tamanho de `logs/eventos.jsonl` antes e depois. Durante a carga, recolher uma amostra com `docker stats --no-stream tp4-firewall` noutro terminal.

```bash
docker exec tp4-cliente bash -c '
  for i in {1..30}; do
    curl -sS -m 2 -o /dev/null -w "HTTP=%{http_code} tempo=%{time_total}s\n" http://10.44.30.10/
    sleep 0.2
  done
'
```

**Observado.** 30 de 30 pedidos receberam HTTP 200. A latência foi **2,910 ms em média**, **2,685 ms de mediana** e **2,081 a 5,908 ms** de mínimo e máximo. A sequência da NFQUEUE avançou de 100 para 400 e ambos os contadores de descarte ficaram em zero. A amostra de recursos mostrou **1,15% de CPU** e **25,87 MiB de memória**. O JSONL cresceu **344 bytes** no intervalo, incluindo as janelas periódicas. Esta referência cobre pedidos sequenciais com pausas. A capacidade máxima exigiria carga crescente e medições repetidas.

## 3. Validação pendente na integração

- Confirmar que a configuração de monitorização mantém a separação das zonas.
- Provocar uma lacuna de escrita durante um ensaio ativo e verificar a classificação como inconclusivo no coletor e no dashboard da Pessoa 5.
- Integrar os detetores das Pessoas 2, 3 e 4 e guardar por cenário a prova de decisão, continuidade do serviço e associação ao ensaio.
- Reproduzir o arranque, o bloqueio e a recuperação numa cópia limpa usada por outro membro da equipa.

O diário da Pessoa 1 tem a cronologia, as escolhas técnicas e os valores recolhidos com mais detalhe. [Diário de decisões](../Daniel/PLANO-PESSOAL-INFRAESTRUTURA-FIREWALL.md) · [Checklist](../Daniel/CHECKLIST-INFRAESTRUTURA-FIREWALL.md)
