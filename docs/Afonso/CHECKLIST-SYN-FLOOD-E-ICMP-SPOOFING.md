# Checklist de SYN Flood e ICMP Spoofing

**TP4 · Pessoa 2** · [Plano da equipa](../PLANO-TP4.md) · [Contrato de eventos](../contrato-eventos.md)

## 1. Defesa e testes em memória

- [x] **Implementar a defesa SYN Flood.** Contar handshakes pendentes por origem e serviço e limitar novas admissões em excesso. Os limiares iniciais são 8 por origem e 64 por serviço, com expiração do estado pendente ao fim de 10 s por omissão. [Detetor SYN Flood](../../firewall/detetores/syn_flooding.py) · [Configuração](../../firewall/politica.json)
- [x] **Implementar a deteção de ICMP Spoofing.** Identificar pacotes ICMP cuja origem IPv4 declarada é incompatível com a zona de entrada e atribuir o descarte ao detetor no perfil `defendida`. Uma origem falsificada dentro da própria sub-rede pode passar esta verificação. [Detetor ICMP Spoofing](../../firewall/detetores/icmp_spoofing.py)
- [x] **Testar os dois modos.** Em `defendida`, os detetores ficam em `enforce`. Em `p2_observacao`, produzem alertas e a limitação SYN fica desativada. A política base continua a descartar ICMP com origem incompatível. [Perfis](../../README.md#perfis-da-firewall) · [Testes da política](../../tests/test_politica.py)

## 2. Validação na VM SEED

- [x] **Correr a suite Python com Scapy.** Em 03/12/2026, na VM SEED, passaram os 34 testes, incluindo os testes dos detetores e da telemetria.
- [x] **Repetir os casos da Pessoa 2 em separado.** Em 03/12/2026, três execuções por cenário na SEED confirmaram dois testes SYN e um teste ICMP, sempre com `OK`. [Guião dos testes em memória](../../scripts/testar-p2-em-memoria.sh)
- [x] **Verificar o JSONL com a NFQUEUE simulada.** Após acrescentar os testes de telemetria, passaram três testes SYN e dois testes ICMP na SEED em 03/12/2026. A execução mais recente substituiu os ficheiros `p2-syn-memoria.txt` e `p2-icmp-memoria.txt` na pasta `logs/` da VM. [Testes da telemetria](../../tests/test_telemetria.py)
- [x] **Demonstrar tráfego legítimo no perfil defendido.** A firewall estava `healthy`, com leitor na NFQUEUE 0. O pedido recebeu HTTP 200 em 7,781 ms e fez avançar a regra de 0 para 10 pacotes, com zero descartes na fila. O ping teve 3 respostas em 3 pedidos, com RTT médio de 1,805 ms.
- [x] **Guardar a saída da validação.** O terminal da VM escreveu a evidência em `~/TP4-Pessoa2/logs/validacao-p2.txt`. [Guião de validação](../../scripts/validar-p2.sh)

### Repetir cada cenário em memória

Com o contentor `tp4-firewall` criado, na raiz do projeto da VM, corre:

```bash
set -o pipefail
bash scripts/testar-p2-em-memoria.sh syn 2>&1 | tee logs/p2-syn-memoria.txt
bash scripts/testar-p2-em-memoria.sh icmp 2>&1 | tee logs/p2-icmp-memoria.txt
```

O guião usa o Scapy da imagem da firewall num contentor sem rede. A suite atual inclui testes que confirmam o alerta, o veredito, a atribuição do descarte e o fecho no JSONL com a NFQUEUE simulada. [Guião dos testes em memória](../../scripts/testar-p2-em-memoria.sh) · [Testes da telemetria](../../tests/test_telemetria.py)

## 3. Ensaios de rede e entrega

- [x] **Recolher a referência HTTP na SEED.** Em 03/12/2026 às 11:02 UTC, no perfil `defendida`, os 10 pedidos devolveram HTTP 200 com o conteúdo esperado. A latência média foi de 4,205 ms, com zero descartes por fila cheia e zero na entrega ao leitor. A saída ficou em `~/TP4-Pessoa2/logs/p2-http-baseline.txt`. [Sonda HTTP](../../scripts/medir-http-p2.py)
- [x] **Preparar a recolha por ensaio.** O guião associa a sonda e a configuração ao ID ativo. O verificador permite exportar os eventos do mesmo ID para anexar à evidência. A recolha foi testada com Docker simulado e a exportação com JSONL sintético. [Guião de recolha](../../scripts/recolher-evidencia-p2.sh) · [Verificador](../../scripts/validar-evidencia-p2.py)
- [x] **Confirmar na SEED a recolha por ID.** Em 03/12/2026 às 11:12 UTC, o perfil `defendida` devolveu HTTP 200 nos 10 pedidos do ensaio `P2-baseline-http-20261203T111219Z-19519`, com latência média de 6,728 ms e zero descartes na NFQUEUE. A configuração e a sonda ficaram em `~/TP4-Pessoa2/logs/evidencia-p2/P2-baseline-http-20261203T111219Z-19519/`.
- [x] **Validar SYN Flood sob carga na SEED.** Em 03/12/2026, foi usada a mesma sequência de ensaio nos dois perfis, com 20 segmentos TCP SYN enviados e uma sonda de 10 pedidos HTTP. A configuração e a sonda estão em `logs/evidencia-p2/<trial_id>/` na VM.
  - **`p2_observacao` · `P2-SYN-OBS-20261203T113401Z`.** HTTP 200 em 10 de 10 pedidos, latência média de 12,617 ms e zero descartes na NFQUEUE. O verificador confirmou um alerta em `detect_only`, zero ações `limit` e `final: true`.
  - **`defendida` · `P2-SYN-DEF-20261203T113730Z`.** HTTP 200 em 10 de 10 pedidos, latência média de 4,938 ms e zero descartes na NFQUEUE. O verificador confirmou um alerta em `enforce`, 12 registos de ação `limit` e `final: true`. Os eventos foram exportados para `logs/evidencia-p2/P2-SYN-DEF-20261203T113730Z/eventos.jsonl`.
  - **Evidência arquivada.** Os dois conjuntos incluem a configuração, a sonda e os eventos JSONL com `final: true`. A configuração arquivada é idêntica nos dois ensaios e as sondas identificam perfis e contentores distintos. Em `defendida`, a soma de `pacotes_agregados` nos registos `limit` confirma 12 segmentos SYN descartados pelo detetor. A política base descartou ainda 30 segmentos TCP RST em `p2_observacao` e 18 em `defendida`. Os contadores de perda da NFQUEUE ficaram a zero nos dois ensaios. [Arquivo de evidência SYN](../../scripts/evidencia-syn-p2.tar.gz)
  - **Avaliação do limiar.** O limite inicial de 8 handshakes pendentes por origem mostrou o comportamento esperado neste cenário, com todos os pedidos HTTP bem-sucedidos. A diferença de latência observada é descritiva. Uma execução por perfil é insuficiente para atribuir a diferença à defesa ou calibrar o limiar para outras cargas.
- [x] **Validar o descarte de ICMP no percurso real.** Em 03/12/2026, cada perfil recebeu três pedidos ICMP do atacante com origem declarada `10.44.30.11`. O guião confirmou zero pacotes dessa origem na captura do servidor. O ping legítimo recebeu três respostas em três pedidos nos dois perfis. A NFQUEUE observou nove pacotes em cada ensaio, com zero descartes por fila cheia ou falha na entrega ao leitor.
  - **`p2_observacao` · `P2-ICMP-p2_observacao-20261203T121607Z-4557`.** O JSONL arquivado contém um alerta em `detect_only`, dois registos `drop` atribuídos à política que somam três pacotes e `final: true`. O ping legítimo teve RTT médio de 2,154 ms.
  - **`defendida` · `P2-ICMP-defendida-20261203T121920Z-6571`.** O JSONL arquivado contém um alerta em `enforce`, dois registos `drop` atribuídos ao detetor `icmp_spoofing` que somam três pacotes e `final: true`. O ping legítimo teve RTT médio de 1,763 ms.
  - **Evidência arquivada.** Cada conjunto inclui emissão, sonda, captura, configuração e eventos do mesmo ID. A captura indica `0 packets captured` para a origem incompatível em ambos os perfis. A configuração arquivada tem o mesmo SHA-256 nos dois ensaios. O JSONL completo da VM contém uma linha inválida fora destes ensaios. O ficheiro `verificacao.txt` de `p2_observacao` está vazio após uma primeira tentativa interrompida pela linha inválida. A verificação foi repetida no terminal e deu `OK`. [Arquivo de evidência ICMP](../../scripts/evidencia-icmp-p2.tar.gz)
- [x] **Validar a proteção de origem por porta na SEED.** Em 23/12/2026, o ensaio `P2-SPOOF-INTRA-20261223T000846Z-26661` (nftables v0.9.3) cobriu o caso intra-sub-rede: o atacante `10.44.10.20` falsificou o IP do cliente `10.44.10.10`. Sem a regra, os três pedidos chegaram ao servidor; com a regra, zero chegaram e o contador de descarte marcou três. O ping legítimo manteve 3/3, com RTT médio de 2,658 ms. A evidência ficou em `logs/evidencia-p2/P2-SPOOF-INTRA-20261223T000846Z-26661/`. [Guião do ensaio](../../scripts/ensaiar-spoof-intra-p2.sh) · [Origem falsificada](../../scripts/spoof-intra-p2.py)
- [ ] **Integrar a evidência com a Pessoa 5.** Guardar perfil, configuração, dados da sonda, eventos JSONL e resultado de cada repetição com o respetivo `trial_id`.
- [ ] **Acrescentar os resultados ao relatório.** Incluir a evidência da validação legítima, as medições dos ensaios de rede e os limites de cobertura de cada detetor.

### Medir HTTP na SEED

Na raiz do projeto, com o laboratório a correr:

```bash
set -o pipefail
python3 scripts/medir-http-p2.py | tee logs/p2-http-baseline.txt
```

A sonda faz 10 pedidos legítimos em sequência e mostra o perfil ativo, os sucessos, a latência média e a diferença nos contadores da fila.

Para testar também a recolha por ID, com a firewall em `defendida` e sem outro ensaio em curso, corre `bash scripts/recolher-evidencia-p2.sh --baseline defendida`. O guião cria um ID para a medição de HTTP legítimo, guarda a evidência e repõe `sem-ensaio` ao terminar.

### Recolher medições durante um ensaio

Com o ID publicado pela Pessoa 5 em `logs/trial_atual`, executa o comando correspondente enquanto o ensaio estiver ativo. Substitui os IDs de exemplo pelos IDs reais.

```bash
bash scripts/recolher-evidencia-p2.sh T07-syn_flooding-defended-3 syn_flooding defendida
bash scripts/recolher-evidencia-p2.sh T08-icmp_spoofing-defended-1 icmp_spoofing defendida
```

O guião guarda a configuração e as medições em `logs/evidencia-p2/ID_DO_ENSAIO/`. Para a condição de observação, passa `p2_observacao` com um ID próprio. No SYN, compara as duas sondas HTTP sob a mesma carga. No ICMP, a sonda confirma o ping legítimo. Para saber quais os pacotes observados no servidor, junta uma captura passiva da interface do servidor com os mesmos tempos do ensaio. [Guião de recolha](../../scripts/recolher-evidencia-p2.sh)

Se a SEED tiver `tcpdump`, esta captura passiva pode ser feita noutro terminal enquanto decorre o ensaio ICMP. Ajusta o nome do ficheiro ao ID em uso.

```bash
pid_servidor=$(docker inspect --format '{{.State.Pid}}' tp4-servidor)
sudo timeout --signal=INT 20 nsenter --target "$pid_servidor" --net \
    tcpdump -p -nn -l -i eth0 -Q in 'icmp' 2>&1 | tee logs/T08-chegada-icmp.txt
```

### Verificar e exportar o JSONL de um ensaio

Depois do fecho do ensaio, executa o verificador na SEED com o `trial_id` que a Pessoa 5 publicou. Os IDs abaixo são exemplos.

```bash
python3 scripts/validar-evidencia-p2.py T07-syn_flooding-defended-3 syn_flooding defendida \
    --exportar logs/evidencia-p2/T07-syn_flooding-defended-3/eventos.jsonl
python3 scripts/validar-evidencia-p2.py T08-icmp_spoofing-defended-1 icmp_spoofing defendida \
    --exportar logs/evidencia-p2/T08-icmp_spoofing-defended-1/eventos.jsonl
```

Para a condição de observação, passa `p2_observacao` e o ID correspondente. O verificador consulta `logs/eventos.jsonl` por omissão e confirma os alertas, a ação esperada e o marcador `final: true`. Para avaliar o efeito no serviço, junta as medições independentes de HTTP e ping. [Verificador de evidência](../../scripts/validar-evidencia-p2.py)
