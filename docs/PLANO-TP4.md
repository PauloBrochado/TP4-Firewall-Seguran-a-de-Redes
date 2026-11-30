# TP4 — Estratégia do grupo e plano de infraestrutura e firewall

**26 de novembro de 2026 · Base analisada `d319ede` · Decisões propostas para implementação**

A base já dá ao grupo dois segmentos isolados, um ponto de inspeção em Python e um formato comum para a telemetria. A prioridade da Pessoa 1 é tornar três coisas demonstráveis na VM SEED: que o tráfego protegido passa pela firewall, que a política decide o que realmente passa e que os eventos descrevem o que aconteceu no ensaio certo. A Pessoa 5 pode preparar a monitorização com exemplos do contrato enquanto a Pessoa 1 verifica estas garantias.

## 1. Do enunciado à entrega

| Exigência | O que existe em `d319ede` | O que fecha o requisito |
| --- | --- | --- |
| §§1–3 · Lógica própria de firewall e cobertura dos cenários das aulas | Motor Python extensível e um detetor de exemplo de rajadas ICMP | Integrar e validar a cobertura das aulas. O exemplo serve para testar a infraestrutura e fica desativado na configuração final. |
| §§3, 4.3–4.4 · Política e modelo de ameaça | Omissão `allow`, identificação de duas zonas e mecanismos de mitigação no núcleo | Documentar ativos, confiança e limitações. Implementar regras explícitas de serviço e retorno, precedência, estados e exceções justificadas. |
| §§4.1–4.3, 9 · Topologia, ponto de inspeção e isolamento | Quatro containers, duas bridges internas, rota via firewall e NFQUEUE em `FORWARD` | Validar isolamento e percurso nos dois sentidos. Desenhar a topologia implantada, com endereços e interfaces observados, sondas, armazenamento, dashboard, gestão e fluxos fora da inspeção. |
| §§5–5.2 · Matriz e metodologia experimental | A documentação relata ensaios do protótipo. `ataques/` e `logs/` só têm marcadores no Git. | Fechar a matriz antes dos ensaios oficiais. Medir tráfego legítimo antes, durante e depois. Comparar cenários equivalentes, repetir e anexar evidência por `trial_id`. |
| §§6–6.2 · Vista histórica e disponibilidade | Produtor JSONL e proposta de contrato. A árvore Git ainda aguarda o executor de ensaios, a recolha e o dashboard. | Mostrar volumes, deteções, ações, resultados e disponibilidade dos serviços. Validar a ingestão e a correlação entre todos os produtores. |
| §§7–10 · Checkpoint, demonstração e submissão | README e documentação da base. | Fazer o checkpoint de cerca de 10 minutos em **10/12/2026, 14h–16h**. Entregar código e relatório em **10/01/2027, 23h59**, num único `NS-TP4-PL1x.zip` via Blackboard. Demonstrar em **14/01/2027**, com horário por definir. |

## 2. Como funciona a base

```mermaid
flowchart LR
    subgraph C["lan-clientes · 10.44.10.0/24 · br-tp4-cli"]
        Cliente["tp4-cliente · 10.44.10.10"]
        Atacante["tp4-atacante · 10.44.10.20"]
        CliIF["Interface da firewall · 10.44.10.254"]
        Cliente --- CliIF
        Atacante --- CliIF
    end
    subgraph S["lan-servidores · 10.44.30.0/24 · br-tp4-srv"]
        SrvIF["Interface da firewall · 10.44.30.254"]
        Servidor["tp4-servidor · 10.44.30.10 · HTTP 80 / Telnet 23"]
        SrvIF --- Servidor
    end
    CliIF <--> Fw["tp4-firewall · FORWARD → NFQUEUE 0 → Python → veredito"]
    Fw <--> SrvIF
    Fw --> Logs["VM SEED · logs/eventos.jsonl"]
```

As duas interfaces pertencem ao mesmo container. O Compose dá ao cliente e ao servidor uma rota via o endereço `.254` da respetiva rede. A firewall encaminha IPv4. O Python identifica a zona de cada interface Linux através do endereço e da sub-rede. O diagrama final deve apresentar a correspondência observada na VM. O Compose atual não publica portas para o exterior. [Topologia declarada](../docker-compose.yml) · [Descoberta de interfaces e zonas](../firewall/firewall.py)

Há duas decisões distintas no percurso. Na VM, o Docker controla o trânsito nas bridges. O `setup-host.sh` insere uma regra `ACCEPT` em `DOCKER-USER` para cada uma das duas bridges quando a entrada e a saída pertencem à mesma bridge. A regra corresponde a todo esse tráfego, pelo que o seu âmbito e a ordem efetiva das regras devem ser inspecionados. No container, a cadeia `FORWARD` encaminha pacotes para a NFQUEUE 0 e o kernel aplica o veredito devolvido pelo programa. [Script da VM](../setup-host.sh) · [Arranque da firewall](../firewall/start.sh) · [Docker com iptables](https://docs.docker.com/engine/network/firewall-iptables)

| Módulo | Responsabilidade atual |
| --- | --- |
| [`Dockerfile`](../firewall/Dockerfile) e [`start.sh`](../firewall/start.sh) | Construir a partir da imagem SEED com `NetfilterQueue==1.1.0`, preparar a fila e relançar o Python após cinco segundos se terminar. A imagem SEED usa uma tag e as dependências APT variam com os repositórios. Registar as versões efetivas na VM para reproduzir a demonstração. |
| [`firewall.py`](../firewall/firewall.py) | Ler a configuração no arranque, interpretar IPv4 com Scapy, construir o contexto e devolver `accept` ou `drop`. O processamento e a manutenção partilham o mesmo ciclo. |
| [`motor.py`](../firewall/motor.py) e [`politica.json`](../firewall/politica.json) | Verificar bloqueio temporário da origem, consultar detetores, escolher a ação mais severa entre propostas em `enforce` e usar a omissão quando não há proposta aplicável. Atualizar estatísticas e expirar estado. |
| [`base.py`](../firewall/detetores/base.py), [registo](../firewall/detetores/__init__.py) e [exemplo](../firewall/detetores/exemplo_icmp_rajada.py) | Dar a cada detetor acesso a `Contexto`. O detetor devolve uma `Deteccao` com motivo, contadores e ação proposta. `nova` marca o início do alerta e `limpar()` sinaliza o seu fim. Cada detetor gere o próprio estado. |
| [`eventos.py`](../firewall/eventos.py) | Acrescentar eventos em `/logs/eventos.jsonl`, replicá-los no log do container e ler o identificador do ensaio em `/logs/trial_atual`. |

**Âmbito.** Os ativos são a disponibilidade do HTTP, a confidencialidade das credenciais de laboratório e a integridade dos fluxos para o servidor. A firewall observa pacotes IPv4 que passam pela sua cadeia `FORWARD`. Tráfego dentro da mesma LAN, tráfego destinado à própria firewall e observação passiva estão fora desse ponto de inspeção. Numa bridge com aprendizagem de endereços MAC, partilhar uma LAN não garante visibilidade sobre todo o unicast. Cabe ao grupo demonstrar o percurso de cada cenário e acordar com o professor como avaliar os casos fora do caminho. O código atual não oferece garantias de inspeção IPv6, remontagem na aplicação, leitura de conteúdo cifrado ou atribuição fiável de identidade por IP. O contexto disponibiliza as zonas para aplicar regras de coerência. Uma origem válida para a sub-rede pode continuar a ser falsificada dentro dela, e tráfego distribuído exige medir a capacidade agregada. [Topologia e limitações históricas, §§3 e 10](EXPLICACAO-BASE.md) · [Ponto de entrada](../firewall/firewall.py)

## 3. O que a revisão confirmou

**Verificações locais.** Em Python, com relógio controlado, objetos simulados e ficheiros temporários, três descartes numa rajada curta produziram `by_decision.drop = 3`, mas os eventos de ação somaram apenas um pacote quando deixou de haver tráfego. A tabela de agregação esqueceu os restantes ao expirar. Uma instância sem tráfego produziu estatísticas vazias no instante de cinco segundos. O produtor escreveu duas linhas JSONL com os dois IDs sucessivos do ficheiro. O motor também permitiu um pacote perante omissão `drop` quando um detetor em `enforce` propôs `allow`. [Motor e agregação](../firewall/motor.py) · [Escrita de eventos](../firewall/eventos.py)

**Vereditos e erros.** Com a NFQUEUE simulada, `reject` produziu uma chamada a `drop()`. Ao simular erro no processamento seguido de falha na escrita de `error`, a exceção escapou antes de `drop()` ser chamado. A ordem também permite registar uma ação antes de pedir ao kernel que a aplique. Estas observações mostram o fluxo de execução em Python. O comportamento do kernel sob essas falhas requer teste na VM. [Callback e veredito](../firewall/firewall.py)

**Resultados históricos da VM.** A documentação da base relata ping e HTTP funcionais, ausência de tráfego durante a paragem do Python, recuperação e comparação dos modos `enforce` e `detect_only` com o exemplo ICMP. Esta revisão não executou Docker, iptables ou NFQUEUE na VM. O RTT histórico de aproximadamente 3 ms mede a ida e volta do ping. Para conhecer o custo de processamento e a capacidade sob carga, são precisas medições próprias. A evidência final precisa dos artefactos da revisão demonstrada. [Ensaios históricos, §§5.5 e 7](EXPLICACAO-BASE.md)

**Outros pontos que afetam a integração**

- `start.sh` tenta instalar a regra sem verificar o sucesso antes de iniciar o Python. A NFQUEUE está no fim de `FORWARD` e uma regra terminal anterior pode impedir que o pacote chegue à fila. Mudar apenas a política final de `FORWARD` também não demonstra que um veredito explícito anterior deixou de ter efeito. As provas mais fortes combinam contadores da regra, bloqueio deliberado do fluxo em teste e verificação do isolamento do host. [Arranque](../firewall/start.sh) · [Ensaios históricos, §§4.4 e 5.5](EXPLICACAO-BASE.md)
- `limit`, `drop` e `block` descartam o pacote atual. A seleção de quais pacotes excedem o limite cabe atualmente ao detetor. `block` acrescenta estado por IP de origem, que afeta outros fluxos dessa origem. Um `target` diferente da origem faz o motor descartar o pacote atual e bloquear a origem indicada nos pacotes futuros. Duração, âmbito, memória e atribuição precisam de validação antes de integrar detetores. [Ações e contexto](../firewall/detetores/base.py) · [Motor](../firewall/motor.py)
- Uma transferência de ensaio pode acontecer enquanto um alerta, bloqueio ou janela de estatísticas continua ativo. Como o escritor lê o ID atual ao emitir, um fecho pode ficar com outro ID e uma janela pode misturar tráfego de ambos. A chave de agregação também deixa juntar decisões diferentes com o mesmo detetor e origem. [Motor](../firewall/motor.py) · [Identificador no emissor](../firewall/eventos.py)
- O arranque depende do kernel e do Docker da VM, e os scripts têm de chegar a Linux com finais de linha adequados. O estado de container `Up` pode coexistir com o supervisor à espera de relançar o Python. Há `cap_add` sem `cap_drop`, pelo que o Compose herda as capacidades por omissão do Docker, incluindo normalmente `NET_RAW`. Confirmar as capacidades efetivas antes de alegar privilégio mínimo. [README](../README.md) · [Compose](../docker-compose.yml) · [Capacidades no Docker](https://docs.docker.com/engine/containers/run/#runtime-privilege-and-linux-capabilities)

## 4. O contrato de eventos e o que acordar com a Pessoa 5

Usar **`contrato-eventos.md`, v1.1 proposta**, como interface de integração já nesta fase. Tem donos para cada evento, vocabulário comum, exemplos válidos para preparar painéis e `trial_id` para juntar alerta, ação e resultado. A firewall produz `detection`, `detection_clear`, `enforcement`, `traffic_stats` e `error`. O executor da Pessoa 5 produz `trial_start`, `trial_end` e `trial_outcome`. A disponibilidade do serviço é uma série temporal da sonda. A Pessoa 1 autorizou a revisão. A tabela seguinte conserva as questões levantadas a partir da v1.0 para verificar a integração com a Pessoa 5. [Contrato em revisão](contrato-eventos.md)

| Decisão conjunta | Proposta de trabalho | Como verificar |
| --- | --- | --- |
| Campos e nomes | Preservar JSONL UTF-8, UTC com milissegundos, `trial_id`, os tipos e os nomes oficiais. Tratar `exemplo_icmp_rajada` como exemplo. Acordar representação de interfaces em falta e quando omitir `direction`. O código pode gerar `?->?`, fora dos valores documentados. Esclarecer a nulabilidade de `expected.detector` descrita no exemplo de baseline. | Validar exemplos de todos os tipos e os casos com campos opcionais nos dois produtores e no leitor. |
| Deteção e ação | Um alerta descreve a proposta. Um `enforcement` descreve a ação executada ou o fim de um bloqueio. Preservar a primeira ação para medir a reação. Definir como agregar a cauda e como representar decisões diferentes dentro do mesmo segundo sem perder o limite acordado por detetor e origem. Usar `traffic_stats.by_decision` para o volume e especificar o tratamento da categoria `politica` em `by_attack`. | Uma rajada curta seguida de silêncio conserva a contagem segundo a semântica acordada, incluindo na fronteira do ensaio. O painel não soma o mesmo pacote duas vezes. |
| Fronteiras do ensaio | Ter um ensaio ativo de cada vez. Atualizar `trial_atual` por substituição atómica na mesma pasta. Associar o ID ao pacote quando observado, à abertura de alertas e bloqueios e à respetiva agregação. Definir como fechar as janelas na transição e o que significa `window_s` nas parciais, preservando a emissão em repouso. Trocar ID só após o fecho acordado e repor `sem-ensaio` mesmo em caso de erro. | Testar duas execuções adjacentes, com eventos pendentes, janela a meio e intervalo sem tráfego. Verificar que `trial_end` e `trial_outcome` mantêm o ID explícito do próprio ensaio. |
| Escrita e recuperação | Definir como dois produtores preservam linhas completas no mesmo JSONL e como o leitor retoma a leitura após reinício. Acordar escrita, permissões e rotação, e validar com os dois produtores ativos. Usar amostras sintéticas sem conteúdo sensível para validar o leitor. | Contagem de linhas e validação JSON após escrita concorrente, reinício e rotação. Falha de ingestão aparece como lacuna ou falha, sem ser confundida com zero pacotes. |
| Classificação do resultado | Definir condições de sucesso antes do ensaio, manter métricas legítimas e registar tempos em UTC. A janela efetiva do cenário, o primeiro alerta e a primeira ação são instantes diferentes. `trial_start` deve ter uma semântica estável para calcular atrasos. Um alerta pode corresponder a várias ações e um resultado pode depender de controlos de base. Valores ausentes são `null` quando aplicável. | Comparar métricas e evidência de serviço com a regra de sucesso. Assinalar ensaio inconclusivo quando falha a condição de comparação e acordar como representá-lo, pois a enumeração proposta não tem esse valor. |

Dois casos merecem acordo explícito. Para Telnet, a ação preventiva prova que a política bloqueou a exposição do serviço naquele percurso. O rótulo `telnet_password_sniffing` num evento de política indica a finalidade da regra. A confirmação de cobertura do cenário passivo é com o professor. Para `reverse_shell`, o contrato prevê alerta `tcp_session_hijacking` e ação de contenção `reverse_shell` quando observados. A correlação tem de admitir os dois rótulos com o mesmo `trial_id`, inclusive quando a defesa anterior impede que a etapa seguinte chegue ao ponto de inspeção.

## 5. Estratégia do grupo

| Ordem | Pessoas | Saída verificável |
| --- | --- | --- |
| 1 · Fixar a base | Pessoa 1 | Levantamento da VM, evidência do percurso, baseline legítimo e plano de endereços. Disponibilizar aos colegas o ponto de entrada e exemplos de eventos. |
| 2 · Acordar contratos e cobertura | Pessoas 1 e 5 para eventos. Pessoas 2, 3 e 4 para indicadores. | Confirmar os sete cenários da proposta contra os materiais TP1/TP2 e o professor. Fechar nomes, indicadores, condições de sucesso e evidência mínima antes da implementação dos detetores. |
| 3 · Trabalhar em paralelo | Pessoa 1 no núcleo e política. Pessoas 2–4 nos detetores. Pessoa 5 na recolha, sondas, executor e dashboard. | Cada alteração identifica configuração, casos benignos e condição de limpeza. O dashboard valida primeiro exemplos JSONL e depois eventos reais. |
| 4 · Integrar por cenário | Pessoa 1 integra com a pessoa responsável e a Pessoa 5 | Validar alerta, ação, janela e tráfego legítimo. Manter os controlos de segurança de base nos dois perfis e registar qualquer controlo que impeça medir o efeito pretendido. |
| 5 · Repetir e preparar a entrega | Grupo | Relatório, diagrama que corresponde à implantação, instruções reproduzíveis, evidência referenciada, contribuições individuais e declaração de uso de IA com ferramenta, modelo quando identificado, aplicação e validação. |

Para cada cenário, fixar o serviço e a métrica, correr o `baseline` legítimo, observar a condição `unmitigated` com a defesa específica desligada e comparar com `defended`. `detect_only` mantém os alertas quando existe um detetor observável. Há um controlo de base que continua a decidir se o pacote pode passar. Usar o mesmo alvo, condições, duração e perfil de tráfego legítimo, guardar a revisão da configuração e repetir o suficiente para explicar a variabilidade. Para planear, usar três repetições por cenário comparável como ponto de partida. O enunciado pede repetição suficiente e deixa o número à equipa. Registar latência e disponibilidade legítimas antes, durante e depois, junto com falsos positivos, falsos negativos e o resultado medido. Um alerta isolado não demonstra redução do impacto.

### Matriz inicial de rastreabilidade

Os indicadores são hipóteses defensivas a validar pelos responsáveis. Cada linha precisa de associar evidência do ponto de inspeção e evidência do serviço ao `trial_id`. O exemplo ICMP da base não ocupa uma linha oficial.

| Cenário e responsável | Hipótese observável na firewall | Defesa candidata | Medida de sucesso e evidência a guardar |
| --- | --- | --- | --- |
| ICMP spoofing · `icmp_spoofing` · P2 | Incoerência entre origem, zona ou estado ICMP observável | Descartar tráfego que viola as regras de consistência | Explicar que classe de falsificação ficou coberta. Comparar respostas indevidas e taxa de sucesso do ICMP legítimo. |
| Sniffing and-then Spoofing · `sniff_and_spoof` · P4 | Respostas inconsistentes com o histórico observável. Depende de o fluxo passar pela firewall. | Descartar respostas anómalas quando a evidência for suficiente | Quantificar respostas indevidas aceites pelo cliente. Guardar evidência do percurso e confirmar que respostas legítimas continuam a passar. |
| Sniffing passwords (Telnet) · `telnet_password_sniffing` · P4 | Uso de Telnet num percurso não confiável. Observação passiva fora da visibilidade do motor. | Bloquear Telnet no perfil protegido e usar serviço autenticado e cifrado, se acordado | Confirmar indisponibilidade de Telnet no percurso não confiável, ação de política e continuidade do serviço alternativo quando implantado. |
| SYN Flooding Attack · `syn_flooding` · P2 | Pressão de novas ligações e desproporção de ligações incompletas | Limitar admissões anómalas, preservando ligações legítimas | Medir sucesso e latência HTTP e ligações incompletas. Guardar contadores do detetor e perdas na fila para distinguir saturação da resposta da firewall. |
| TCP RST Attacks on telnet Connections · `tcp_rst` · P3 | RST inconsistente com o estado TCP que a firewall observa | Descartar segmentos classificados como inconsistentes | Medir se a sessão legítima continua e se o fecho legítimo funciona. Guardar resultado no serviço e justificação da decisão. |
| TCP Session Hijacking · `tcp_session_hijacking` · P3 | Trânsito incompatível com o estado observado. Um segmento coerente tem limites de atribuição. | Descartar segmentos anómalos e avaliar proteção autenticada do canal | Medir se o estado do serviço sofreu uma alteração indevida. Correlacionar com o alerta, a ação e a continuidade do serviço legítimo. |
| Creating Reverse Shell using TCP Session Hijacking · `reverse_shell` · P4 com P3 | Nova ligação de saída fora da política observável, com eventual alerta do detetor de sessão para o mesmo ensaio | Conter novas ligações de saída não autorizadas | Medir se a ligação não autorizada foi estabelecida e se o tráfego legítimo de retorno continuou. Juntar evidência de política e, se existir, o alerta anterior. |

No checkpoint, mostrar a arquitetura, o percurso com tráfego legítimo, o estado da matriz e uma amostra de telemetria correlacionada se a integração estiver pronta. Na entrega, referenciar a configuração, revisão Git e evidência de cada cenário. Atualizar o README com as instruções da topologia implantada, monitorização e validação. Manter credenciais, payloads e dados pessoais fora das capturas, logs e repositório. A demonstração e as validações de rede decorrem na VM SEED isolada e autorizada.

| Marco de trabalho proposto | Resultado da Pessoa 1 |
| --- | --- |
| Até ao checkpoint de 10/12 | Baseline legítimo na SEED, prova de percurso e recuperação, política proposta e decisões do contrato levadas ao grupo. |
| Entre o checkpoint e a primeira semana de janeiro | Política aplicada, telemetria integrada e evidência em conjunto com os responsáveis dos detetores. |
| Antes de 10/01 | Reproduzir numa cópia limpa, fechar os artefactos e ensaiar a demonstração. |

## 6. Estratégia da Pessoa 1

### Fase A · Confirmar o percurso e os modos de falha

1. Registar arquitetura, kernel, Docker, Compose e imagem da VM. Validar o Compose e comparar as rotas, redes e interfaces em execução com o diagrama. Confirmar que o HTTP funciona a partir de `tp4-cliente`.
2. Inspecionar a cadeia `DOCKER-USER` na VM e `FORWARD` dentro da firewall de forma independente. Relacionar a subida dos contadores da NFQUEUE com pedidos legítimos e respostas. Verificar que o isolamento entre bridges continua presente e que a gestão e a monitorização não criam interligações alternativas.
3. Fazer o arranque falhar de forma verificável se não for possível instalar ou confirmar a regra da fila. Usar o estado da fila e uma sonda HTTP para mostrar prontidão. Na VM, validar o caso de consumidor parado, a recuperação, o reinício do container e o reinício da VM. Documentar os dois privilégios distintos, administração da VM para `setup-host.sh` e capacidades de rede do container para o encaminhamento e a fila.
4. Definir a remoção reversível das duas regras do laboratório, com identificação própria e pré-validação das duas bridges. Testar duas execuções consecutivas sem duplicação e a recuperação de uma instalação parcial. Registar as capacidades reais e manter só as necessárias para o modo demonstrado.

Comandos de observação e tráfego legítimo para executar na VM SEED. A preparação inicial está no [README](../README.md).

```bash
uname -m
uname -r
docker --version
docker-compose --version
docker-compose config
docker network inspect tp4-lan-clientes tp4-lan-servidores
docker exec tp4-cliente ip route
docker exec tp4-firewall ip -br -4 addr
docker exec tp4-servidor ip route
sudo iptables -S DOCKER-USER
docker exec tp4-firewall iptables -L FORWARD -v -n -x
docker exec tp4-cliente curl -f -sS --max-time 3 http://10.44.30.10/
docker exec tp4-firewall iptables -L FORWARD -v -n -x
docker exec tp4-firewall cat /proc/net/netfilter/nfnetlink_queue
```

O último comando depende do suporte no kernel e da fila ativa. Guardar os contadores da fila junto com os de Python para identificar descartes antes de o código ver o pacote. [Documentação upstream da fila](https://github.com/oremanj/python-netfilterqueue/blob/master/README.rst) · [Campos de `nfnetlink_queue` no manual Linux](https://www.kernel.org/pub/linux/docs/man-pages/book/man-pages-6.13.pdf)

### Fase B · Implementar a política e tornar os vereditos inequívocos

| Camada | Decisão proposta |
| --- | --- |
| Controlos permanentes | Validar configuração e coerência de zonas no arranque. Definir o tratamento de metadados em falta e o âmbito de IPv4. Rejeitar configurações inválidas e falhar de forma visível quando a regra de inspeção não pôde ser instalada. |
| Serviços e retorno | Permitir HTTP do segmento cliente para o servidor protegido e o retorno das ligações autorizadas. Permitir ICMP de diagnóstico no âmbito definido. Tratar Telnet como exceção de ensaio explícita, com limites de zona, destino e duração, e bloquear a exposição no perfil protegido. Autorizar novas ligações do servidor apenas por regras documentadas. |
| Conflitos | Dar precedência aos controlos permanentes e aos bloqueios ativos. Nos fluxos elegíveis, propostas de mitigação em `enforce` podem restringir o acesso, `detect_only` só alerta e uma proposta `allow` não abre um serviço negado. Definir um desempate estável entre propostas equivalentes para que o rótulo e os contadores sejam reproduzíveis. |
| Ações | Expor apenas ações com semântica testada. Usar `drop` para descarte silencioso e `limit` para descartar o excesso identificado pelo detetor. Definir âmbito, alvo, duração e expiração de `block`, incluindo o efeito sobre tráfego legítimo. Adiar `reject` até existir uma rejeição verificável e distinta do descarte. |
| Estado | Distinguir retornos de novas ligações sem depender apenas de portas de origem. Definir como manter estado limitado e como recuperar após reiniciar. Validar que tráfego negado não cria permissões de retorno. Documentar a inspeção de fragmentos e os tipos de tráfego para os quais faltam garantias. |

Começar com baseline na configuração atual e passar à omissão `drop` depois de definidas e verificadas as regras necessárias. A aceitação inclui HTTP, retorno, ICMP autorizado, portas e direções não autorizadas, exceção Telnet, zero abertura por proposta `allow`, modos de cada detetor e expiração de bloqueio. Deixar no repositório a configuração específica de cada perfil e a revisão anterior para recuperação. A lógica de decisão fica no código do grupo, conforme o enunciado.

### Fase C · Tornar a telemetria utilizável como evidência

1. Fixar com a Pessoa 5 o contrato e os casos de fronteira da secção 4. Nos eventos, distinguir a hora de observação da hora de escrita e usar o monotónico para janelas e expirações. Associar a ação ao veredito realmente aplicado e explicar o que os contadores em Python cobrem.
2. Dar tratamento explícito a falhas. Erro de decisão deve descartar o pacote mesmo se o ficheiro de eventos estiver indisponível. Para o laboratório, a proposta é suspender o encaminhamento se o produtor não conseguir registar a evidência exigida, sinalizar o motivo num canal independente do ficheiro e retomar com a fila e a escrita verificadas. Uma falha do dashboard, com a escrita local funcional, mantém a firewall a decidir. Períodos sem dados ou visibilidade tornam-se lacunas na avaliação.
3. Medir antes de otimizar. Guardar disponibilidade HTTP, latência, dispersão entre repetições, perdas na NFQUEUE, CPU, memória e crescimento de logs e estado. Expiração sozinha não impõe um limite máximo ao número de chaves simultâneas. Fixar os limites de estado e avaliar melhorias somente quando as medições indicarem o gargalo, preservando a atribuição dos contadores aos vereditos.

### Fase D · Integrar a monitorização e fechar a demonstração

1. Usar uma sonda a partir do lado do cliente para disponibilidade através da firewall. Se for necessário distinguir falha do servidor de falha do percurso, acrescentar uma verificação local ao serviço e rotular as duas medições. Manter recolha de logs e gestão fora do caminho de dados e confirmar que nenhum componente de monitorização consegue encaminhar entre zonas.
2. Entregar à Pessoa 5 o diagrama com os pontos de medição e os JSONL de validação. Conferir no dashboard uma sequência temporal com tráfego legítimo, deteção, ação, disponibilidade e resultado. Demonstrar o que acontece se o leitor ou dashboard for interrompido e como recuperar a partir do ficheiro.
3. Fechar a tua parte com um arranque desde uma cópia limpa na SEED e com evidência guardada de percurso, política, falha e recuperação, estado após reinício e correlação dos eventos. Atualizar o diagrama e as instruções pelo que estiver efetivamente implantado.

## 7. Registo de decisões para estudar

### Liberdade de arquitetura

A Pessoa 1 confirmou que a estrutura inicial do repositório era um esboço. A equipa pode criar, mover ou substituir módulos, pastas e componentes da topologia conforme as necessidades do TP4. A revisão `d319ede` serve de referência para comparar o comportamento antes e depois de cada mudança.

Uma primeira alteração de arquitetura com benefício concreto é separar o cálculo do veredito da escrita dos eventos. Hoje, `Motor.decidir()` pode escrever um alerta antes de devolver a decisão. A proposta é que o motor devolva o veredito e as observações que o justificam, que o adaptador NFQUEUE aplique o veredito uma vez e que a telemetria registe a ação aplicada com o identificador do ensaio. Assim podemos simular uma falha de escrita e verificar separadamente o destino do pacote e a indicação de que se perdeu evidência. [Motor atual](../firewall/motor.py) · [Aplicação do veredito](../firewall/firewall.py)

Usar o mesmo critério para decidir sobre a topologia. Por exemplo, se uma sonda junto ao servidor indicar HTTP disponível enquanto o cliente perdeu acesso, uma sonda do lado do cliente permite medir o percurso protegido. Para cada mudança adotada, registar o requisito que a motivou, o resultado observado na VM e as interfaces afetadas. Quando a mudança afetar o significado de um evento, atualizar o contrato com a Pessoa 5.

### Decisões e estado de verificação

| Decisão | Razão e compromisso | Estado |
| --- | --- | --- |
| Manter duas redes internas e a firewall como único router do percurso protegido | A posição permite observar e aplicar a política nos dois sentidos. O tráfego da mesma LAN fica fora do ponto de inspeção e a exceção da VM exige verificação. | Base existente. Isolamento e nomes de interfaces a rever na SEED. |
| Manter Python, Scapy, NFQUEUE e um ciclo de decisão | A equipa controla a lógica e consegue explicar a ordem de execução. Fila e escrita síncrona têm custo sob carga. | Base existente. Capacidade a medir na VM. |
| Confirmar prontidão e manter fail-closed | O serviço deve parar de forma previsível quando a inspeção não está disponível. A recuperação tem de restabelecer a regra, o consumidor e o tráfego autorizado. | Intenção existente. Instalação da regra e falha de logs por consolidar. |
| Política explícita de serviços e detetores que só restringem permissões | Uma proposta de um detetor não deve substituir autorização de serviço. A mudança exige verificar tráfego legítimo e retorno nos dois sentidos. | Proposta da Pessoa 1. Exceção Telnet a alinhar com o grupo. |
| Usar o contrato como interface de equipa e validar semântica com exemplos | A monitorização pode começar enquanto o motor evolui. Uma alteração de campos, nomes ou significados afeta ambos os produtores e o leitor. | Revisão v1.1 autorizada pela Pessoa 1. Validação conjunta com a Pessoa 5 pendente. |
| Medir o efeito no serviço antes de classificar resultado | A deteção mostra que o indicador disparou. A defesa só recebe crédito pelo efeito reproduzível que a evidência atribui à ação. | Método do enunciado. Métricas por cenário a fechar. |
| Tratar os testes históricos como referência | A documentação anterior ajuda a preparar a validação. A evidência final deve corresponder à configuração efetivamente usada. | Leitura do código e verificações locais concluídas. Validação da revisão na VM por fazer. |

À medida que o código evoluir, acrescentar a cada decisão a revisão Git, a evidência que a aceitou e a limitação que ficou. Esse registo liga a justificação para a oral ao resultado observado.

**Perguntas para a oral**

- **Onde se decide e onde se aplica?** O Python decide a partir do contexto recebido na NFQUEUE. O kernel aplica o veredito ao pacote.
- **Porque há dois relógios?** UTC alinha eventos de produtores diferentes. O relógio monotónico mede janelas e durações sem saltos da hora civil.
- **O que prova que a firewall está no caminho?** Os contadores da fila e os eventos acompanham o pedido e a resposta. Ao retirar o consumidor na VM, o percurso protegido deve deixar de funcionar e deve voltar após recuperação.
- **Como distingues um serviço em baixo de uma falha da firewall?** Compara a sonda que atravessa o percurso com a verificação local do serviço e o estado da fila.
- **Quando podes dizer que uma defesa parou o cenário?** Quando a métrica acordada e as medições do serviço mostram que o objetivo deixou de ser atingido por efeito da defesa, com resultados reproduzíveis e tráfego legítimo medido.

## Fontes

- Enunciado `TP4 - Firewall.pdf`, quatro páginas, com destaque para §§3–6 e §§8–10.
- [Contrato de eventos](contrato-eventos.md), v1.1 proposta de 26/11/2026, especialmente §§3–7 e §9.
- [README](../README.md), [explicação da base](EXPLICACAO-BASE.md) e implementação referenciada ao longo do texto, na revisão `d319ede`.
