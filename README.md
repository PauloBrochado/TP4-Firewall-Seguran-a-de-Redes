# TP4 — Firewall programável

Firewall IPv4 em Python com NFQUEUE e política por serviço, validada na VM SEED. O perfil `defendida` permite HTTP e eco ICMP para o servidor e o respetivo retorno. O restante tráfego é descartado por omissão. O laboratório gera eventos JSONL para integrar com a monitorização da equipa.

## Arranque na VM SEED

A referência validada usa SEED Ubuntu 20.04 x86_64, Docker 19.03.8 e `docker-compose` 1.27.4. O build da firewall usa a imagem `handsonsecurity/seed-ubuntu:large` e precisa de acesso aos repositórios para instalar dependências.

No terminal da VM, a partir da raiz do projeto:

```bash
docker-compose config --quiet &&
docker-compose build firewall &&
TP4_PERFIL=defendida docker-compose up -d &&
sudo bash setup-host.sh apply
```

Depois de reiniciar a VM, basta voltar a executar `TP4_PERFIL=defendida docker-compose up -d` e `sudo bash setup-host.sh apply`. As regras do host são repostas pelo segundo comando.

Para verificar o arranque e guardar a prova do pedido HTTP:

```bash
set -o pipefail
bash scripts/verificar-vm.sh 2>&1 | tee logs/infraestrutura-vm.txt
```

O resultado esperado é `TP4 servidor OK` com HTTP 200 e aumento do contador da NFQUEUE. O guião recolhe também o ambiente, os endereços, as rotas e as capacidades. [Testes e resultados da SEED](docs/firewall/VALIDACAO-FIREWALL.md)

## Topologia

| Contentor | IP | Papel |
|---|---|---|
| `tp4-cliente` | `10.44.10.10` | Tráfego legítimo |
| `tp4-atacante` | `10.44.10.20` | Cenários da equipa, com `ataques/` montado em `/ataques` |
| `tp4-firewall` | `10.44.10.254` e `10.44.30.254` | Encaminhamento entre redes e decisão IPv4 |
| `tp4-servidor` | `10.44.30.10` | HTTP TCP/80 e Telnet TCP/23 |

As duas redes Docker são internas. O contentor da firewall lê o código em `/app` e escreve em `/logs`, que corresponde à pasta local `logs/`. O repositório inclui um marcador para essa pasta. O JSONL e as saídas dos ensaios são gerados localmente. [Topologia e montagens](docker-compose.yml)

## Perfis da firewall

| Perfil | Comportamento |
|---|---|
| `defendida` | HTTP e eco ICMP para o servidor, com retorno associado e os dois detetores da Pessoa 2 em `enforce`. |
| `p2_observacao` | As mesmas permissões, com os detetores da Pessoa 2 em `detect_only`. O filtro de origem da política continua ativo. |
| `ensaio_telnet` | As mesmas permissões, mais TCP/23 para o servidor durante os primeiros 600 s do processo. |
| `diagnostico_observacao` | Permissões de `defendida` com o detetor ICMP de exemplo em `detect_only`. |
| `diagnostico_defesa` | Permissões de `defendida` com o exemplo em `enforce`. |

Seleciona o perfil na VM. Para a prova Telnet, usa o primeiro comando, espera que `docker exec tp4-firewall bash /app/start.sh --check` termine com sucesso e volta a `defendida` após o teste com o segundo comando.

```bash
TP4_PERFIL=ensaio_telnet docker-compose up -d --no-deps --force-recreate firewall
TP4_PERFIL=defendida docker-compose up -d --no-deps --force-recreate firewall
```

Uma mudança de perfil ou um reinício perde o estado em memória e requer ligações novas. Enquanto `ensaio_telnet` estiver selecionado, relançar o processo abre outra janela de 600 s. [Regras e limites](firewall/politica.json)

### Detetores da Pessoa 2

A implementação, os resultados na SEED e os arquivos dos ensaios estão descritos no [README de Afonso](docs/Afonso/README.md).

- **SYN Flood (`syn_flooding`).** Em `defendida`, descarta novos SYN quando já há 8 handshakes pendentes da mesma origem para o serviço ou 64 no total para esse destino e porta. Retransmissões autorizadas, handshakes em curso e ligações abertas seguem a política TCP. Uma vaga é libertada quando o handshake termina, quando o serviço recusa a ligação com RST válido ou quando o estado expira (10 s por omissão). O alerta fecha após 10 s sem novas admissões em excesso. Os limiares são iniciais e devem ser ajustados com a baseline da VM. [Detetor SYN Flood](firewall/detetores/syn_flooding.py)
- **ICMP Spoofing (`icmp_spoofing`).** Regista ICMP cuja origem IPv4 declarada não pertence à rede da interface de entrada ou corresponde ao endereço de rede ou broadcast da zona. Em `defendida`, a ação `drop` é atribuída ao detetor. Em `p2_observacao`, o descarte continua a ser atribuído à política base. A deteção cobre origens incoerentes entre zonas. Uma origem falsificada dentro da própria sub-rede pode passar esta verificação. [Detetor ICMP Spoofing](firewall/detetores/icmp_spoofing.py)

Os testes Python constroem os pacotes em memória e exercitam o motor com relógio controlado. Na VM, a validação do SYN Flood deve comparar sucesso e latência HTTP e perdas da NFQUEUE. Para ICMP, confirmar o ping legítimo e a atribuição do descarte no JSONL. [Testes da política](tests/test_politica.py)

#### Validação defensiva na VM SEED

Faz o arranque descrito acima e aguarda que `docker exec tp4-firewall bash /app/start.sh --check` termine com sucesso. Depois, na raiz do projeto:

```bash
set -o pipefail
bash scripts/validar-p2.sh 2>&1 | tee logs/validacao-p2.txt
```

O guião usa a imagem da firewall em execução para correr a suite Python num contentor sem rede. Os testes verificam o descarte de novos SYN em excesso, a continuidade das ligações autorizadas, a expiração do estado, a deteção de origem ICMP incompatível e os resultados nos dois modos. A seguir, o guião verifica o leitor da NFQUEUE, faz um pedido HTTP a partir do cliente e envia três pings legítimos ao servidor. Procura `OK` no resumo do Python, `HTTP 200` com `TP4 servidor OK` e as respostas ao ping. [Guião de validação](scripts/validar-p2.sh)

Esta execução comprova as decisões do motor em memória e a conectividade legítima na VM. Para avaliar o comportamento sob carga na NFQUEUE, são necessárias medições dos ensaios do grupo, incluindo HTTP disponível, latência e perdas da fila.

Para correr apenas um dos cenários em memória, usa `bash scripts/testar-p2-em-memoria.sh syn` ou `bash scripts/testar-p2-em-memoria.sh icmp`. [Checklist de Afonso](docs/Afonso/CHECKLIST-SYN-FLOOD-E-ICMP-SPOOFING.md)

## Associar os eventos a um ensaio

Este exemplo faz um pedido legítimo na VM, publica o ID por substituição atómica e repõe `sem-ensaio` ao sair. Escolhe um ID ainda por usar e aguarda o respetivo `final: true` antes de iniciar outro ensaio.

```bash
(
  set -e
  [ ! -e logs/trial_atual ] || [ "$(cat logs/trial_atual)" = sem-ensaio ]
  definir_ensaio() {
    local temporario
    temporario=$(mktemp logs/.trial_atual.XXXXXX)
    printf '%s\n' "$1" > "$temporario"
    mv "$temporario" logs/trial_atual
  }
  trap 'definir_ensaio sem-ensaio' EXIT
  definir_ensaio T01-benign-baseline-1
  docker exec tp4-cliente curl -fsS -m 3 http://10.44.30.10/
)
```

Depois confirma o fecho em `logs/eventos.jsonl`, por exemplo com `grep -F 'T01-benign-baseline-1' logs/eventos.jsonl`. O executor da Pessoa 5 fornece os eventos de início, fim e resultado. O valor `final: true` confirma o fecho da contagem da firewall. [Contrato de eventos](docs/contrato-eventos.md)

## Integrar e testar

- **Detetores.** Usar o contrato do núcleo, registar a classe em `firewall/detetores/__init__.py` e configurar o respetivo modo em `firewall/politica.json`. O modo de um perfil pode sobrepor-se à configuração comum. Alterações aos ficheiros montados são lidas depois de reiniciar a firewall. [Interface dos detetores](firewall/detetores/base.py) · [Configuração](firewall/politica.json)
- **Monitorização.** A firewall publica alertas, ações e estatísticas no JSONL. Validar o leitor e o executor contra o contrato na integração. [Contrato de eventos](docs/contrato-eventos.md)
- **Testes locais.** Na raiz, correr `python -B -m unittest discover -s tests -v` num ambiente com Scapy e `bash tests/test_infra.sh` no Git Bash ou Linux. [Comandos, resultados e limitações](docs/firewall/VALIDACAO-FIREWALL.md)

## Documentação

| Documento | Conteúdo |
|---|---|
| [Validação da firewall](docs/firewall/VALIDACAO-FIREWALL.md) | Testes no Windows e na SEED, resultados e provas pendentes |
| [Contrato de eventos](docs/contrato-eventos.md) | Interface de integração da firewall, do coletor e do executor |
| [Estratégia](docs/ESTRATEGIA-TP4.md) e [plano da equipa](docs/PLANO-TP4.md) | Requisitos, divisão de trabalho e preparação da integração |
| [Checklist do Daniel](docs/Daniel/CHECKLIST-INFRAESTRUTURA-FIREWALL.md) e [diário de decisões](docs/Daniel/PLANO-PESSOAL-INFRAESTRUTURA-FIREWALL.md) | Trabalho de infraestrutura e firewall, decisões e cronologia |
| [Explicação da base inicial](docs/EXPLICACAO-BASE.md) | Contexto histórico do primeiro protótipo |

## Uso de IA

A base inicial foi desenvolvida com a assistência do Claude (Anthropic). O desenvolvimento da firewall, os testes locais e a documentação desta versão tiveram assistência do Codex (OpenAI). A validação nesta versão inclui a execução dos testes automatizados e as provas recolhidas na VM SEED. [Validação da firewall](docs/firewall/VALIDACAO-FIREWALL.md)
