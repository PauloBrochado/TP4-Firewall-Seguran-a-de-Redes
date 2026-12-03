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

A firewall escolhe automaticamente o backend de `iptables` (legacy ou nft) conforme o kernel do host, pelo que arranca também em SEED aarch64 com kernel recente (onde o backend legacy não inicializa a tabela `filter`).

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
| `defendida` | HTTP e eco ICMP para o servidor, com retorno associado. Contém reverse shell, sniffing de Telnet e sniff-and-spoof por omissão. |
| `ensaio_telnet` | As mesmas permissões, mais TCP/23 para o servidor durante os primeiros 600 s do processo. Cenário Telnet **sem mitigação**. |
| `reverse_shell_vulneravel` | Telnet e canal de retorno (TCP/9090) abertos, detetor `reverse_shell` em `detect_only`. Reverse shell **sem mitigação**. |
| `reverse_shell_defendida` | Igual, com o detetor `reverse_shell` em `enforce` (contém o canal de retorno). |
| `diagnostico_observacao` | Permissões de `defendida` com o detetor ICMP de exemplo em `detect_only`. |
| `diagnostico_defesa` | Permissões de `defendida` com o exemplo em `enforce`. |

Seleciona o perfil na VM. Para a prova Telnet, usa o primeiro comando, espera que `docker exec tp4-firewall bash /app/start.sh --check` termine com sucesso e volta a `defendida` após o teste com o segundo comando.

```bash
TP4_PERFIL=ensaio_telnet docker-compose up -d --no-deps --force-recreate firewall
TP4_PERFIL=defendida docker-compose up -d --no-deps --force-recreate firewall
```

Uma mudança de perfil ou um reinício perde o estado em memória e requer ligações novas. Enquanto `ensaio_telnet` estiver selecionado, relançar o processo abre outra janela de 600 s. [Regras e limites](firewall/politica.json)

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

## Ataques e defesas (Pessoa 4)

Os cenários **reverse shell**, **sniffing de Telnet** e **sniff-and-spoof**, com
comandos de execução, perfis a usar e como ler os eventos, estão no guião
dedicado. Os scripts de ataque vivem em `ataques/<cenario>/` (montados em
`/ataques` no atacante) e escrevem o seu próprio log em `ataques/<cenario>/saida/`.

```bash
# marcar um ensaio e correr o ataque (exemplo: reverse shell defendida)
bash scripts/ensaio.sh T31-reverse_shell-defended-1 -- \
    docker exec tp4-servidor bash /ataques/reverse_shell/dial_back.sh
# ver a história dos eventos da firewall desse ensaio
bash scripts/ver-eventos.sh T31-reverse_shell-defended-1
```

[Guião dos ataques e defesas](docs/ATAQUES-PESSOA4.md), com matriz de
rastreabilidade, procedimento por cenário (baseline / sem mitigação / defendida)
e limitações.

## Integrar e testar

- **Detetores.** Usar o contrato do núcleo, registar a classe em `firewall/detetores/__init__.py` e configurar o respetivo modo em `firewall/politica.json`. O modo de um perfil pode sobrepor-se à configuração comum. Alterações aos ficheiros montados são lidas depois de reiniciar a firewall. [Interface dos detetores](firewall/detetores/base.py) · [Configuração](firewall/politica.json)
- **Monitorização.** A firewall publica alertas, ações e estatísticas no JSONL. Validar o leitor e o executor contra o contrato na integração. [Contrato de eventos](docs/contrato-eventos.md)
- **Testes locais.** Na raiz, correr `python -B -m unittest discover -s tests -v` num ambiente com Scapy e `bash tests/test_infra.sh` no Git Bash ou Linux. [Comandos, resultados e limitações](docs/firewall/VALIDACAO-FIREWALL.md)

## Documentação

| Documento | Conteúdo |
|---|---|
| [Ataques e defesas (Pessoa 4)](docs/ATAQUES-PESSOA4.md) | Reverse shell, sniffing de Telnet e sniff-and-spoof: execução, defesa e logs |
| [Validação da firewall](docs/firewall/VALIDACAO-FIREWALL.md) | Testes no Windows e na SEED, resultados e provas pendentes |
| [Contrato de eventos](docs/contrato-eventos.md) | Interface de integração da firewall, do coletor e do executor |
| [Estratégia](docs/ESTRATEGIA-TP4.md) e [plano da equipa](docs/PLANO-TP4.md) | Requisitos, divisão de trabalho e preparação da integração |
| [Checklist do Daniel](docs/Daniel/CHECKLIST-INFRAESTRUTURA-FIREWALL.md) e [diário de decisões](docs/Daniel/PLANO-PESSOAL-INFRAESTRUTURA-FIREWALL.md) | Trabalho de infraestrutura e firewall, decisões e cronologia |
| [Explicação da base inicial](docs/EXPLICACAO-BASE.md) | Contexto histórico do primeiro protótipo |

## Uso de IA

A base inicial foi desenvolvida com a assistência do Claude (Anthropic). O desenvolvimento da firewall, os testes locais e a documentação desta versão tiveram assistência do Codex (OpenAI). A validação nesta versão inclui a execução dos testes automatizados e as provas recolhidas na VM SEED. [Validação da firewall](docs/firewall/VALIDACAO-FIREWALL.md)
