# O meu plano de trabalho — Infraestrutura e Firewall

**Pessoa 1 · TP4 · ponto de partida em 26/11/2026, revisão `d319ede`**

Este diário preserva as decisões e os resultados à medida que foram recolhidos. Os planos e as observações iniciais devem ser lidos no seu contexto temporal. Os comandos atuais e o resumo dos testes estão no guia partilhado. [Validação da firewall](../firewall/VALIDACAO-FIREWALL.md)

Acompanha o progresso na [checklist de Infraestrutura e Firewall](CHECKLIST-INFRAESTRUTURA-FIREWALL.md).

A tua parte está concluída quando conseguires arrancar o laboratório a partir de uma cópia limpa, seguir um pedido legítimo do cliente até ao servidor, explicar que regra o permitiu, mostrar o que acontece quando a regra o bloqueia e encontrar as duas decisões nas contagens do ensaio certo. Deves ainda conseguir demonstrar como a firewall recupera de uma falha e que evidência se perdeu nesse intervalo.

**Começa no Windows.** A secção 1 mostra como reproduzimos os defeitos de contagem e atribuição. Os testes e as duas correções estão implementados. Podes repetir a validação e estudar as decisões na [secção 6](#6-diário-de-implementação-dos-três-primeiros-passos). A secção 4 traz a verificação do percurso real na VM.

Tu és responsável pelo caminho dos pacotes, pela política, pelo veredito e pelos cinco eventos da firewall. Os colegas dos detetores entregam observações e propostas de ação. A monitorização cruza os teus eventos com as sondas e o resultado do ensaio. Estas são as duas interfaces que precisas de combinar com a equipa. [Interface dos detetores](../../firewall/detetores/base.py) · [Contrato de eventos v1.1 proposto](../contrato-eventos.md)

## 1. Primeira sessão no Windows — descobrir onde se perdem duas contagens

O exemplo do repositório admite os primeiros 20 pedidos ICMP da mesma origem numa janela de cinco segundos. Para 23 pedidos em menos de um segundo, esperas **20 permissões e três limitações**. Há duas perguntas distintas. Quantos pacotes limitou o motor? Quantos desses pacotes consegues explicar a partir dos eventos de ação?

Na raiz do repositório, cola o bloco seguinte em **PowerShell com Python e Scapy disponíveis**. O exercício usa o motor e o detetor do projeto, cria objetos em memória e recolhe os eventos antes da escrita em disco. O relógio artificial permite avançar vários segundos sem esperar nem transmitir pacotes.

```powershell
@'
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path("firewall").resolve()))
from scapy.layers.inet import IP, ICMP
from detetores import carregar
from firewall import Adaptador
from motor import Motor
from politica import selecionar_perfil
from telemetria import Telemetria

config = json.loads(Path("firewall/politica.json").read_text(encoding="utf-8"))
politica = selecionar_perfil(config, "diagnostico_defesa")
base = datetime(2026, 11, 26, 10, tzinfo=timezone.utc)
segundos = 0
def hora_utc():
    return (base + timedelta(seconds=segundos)).isoformat(timespec="milliseconds")

with patch("time.monotonic", side_effect=lambda: segundos):
    with patch("eventos.agora_utc", side_effect=hora_utc), patch("eventos.emitir") as saida:
        with patch("eventos.verificar_destino"), patch("eventos.trial_atual", return_value="sem-ensaio"):
            zonas = {"eth0": "clientes", "eth1": "servidores"}
            adaptador = Adaptador(Motor(politica, carregar(politica)), Telemetria(politica), zonas)
            with patch("firewall.nome_interface", side_effect={1: "eth0", 2: "eth1"}.get):
                pkt = Mock(indev=1, outdev=2)
                pkt.get_payload.return_value = bytes(IP(src="10.44.10.10", dst="10.44.30.10") / ICMP())
                for i in range(23):
                    segundos = i / 100
                    adaptador.tratar_pacote(pkt)
                for segundos in (5.5, 12):
                    adaptador.tick()
            for chamada in saida.call_args_list:
                tipo = chamada.args[0]
                if tipo in ("enforcement", "traffic_stats"):
                    print(tipo, chamada.kwargs["counters"])
'@ | python -B -
```

**Resultado na base e na versão corrigida.** Em `d319ede`, a primeira janela de `traffic_stats` continha `allow: 20` e `limit: 3`. O único `enforcement` representava um pacote. A base escrevia a primeira ação de imediato e mantinha duas pendentes até surgir outro pacote elegível. A correção publica essas três ações num agregado quando a janela fecha, mesmo em silêncio. O exercício acima usa o código presente na tua cópia e já deve mostrar `pacotes_agregados: 3`. [Motor](../../firewall/motor.py) · [Detetor usado no exercício](../../firewall/detetores/exemplo_icmp_rajada.py)

**O teu primeiro teste de regressão.** O ficheiro de testes verifica que a soma de `pacotes_agregados` para `limit` é três, existe um só alerta e a estatística contém 20 permissões e três limites. Usa a soma porque as três decisões podem pertencer a um único agregado. O segundo teste coloca um pacote no ensaio A e outro no B. Cada um deve ter uma unidade. Terminas esta sessão quando conseguires explicar a diferença entre **contar decisões** e **contar linhas de log**. [Testes](../../tests/test_telemetria.py)

## 2. Corrigir o motor e a telemetria no Windows

| Ordem | Alteração e motivo | Prova de que ficou resolvida |
|---|---|---|
| 1. Fechar agregados | Agrupar pela janela de 1 s e pela chave da v1.1, que inclui ensaio, detetor, ataque, decisão e campos de tráfego. Guardar a hora da primeira ação. Escrever o saldo no fim da janela mesmo em silêncio e ao terminar o ensaio. | O teste dos 23 pedidos passa. Duas decisões diferentes ou dois destinos da mesma origem continuam distinguíveis. |
| 2. Fixar o ensaio na observação | Associar o ID ao pacote quando chega. Guardar o ID de abertura de cada alerta e bloqueio. Ao mudar de ensaio, fechar os agregados e emitir a última janela de estatísticas sob o ID anterior, com a duração real e `final=true`. | A e B ficam com um pacote cada. Um `unblock` tardio mantém o ID do bloqueio original. Em repouso continuam a sair janelas vazias. A Pessoa 5 consegue identificar o fecho. |
| 3. Separar decidir, aplicar e registar | O motor devolve a decisão e as observações. O adaptador devolve um veredito e entrega à telemetria o que foi aplicado. | A fila simulada confirma um veredito por pacote, incluindo descarte por falha do motor e falha de escrita depois de aceitar. |
| 4. Tratar a perda de evidência | Uma falha local de escrita suspende novas permissões. A recuperação depende de uma escrita JSONL bem-sucedida. O diagnóstico indica a última escrita, a falha e a retoma. | Verificado no Windows com falhas simuladas e com um caminho real inicialmente indisponível. A prova na VM e com o coletor consta da checklist. |

Usa tempo monotónico para durações e expirações e UTC com milissegundos para a cronologia partilhada. A versão 1.1 é uma proposta autorizada para revisão. Mostra à Pessoa 5 um JSONL pequeno com uma ação agregada, uma janela vazia e um fecho parcial. Regista a versão acordada e a revisão que os dois lados conseguiram ler. [Escritor atual](../../firewall/eventos.py) · [Adaptador NFQUEUE](../../firewall/firewall.py) · [Casos de aceitação do contrato](../contrato-eventos.md)

## 3. Dar à firewall uma política que consigas explicar

A base histórica terminava em `allow`. A configuração atual arranca em `defendida`, com permissões por serviço e retorno associado, seguidas de `drop` por omissão. A tabela resume os critérios de implementação. O diário da secção 8 regista os testes locais e a validação pendente na VM. [Política atual](../../firewall/politica.json)

| Fluxo ou conflito | Comportamento que deves implementar e testar |
|---|---|
| Cliente autorizado → HTTP do servidor, TCP/80 | Admitir o pedido e a resposta da ligação autorizada. A primeira medição é um HTTP 200 com o conteúdo esperado. |
| Servidor → cliente | Distinguir a resposta de uma ligação admitida de uma ligação nova iniciada pelo servidor. Testar os dois casos. Uma porta de origem conhecida, por si só, não demonstra que se trata de uma resposta. |
| ICMP de diagnóstico e Telnet de ensaio | Delimitar o ICMP autorizado. Em TCP/23, permitir uma sessão legítima apenas no perfil e percurso previstos e verificar a prevenção no perfil protegido. Explicitar a exceção conserva a utilidade dos ensaios de sessão dos colegas. |
| Bloqueio temporário e propostas dos detetores | Definir âmbito, duração e expiração do bloqueio. Entre propostas aplicáveis, documentar a precedência e o desempate. Uma proposta `allow` não deve abrir um serviço vedado. Em `detect_only`, guardar o alerta e deixar a decisão à política e aos restantes controlos ativos. |
| Ações oferecidas pela configuração | `limit` descarta o excesso, `drop` descarta o pacote e `block` abrange pacotes futuros até expirar. Hoje `reject` acaba no mesmo descarte silencioso. Retira-o das opções ativas enquanto faltar prova de rejeição explícita. |
| Configuração inválida ou estado incompleto | Validar zonas, modos, ações, durações e limites antes de declarar prontidão. Definir a decisão para interface desconhecida e para pacotes sem os campos necessários. Expirar estado antigo e estabelecer um limite mensurável de entradas simultâneas. |

**Critério de passagem à VM.** Para cada regra, guarda uma entrada permitida, uma vedada e a respetiva razão. Inclui retorno legítimo, conflito entre detetores e fim de bloqueio. Os testes locais demonstram o que o Python decide. A VM dirá se o kernel aplica essa decisão e se o serviço continua utilizável.

## 4. Provar a infraestrutura e as falhas na VM SEED

Segue o arranque do README na cópia da revisão que testaste. Regista arquitetura e kernel da VM, versões de Docker e Compose, identificação da imagem, revisão do código e perfil de política. As duas redes internas e a firewall com dois endereços são uma base útil para esta experiência. [Arranque](../../README.md) · [Topologia](../../docker-compose.yml)

Na VM, corre estes comandos com a política que permite HTTP. Guarda a saída antes e depois do pedido.

```bash
docker-compose ps
docker exec tp4-cliente ip route get 10.44.30.10
docker exec tp4-servidor ip route get 10.44.10.10
docker exec tp4-firewall ip -br -4 addr
sudo iptables -S DOCKER-USER
docker exec tp4-firewall iptables -L FORWARD -n -v -x
docker exec tp4-cliente curl -fsS -m 3 -w '\nHTTP %{http_code} em %{time_total} s\n' http://10.44.30.10/
docker exec tp4-firewall iptables -L FORWARD -n -v -x
```

**Lê a evidência pela ordem do percurso.** O cliente escolhe `10.44.10.254` e o servidor responde por `10.44.30.254`. Na VM, `DOCKER-USER` autoriza a travessia dentro das bridges do laboratório. Dentro do contentor, `FORWARD` encaminha IPv4 para a fila 0. O Python escolhe o veredito e o kernel aplica-o. Espera um aumento do contador da fila e HTTP 200 com `TP4 servidor OK`. Depois testa o mesmo acesso com uma regra de bloqueio do perfil de teste e volta à política original. A sequência **sucesso → bloqueio → sucesso** permite atribuir a alteração ao controlo da firewall. [Preparação das bridges](../../setup-host.sh) · [Regra da fila](../../firewall/start.sh)

**Antes de dar a infraestrutura por fechada:**

- **Arranque e isolamento.** Garantir que o encaminhamento fica bloqueado durante a preparação e que a firewall só anuncia prontidão após confirmar a regra efetiva e o leitor da fila. Hoje `start.sh` pode continuar após falhar a instalação da regra. Verificar ida e volta, ausência de caminhos alternativos entre zonas, privilégios efetivos dos contentores e o efeito de executar `setup-host.sh` duas vezes. Documentar como remover apenas as exceções do laboratório.
- **Falha e recuperação.** Com o serviço saudável, interromper apenas o consumidor da fila no laboratório e observar o mesmo pedido HTTP durante a interrupção e após o relançamento. Repetir após reinício do contentor e da VM. Guardar horas, perda de serviço e resultado da recuperação. Os cinco segundos do script são a espera para relançar o Python. Mede o tempo até o HTTP voltar.
- **Alcance da proteção.** Desenhar as interfaces e os endereços observados, onde passa a sonda e que tráfego fica na mesma LAN. Delimitar IPv4, fragmentação, conteúdo cifrado e confiança atribuída à origem declarada. Uma sonda HTTP no lado do cliente mede a disponibilidade através da firewall. Uma sonda apenas no servidor pode continuar verde durante uma falha de encaminhamento.

## 5. Integrar e entregar a tua parte

| A quem entregas | O que preparas | Como verificas |
|---|---|---|
| Colegas dos detetores | Perfil de integração, campos disponíveis no contexto, ações suportadas, precedência e expiração. Desativar o exemplo ICMP no perfil dos cenários das aulas. | Integrar um detetor de cada vez. Confirmar com o colega um alerta explicado, a ação efetiva e a continuidade de um fluxo legítimo. |
| Pessoa 5 | Versão do contrato, exemplo de cada um dos cinco tipos que a firewall escreve, contagens e fecho por ensaio. O executor da Pessoa 5 escreve os três `trial_*`. | Dois ensaios consecutivos aparecem separados no painel. Comparar as contagens com o JSONL e as horas com uma sonda independente. Um alerta indica deteção. O sucesso da defesa exige medir o efeito no serviço. |
| Relatório e demonstração | Diagrama implantado, matriz da política, comandos de reprodução, ensaios de falha, histórico de decisões e contribuição individual. | Outra pessoa consegue arrancar uma cópia limpa e reproduzir pelo menos um fluxo permitido, um bloqueado e uma recuperação com a tua documentação. |

Nos ensaios da equipa, a tua responsabilidade é fornecer a revisão e o perfil usados na baseline, na condição sem mitigação específica e na condição defendida. Mede disponibilidade HTTP (sucessos/tentativas), latência e falsos bloqueios antes, durante e depois. Regista duração e carga legítima para permitir comparação. Se houver perdas, compara contadores da fila, decisões do Python e medições do cliente antes de atribuir o problema ao motor. Um resultado local com 23 objetos em memória não mede a capacidade de encaminhamento da VM.

### O que conservar, substituir ou eliminar

- **Conservar inicialmente** o exemplo ICMP como teste conhecido, a interface dos detetores e as duas redes internas. Têm valor porque permitem comparar duas revisões e integrar o trabalho dos colegas.
- **Substituir primeiro** o fecho dos agregados e a dependência entre veredito e escrita. Há um defeito reproduzido e um teste concreto para cada mudança.
- **Retirar do perfil final** o exemplo e as ações que ainda não têm o comportamento anunciado. Podes mover ficheiros, reorganizar módulos ou substituir o arranque. Antes de remover uma peça usada pela equipa, demonstra o percurso equivalente e atualiza os comandos e a interface afetada.
- **Decidir por medição** se vale a pena alterar o mecanismo de encaminhamento ou passar bloqueios para o kernel. Essa mudança pode melhorar capacidade, mas também retirar pacotes à contagem em Python. Guarda a comparação do serviço e explica como contabilizas o tráfego nesse caso.

### O que levar a cada marco

**Checkpoint de 10/12/2026, 14h–16h.** Para a tua parte, prepara o diagrama, o percurso de um HTTP, o resultado de um teste local e uma decisão ainda em aberto. Identifica claramente as verificações já feitas na VM.

**Entrega de 10/01/2027, 23h59.** Entrega à equipa código e configuração reproduzíveis, evidência identificada por ensaio, limites conhecidos, contribuição individual e registo de uso e validação de IA. Retira credenciais e conteúdo de aplicação desnecessário das amostras. **Demonstração de 14/01/2027.** Treina explicar por que razão um pedido foi permitido, onde foi aplicado o bloqueio e como sabes que a recuperação ocorreu.

### Como estudar e documentar cada decisão

Depois de cada sessão, acrescenta uma entrada com **data e revisão · pergunta · decisão e motivo · ambiente e perfil · resultado esperado · resultado observado · referência à prova · limitação ou próxima alteração**. Marca o estado como *proposto*, *verificado no Windows* ou *verificado na VM*, conforme a evidência.

Para a oral, tenta responder sem consultar o código: **Quem decide? Quem aplica? Como sei que a ação pertence a este ensaio? O que acontece quando o disco de logs falha? Que tráfego ficou fora da minha observação?** Para cada resposta, aponta um ficheiro e uma medição tua. [Estratégia geral](../ESTRATEGIA-TP4.md) · [Plano técnico do grupo](../PLANO-TP4.md)

## 6. Diário de implementação dos três primeiros passos

### Passo 1 · Reproduzir antes de corrigir

Usei `unittest`, um relógio controlado e o escritor JSON da firewall apontado a memória. Assim, os testes verificam tanto a lógica do motor como as linhas que a Pessoa 5 vai ler. O relógio permite avançar até ao fim de uma janela e repetir exatamente a mesma sequência. O teste corre com objetos Scapy em memória e dispensa a NFQUEUE. Na primeira execução, os dois testes falharam pelas razões esperadas. A soma das ações ficou em **1 de 3**. No ensaio seguinte, A e B tiveram **0 cada** porque a janela foi publicada depois do regresso a `sem-ensaio`. [Testes](../../tests/test_telemetria.py)

### Passo 2 · Publicar todas as ações, incluindo o saldo em silêncio

Cada janela tem um agregado por combinação de ensaio, detetor, ataque, decisão e campos de tráfego. Origem igual com destino ou decisão diferente gera duas linhas porque o destinatário e a ação importam para a prova. O primeiro pacote fixa a hora UTC, a razão e uma cópia dos contadores. Usar uma cópia preserva a explicação mesmo se um detetor reutilizar os seus próprios contadores.

O ciclo do motor chama `tick()` também quando a fila está em repouso. Essa chamada fecha a janela de ações e publica os agregados. Uma janela sem ações não escreve linhas de `enforcement`. As estatísticas de tráfego continuam a contar cada decisão. O painel deve usar `traffic_stats` para volume e `enforcement` para conhecer a ação. Após esta alteração, **o primeiro teste passou e o segundo continuou a falhar**, confirmando que a separação dos ensaios era um problema independente. [Agregação e publicação](../../firewall/motor.py) · [Serialização](../../firewall/eventos.py)

### Passo 3 · Fixar o ID observado e confirmar o fecho

O adaptador lê o ID e os relógios na receção e guarda-os no `Contexto`. O motor usa um só ID ativo para decidir e contar, e também verifica o ficheiro em repouso. Ao observar uma mudança, publica as ações pendentes, fecha a janela de tráfego sob o ID anterior e só depois passa a contar no novo. A fronteira é a hora em que o processo observou a mudança. A Pessoa 5 aguarda o marcador `final: true` antes de classificar ou iniciar outro ensaio. O leitor verifica a identidade do ficheiro além da data de modificação para detetar uma substituição atómica com a mesma data. [Receção](../../firewall/firewall.py) · [Leitura do ensaio](../../firewall/eventos.py) · [Sequência acordada na proposta](../contrato-eventos.md)

As janelas completas têm cinco segundos com a configuração atual. Uma janela parcial declara a sua duração real. Se a mudança for exatamente no fim de uma janela já contabilizada, o ensaio recebe um fecho vazio de duração zero. O relógio monotónico calcula fronteiras e o UTC fornece a hora para o painel. Se o ciclo acordar depois da fronteira, a hora UTC da janela é calculada a partir da diferença monotónica.

Os pacotes são contados sob o ID da observação. Já `detection_clear` e `unblock` usam o ID guardado na abertura e podem chegar depois do fecho das contagens. Quando um detetor acompanha um alvo diferente da origem, pode devolver `Deteccao.alerta_alvo`. A mesma chave deve sair de `limpar()`. O endereço de um bloqueio conserva a origem do seu ciclo de vida enquanto o bloqueio está ativo. Os metadados de interface e direção desconhecidos são omitidos no JSONL. [Contexto e interface dos detetores](../../firewall/detetores/base.py)

### Como repetir e o que a prova cobre

```powershell
python -B -m unittest discover -s tests -v
```

Corre a partir da raiz com Python e Scapy disponíveis. A primeira implementação cobriu oito casos. Incluiu o total de três limitações, o modo `detect_only`, a separação por destino e decisão, as janelas dos ensaios A e B, um ID capturado antes da troca, a expiração com o ID original, o fecho vazio e a substituição do ficheiro. Estes casos foram mantidos na secção seguinte e passaram a usar o adaptador real com uma fila simulada.

A validação foi feita no Windows. Os agregados pendentes vivem em memória e podem perder-se se o processo terminar abruptamente. A aplicação real do veredito pela NFQUEUE, o comportamento do coletor da Pessoa 5 e a recuperação na VM continuam a exigir os ensaios de integração. [Testes de regressão](../../tests/test_telemetria.py)

## 7. Diário de implementação do motor, vereditos e falhas de telemetria

### 7.1 Quem decide, aplica e regista

1. O `Motor` recebe o contexto, decide a ação e devolve um `Resultado` com as deteções e expirações que observou. O motor mantém o estado da decisão, dos detetores e dos bloqueios. Transferi os agregados, as janelas periódicas e o estado da escrita para `Telemetria`. Assim, é possível exercitar e explicar a decisão independentemente do destino dos logs. [Motor](../../firewall/motor.py) · [Telemetria](../../firewall/telemetria.py)
2. O `Adaptador` devolve `accept()` ou `drop()` à fila. Quando essa chamada termina, entrega a ação à telemetria. `enforcement` e os contadores passam a refletir o veredito entregue pelo adaptador. O evento `detection` conserva a proposta original. Se for proposto `reject`, o adaptador descarta e regista `drop`, porque o protótipo ainda não envia uma rejeição explícita. [Adaptador](../../firewall/firewall.py)
3. Uma exceção ao ler ou decidir leva a `drop()` antes da tentativa de escrever `error`. Se a chamada à fila falhar, o erro sai para o ciclo principal. A fila é desligada no `finally` e cabe ao arranque relançar o processo. Tentar um segundo veredito seria arriscado porque a primeira chamada pode ter sido parcialmente concluída. O teste confirma uma chamada e zero ações contabilizadas neste cenário. [Adaptador](../../firewall/firewall.py) · [Relançamento](../../firewall/start.sh)

No início de cada iteração ainda se podem fechar janelas de **pacotes anteriores**. A separação aplica-se ao pacote atual. Para o testar no Windows, o módulo Linux `netfilterqueue` é importado apenas em `main()`. A fila simulada regista as chamadas a `accept()` e `drop()`, enquanto usa o mesmo adaptador que a execução na VM.

### 7.2 O que acontece quando falham os logs

| Momento | Decisão e motivo | Evidência |
|---|---|---|
| Arranque | Tentar abrir o destino. Se estiver indisponível, suspender permissões. A abertura verifica acesso ao caminho. A possibilidade de gravar dados só se confirma numa escrita. | Com o diretório ausente, o adaptador descarta. Depois de o diretório surgir, espera pela escrita de recuperação para voltar a aceitar. |
| Falha detetada | Suspender permissões a partir da falha. Um veredito já devolvido tem efeito no kernel. O primeiro diagnóstico vai para `stderr` e inclui a hora, o ensaio, a causa e a última escrita bem-sucedida. | A falha de escrita injetada após `accept()` deixa esse veredito intacto e o pacote seguinte é descartado. O mesmo estado pode ser ativado pela publicação periódica em repouso. |
| Recuperação | Tentar gravar um evento `error` de recuperação no máximo uma vez por segundo. O campo `reason` identifica o início e fim da indisponibilidade observada e a última escrita conhecida. Só depois dessa escrita se voltam a permitir pacotes. | O teste força uma tentativa falhada e depois uma bem-sucedida em repouso. O primeiro pedido posterior à retoma é aceite. |
| Contagens interrompidas | Esquecer o saldo em memória que já não pode servir de evidência completa e começar as janelas na retoma. O ensaio interrompido fica sem `final: true`. Um ID que já estava ativo quando o processo arrancou também fica sem fecho confirmado. | O ensaio A, interrompido, conserva o que já havia sido publicado e fica sem marcador. Um ensaio novo B volta a fechar normalmente. |

O JSONL é o destino de evidência. A consola continua a mostrar uma cópia quando disponível. Cada publicação abre o caminho atual em modo de acrescento e escreve a linha completa em UTF-8. Assim, uma recuperação volta a usar o caminho que existe nesse momento. O escritor identifica escritas parciais e separa um eventual fragmento do evento seguinte. Esse fragmento continua a representar perda de dados. A leitura de dois produtores em simultâneo, a rotação e o comportamento do coletor ficam para a validação na VM. [Escritor](../../firewall/eventos.py) · [Contrato](../contrato-eventos.md)

### 7.3 Resultados e limites desta fase

No Windows, passaram **16 testes** com `python -B -m unittest discover -s tests -v`. O teste de recuperação com caminho ausente gravou e releu um JSONL real numa pasta temporária. Os outros testes usam uma fila simulada, um relógio controlado e falhas injetadas no escritor. A avaria do espelho de consola foi testada com o JSONL saudável. [Testes](../../tests/test_telemetria.py)

A falha só é detetada na primeira tentativa de escrita que devolve erro. Por isso podem existir agregados perdidos desde antes da hora do primeiro diagnóstico. Os descartes durante a suspensão ficam fora dos totais publicados e a lacuna não é preenchida com zeros. Um reinício pode perder o estado em memória. O sinal para a Pessoa 5 é o intervalo de falha quando disponível e a ausência de confirmação do fecho no ensaio incompleto.

**Pergunta para a oral.** Se o pedido HTTP já recebeu `accept()` e em seguida falta espaço para o log, que veredito recebe esse pacote, o que acontece ao próximo pedido e por que razão a Pessoa 5 não deve considerar completo o ensaio?

## 8. Diário de implementação da política por serviço

### 8.1 Perfis e decisões de acesso

| Perfil | Ligações iniciadas por clientes para `10.44.30.10` | Modo do exemplo ICMP |
|---|---|---|
| `defendida` · arranque por omissão | HTTP TCP/80 e pedidos de eco ICMP de diagnóstico | `off` |
| `ensaio_telnet` | As mesmas permissões, mais Telnet TCP/23 durante 600 s desde o arranque do processo | `off` |
| `diagnostico_observacao` | As mesmas permissões do perfil defendido | `detect_only` |
| `diagnostico_defesa` | As mesmas permissões do perfil defendido | `enforce` |

As definições de serviço ficam em `politica.json`. Cada perfil seleciona permissões e modos de detetores. Os perfis de diagnóstico mantêm as mesmas regras de serviço. A diferença observável deve vir do modo do detetor. Os ensaios que precisam de uma sessão Telnet legítima têm uma exceção própria. Para comparar a prevenção de exposição Telnet, o perfil defendido veda a porta e emite a ação com `detector=politica` e `attack=telnet_password_sniffing`. A medição relevante é se a sessão se estabelece. [Configuração e perfis](../../firewall/politica.json)

Escolhi 600 s como limite inicial para este laboratório. Quando termina, também deixam de passar os pacotes das sessões Telnet já abertas. O relógio é monotónico. Um relançamento do processo reinicia o prazo e perde o estado de sessões. Voltar ao perfil `defendida` encerra a exceção. O carregador aceita a configuração plana antiga para reproduzir ensaios históricos. O ficheiro distribuído usa perfis explícitos com descarte por omissão. [Seleção por `TP4_PERFIL`](../../README.md#perfis-da-firewall) · [Carregador](../../firewall/politica.py)

### 8.2 Seguir um pacote autorizado e o seu retorno

1. **Confirma o percurso.** O adaptador associa o nome da interface à zona IPv4 e normaliza nomes como `eth0@if12`. A configuração rejeita sub-redes sobrepostas, serviços duplicados, destinos fora da zona, portas e limites inválidos. A política descarta pacotes com zona ou interface desconhecida, endereços incompatíveis ou fragmentação visível. A correspondência entre endereço e zona não autentica um emissor na mesma rede.
2. **Reconhece o fluxo.** Para HTTP, uma abertura TCP elegível propõe uma entrada com IPs e portas. A resposta tem de corresponder à ligação no sentido inverso e à fase esperada do handshake. A entrada é usada durante a transferência de dados e o encerramento. Uma ligação nova iniciada pelo servidor exige regra própria. O ICMP associa pedidos e respostas de eco pelos endereços, identificador e sequência. Uma resposta aceite consome o pedido pendente.
3. **Aplica os controlos por ordem.** Um fluxo vedado pela política é descartado antes de consultar os detetores. Num fluxo elegível, o bloqueio ativo tem precedência. As propostas restritivas em `enforce` podem reduzir a permissão. Para ações de igual prioridade, ganha o nome do detetor primeiro em ordem lexicográfica. `detect_only` pode emitir um alerta e uma proposta `allow` não altera a autorização. Regista os controlos de base que também se aplicam à condição de comparação de cada ensaio.
4. **Confirma após aceitar.** `Motor.decidir()` apenas propõe a transição do estado de retorno. A entrada é guardada depois de `accept()` terminar com sucesso. Um SYN descartado por um detetor ou uma chamada à fila que falhe deixam a tabela sem essa ligação.

[Implementação da política](../../firewall/politica.py) · [Precedência no motor](../../firewall/motor.py) · [Confirmação após o veredito](../../firewall/firewall.py)

### 8.3 Limites de estado

| Estado | Valores iniciais | Comportamento na fronteira |
|---|---|---|
| Ligações TCP e ecos ICMP pendentes | 4096 entradas partilhadas. Handshake 10 s, TCP aberto 120 s de inatividade, fecho 15 s e eco 5 s. | Se a tabela encher, são removidas entradas expiradas. Se continuar cheia, o pedido novo é descartado e o estado já autorizado é preservado. |
| Bloqueios temporários | 256 entradas, até 120 s por bloqueio. | O alvo é a origem observada na zona de entrada. Um alvo, duração ou capacidade inválidos dão `drop` para o pacote atual. O bloqueio termina no prazo e gera `unblock`. Uma proposta `reject` continua a resultar em `drop` enquanto o adaptador não dispuser de rejeição explícita. |
| Acompanhamento de alertas | 1024 entradas, até 120 s de acompanhamento. | Se for preciso abrir espaço, fecha-se a entrada mais antiga. O evento de fecho indica se o motivo foi capacidade, prazo ou fim da condição no detetor. Cada detetor continua responsável pelo seu estado próprio. |
| Detetor ICMP de exemplo | 1024 origens e os últimos `max_pacotes + 1` instantes por origem. | Estes instantes bastam para decidir se o limiar foi ultrapassado. Acima dele, a contagem representa um mínimo. Ao esgotar as origens, o detetor propõe `limit` para uma origem nova sem abrir estado adicional. |
| Agregados de ações | 2048 chaves por janela de ação. | Mantêm-se as chaves existentes e os totais de `traffic_stats`, incluindo os pacotes de chaves novas. A primeira omissão numa janela gera `error`. O ensaio fica sem `final: true` porque o detalhe das ações é parcial. |

Os valores são configuráveis e servem de ponto de partida para a medição na VM. O seguimento TCP cobre o handshake normal e o retorno associado. A inspeção de dados e das anomalias de uma ligação aberta cabe aos detetores. TCP Fast Open com dados no SYN, outros tipos de ICMP, IPv6, UDP e fragmentos visíveis ficam fora das regras implementadas. [Limites](../../firewall/politica.json) · [Contagem e saturação](../../firewall/telemetria.py)

### 8.4 Evidência local e validação na VM

Os testes em memória verificam handshake e retorno HTTP, validação de zonas e metadados, perfil e prazo Telnet, eco ICMP, precedência, confirmação após `accept()`, expiração e saturação das tabelas. A prova de agregados reduz o limite a uma chave e entrega quatro decisões de descarte. O agregado conserva as duas decisões da chave existente, as estatísticas contam quatro descartes e o ensaio fica sem fecho confirmado.

```powershell
python -B -m unittest discover -s tests -v
```

Na altura, ainda faltava confirmar o percurso pela NFQUEUE, o comportamento dos perfis e o efeito sobre o tráfego legítimo. Essas provas na SEED encontram-se abaixo e no guia partilhado. [Testes de política](../../tests/test_politica.py) · [Checklist](CHECKLIST-INFRAESTRUTURA-FIREWALL.md) · [Validação](../firewall/VALIDACAO-FIREWALL.md)

## 9. Auditoria do Compose e do Dockerfile

| Observação | Decisão e razão |
|---|---|
| Os serviços são lançados em segundo plano e os comandos de diagnóstico usam os nomes `tp4-*`. | Retirei `tty` e os nomes de máquina configurados em duplicado. Os nomes dos serviços e dos contentores continuam a servir os comandos e a identificação das duas redes. Usei os comandos em lista e `exec` para lançar o processo que fica em execução após a preparação. |
| Cliente, atacante e servidor instalavam uma rota predefinida para a firewall. | Passei a indicar apenas a sub-rede remota através do respetivo endereço da firewall. O cliente e o atacante usam `10.44.30.0/24 via 10.44.10.254`. O servidor usa `10.44.10.0/24 via 10.44.30.254`. As redes internas e os nomes das bridges continuam a ser necessários para `setup-host.sh`. |
| As capacidades eram adicionadas ao conjunto padrão do Docker. | Na firewall e no cliente, passei a declarar explicitamente as capacidades. A firewall usa `NET_ADMIN` para iptables e NFQUEUE, `NET_RAW` para compatibilidade com iptables-legacy e `DAC_OVERRIDE` para aceder a ficheiros na pasta partilhada da VM que podem pertencer a outro utilizador. O cliente usa `NET_ADMIN` para a rota e `NET_RAW` para o ping de diagnóstico. No servidor retirei `NET_RAW` e preservei as restantes capacidades padrão usadas pelo ambiente Telnet. No contentor atacante retirei a adição redundante de `NET_RAW`, já concedida no conjunto padrão. [Capacidades padrão](https://docs.docker.com/engine/containers/run/#runtime-privilege-and-linux-capabilities) · [Socket usado pelo iptables-legacy](https://raw.githubusercontent.com/rtchack/iptables/master/libiptc/libiptc.c) |
| O contentor da firewall tinha acesso de escrita à pasta do código. | A montagem de `/app` passou a leitura. Continuas a poder editar os ficheiros na VM e reiniciar o contentor. `/logs` conserva a escrita do JSONL. Desativei a geração de bytecode no contentor para evitar escritas na pasta da aplicação. [Montagens em leitura](https://docs.docker.com/engine/storage/bind-mounts/#use-a-read-only-bind-mount) |
| As dependências de compilação eram instaladas na imagem final. | Separei a compilação numa etapa com GCC e cabeçalhos. Na etapa final instalo `libnetfilter-queue1` e copio a extensão NetfilterQueue 1.1.0. Ambas usam a mesma imagem SEED para alinhar a versão do Python e as bibliotecas. O build verifica a presença de `ip`, `iptables` e a importação de NetfilterQueue e Scapy. A imagem base continua a contribuir para o tamanho final. [Build em várias etapas](https://docs.docker.com/build/building/multi-stage/) · [Dependências da extensão](https://raw.githubusercontent.com/oremanj/python-netfilterqueue/v1.1.0/setup.py) |
| A VM das aulas usa o comando legado `docker-compose`. | Conservei a declaração `version: "3.7"` e o `init` da firewall para compatibilidade com esse ambiente. [Formato legado 3.7](https://github.com/docker/cli/blob/master/cli/compose/schema/data/config_schema_v3.7.json) |

Para fechar a auditoria na SEED, validar o Compose e reconstruir a firewall. Depois do arranque e da preparação do host do README, verificar o backend de iptables, as rotas nos dois sentidos, as permissões efetivas e os serviços. O teste HTTP deve aumentar o contador da NFQUEUE. Uma verificação de Telnet deve usar o perfil de ensaio correspondente. A secção 4 tem os comandos de percurso e a checklist mantém a validação de infraestrutura aberta. [Compose](../../docker-compose.yml) · [Dockerfile](../../firewall/Dockerfile) · [Arranque na VM](../../README.md) · [Checklist](CHECKLIST-INFRAESTRUTURA-FIREWALL.md)

**Verificação local.** O YAML e a sintaxe dos comandos foram analisados. Foram confirmados estaticamente os IPs, as rotas, as montagens, as capacidades e o conteúdo da etapa final. Os 31 testes Python passaram. O Docker não estava disponível neste ambiente, pelo que o build, os privilégios efetivos, o tamanho final e a passagem pela NFQUEUE ficam por medir na SEED. Continua também aberta a verificação de que a falha de instalação da regra impede o arranque da firewall. [Script de arranque](../../firewall/start.sh)

## 10. Preparação da validação na VM

- **O contentor instala primeiro `FORWARD DROP`.** Só lança o Python depois de confirmar que a primeira regra da cadeia é a NFQUEUE 0 sem bypass. Se o processo terminar, a regra é verificada novamente antes de cada relançamento. A política de descarte cobre pacotes que cheguem ao fim da cadeia. Um pacote aceite pelo consumidor prossegue para as etapas seguintes do Netfilter. Esta proteção depende de o kernel aceitar a configuração de iptables. [Arranque](../../firewall/start.sh) · [Vereditos NFQUEUE](https://www.netfilter.org/projects/libnetfilter_queue/doxygen/html/group__nfq__verd.html)
- **A saúde verifica a regra e a presença de um leitor.** O Compose chama `start.sh --check`, que procura o leitor da fila 0 em `/proc/net/netfilter/nfnetlink_queue`. O pedido HTTP através da firewall confirma se o leitor está efetivamente a processar tráfego. [Compose](../../docker-compose.yml)
- **As duas regras do host têm etiquetas próprias.** `sudo bash setup-host.sh apply` verifica as duas bridges antes de fazer alterações e desfaz as inserções da execução se houver falha parcial. `status` mostra os contadores. `remove` retira as regras etiquetadas. Se sobrar uma regra antiga sem etiqueta, o script avisa. Nesse caso, rever a regra antiga antes de usar a remoção como prova de isolamento. [Regras do host](../../setup-host.sh)
- **O guião recolhe dados em texto.** Regista revisão, ambiente, capacidades, rotas, estado de saúde e contadores antes e depois de um HTTP legítimo. A recolha lê a configuração e envia o pedido de teste sem alterar regras. Os scripts usam finais de linha LF para correr diretamente na SEED. [Guião de recolha](../../scripts/verificar-vm.sh)

### Primeira ronda na SEED

Executar na raiz do projeto. Se estiveres a copiar os ficheiros sem um commit, guarda também a identificação da cópia testada.

```bash
set -o pipefail
docker-compose config --quiet
docker-compose build firewall
TP4_PERFIL=defendida docker-compose up -d
sudo bash setup-host.sh apply
bash scripts/verificar-vm.sh 2>&1 | tee logs/infraestrutura-vm.txt
```

A evidência deve mostrar as duas rotas pela firewall, a fila 0 com leitor e HTTP 200 com `TP4 servidor OK`. Comparar os contadores de `FORWARD` antes e depois do pedido. Com esta referência guardada, prosseguir para o teste de interrupção do leitor, a falha de escrita, os perfis de serviço e os reinícios. O guião é uma fotografia do funcionamento normal. As provas de falha e de recuperação ficam em ensaios próprios. [Checklist](CHECKLIST-INFRAESTRUTURA-FIREWALL.md)

### Referência de arranque recolhida na SEED

| Evidência | Valor observado |
|---|---|
| Hora e perfil | 30/11/2026, 19:51:39 UTC · `defendida` |
| Cópia distribuída | `TP4.zip`, SHA-256 `b72fea65afb92c212db3a3b736c849102f2d5b6639ee6f9a5bc51cd04c1fdb9e` do ZIP no Windows. A cópia na VM foi extraída sem metadados Git. |
| Ambiente | x86_64 · kernel 5.4.0-54-generic · Docker 19.03.8 · docker-compose 1.27.4 · iptables 1.8.4 legacy |
| Imagem da firewall | `sha256:523beebcc4787ba7b5d19f1c1f311c1a4d22498348debda2d6ddb82e9bf9dc18` |
| Percurso | Duas redes com `internal=true`. Ida via `10.44.10.254`, retorno via `10.44.30.254`. `FORWARD DROP`, primeira regra NFQUEUE 0 e leitor presente. |
| Capacidades efetivas do PID 1 | Cliente `0x3000` (`NET_ADMIN` e `NET_RAW`). Firewall `0x3002` (as duas anteriores e `DAC_OVERRIDE`). Atacante `0xa80435fb`. Servidor `0xa80415fb`, sem o bit `NET_RAW`. |
| Pedido HTTP | `TP4 servidor OK`, HTTP 200 em 0,004676 s. A regra NFQUEUE passou de 0 para 10 pacotes e 811 bytes. A fila reportou zero descartes nas duas leituras. |

O estado do Compose ainda aparecia como `starting` na fotografia inicial. O teste direto da regra e do leitor passou e o HTTP funcionou. Um pedido confirma o percurso e a disponibilidade naquele instante. A medição de capacidade usa uma série de pedidos.

### Prova de interrupção e retoma do leitor na SEED

Em 30/11/2026, no perfil `defendida`, o Compose mostrou a firewall em `Up (healthy)`. O pedido inicial devolveu `TP4 servidor OK`. Após terminar o processo Python com `SIGTERM`, o pedido seguinte falhou com `curl: (28)` ao atingir o limite de 1002 ms. Os pedidos seguintes voltaram a receber `TP4 servidor OK`. Esta sequência confirma a perda e a retoma do serviço quando o leitor da NFQUEUE é interrompido.

Os 1002 ms foram o tempo de espera de um pedido. Os logs Docker com timestamps registaram a saída do Python às 19:56:53,014 UTC, código 143, e a confirmação do novo leitor da fila 0 às 19:56:58,611 UTC. A diferença é de cerca de **5,60 s** e mede o intervalo entre essas duas mensagens. Para medir a duração da indisponibilidade vista pelo cliente, seriam necessários pedidos sucessivos marcados no tempo.

Após `docker-compose restart firewall`, a recolha das 20:01:48 UTC confirmou o mesmo perfil e a mesma imagem, estado `healthy`, `FORWARD DROP` e um leitor ativo na NFQUEUE 0. O pedido recebeu HTTP 200 em 0,005078 s e o contador da regra passou de 0 para 10 pacotes e 811 bytes, com zero descartes reportados pela fila.

Após o reinício completo da VM, a recolha das 20:08:47 UTC confirmou os quatro contentores em execução, o mesmo perfil e a mesma imagem, as duas rotas e as duas regras de bridge recolocadas em `DOCKER-USER`. O Compose ainda mostrava `starting` no início da recolha. O teste direto já confirmou `FORWARD DROP` e um leitor na NFQUEUE 0. O cliente recebeu HTTP 200 em 0,006308 s. O contador da regra passou de 0 para 10 pacotes e 811 bytes, sem descartes reportados pela fila.

### Reaplicação das regras das bridges

Em 30/11/2026, a sequência `setup-host.sh apply`, `apply` e `status` devolveu três listagens iguais de `DOCKER-USER`. Cada listagem mostrou uma regra `tp4:br-tp4-cli` e uma regra `tp4:br-tp4-srv`. Cada regra conservou os seus 10 pacotes e 811 bytes. A regra `RETURN` também permaneceu na listagem. A reaplicação preservou as regras existentes sem as duplicar ou repor os contadores.

Num teste de reversão na mesma sessão, `remove` deixou só a regra `RETURN` em `DOCKER-USER`. O `apply` de reposição restaurou uma regra etiquetada por bridge. Os contadores das regras novas começavam a zero. Depois da reposição, o pedido HTTP do cliente recebeu `TP4 servidor OK`. O teste mede a remoção e a reposição das regras e a conectividade restaurada. A confirmação do isolamento com a monitorização ligada fica para a integração.

### Política defendida no percurso real

Em 30/11/2026, o cliente obteve HTTP e recebeu 3 de 3 respostas ICMP de `10.44.30.10`, com latência média de 4,034 ms. A abertura de uma ligação TCP a `10.44.30.10:23` terminou ao fim de 3 s com código 124. Às 21:08:18,139 UTC, o JSONL registou `enforcement` com `detector=politica`, `decision=drop`, `attack=telnet_password_sniffing` e destino TCP/23. A estatística das 21:08:22,902 UTC contou um descarte com o mesmo rótulo. O registo demonstra a prevenção de acesso ao serviço neste percurso e explica o timeout.

Na mesma sessão, a firewall foi recriada com `ensaio_telnet` e passou a verificação de regra e leitor. A mesma tentativa TCP/23 devolveu `TCP/23: ligação estabelecida` antes do limite de 3 s. O comando de reposição recriou a firewall com `defendida`. Os ensaios validaram o acesso TCP à porta Telnet nos dois perfis, sem enviar credenciais.

### Dois ensaios consecutivos na SEED

Em 30/11/2026, foi publicado cada ID por substituição do ficheiro `trial_atual`, com regresso a `sem-ensaio` e espera pelo fecho antes de iniciar o ensaio seguinte. O HTTP de `T91-benign-baseline-1` devolveu `TP4 servidor OK` e fechou às 21:18:05,993 UTC com `allow: 10`. O ping de `T92-benign-baseline-2` recebeu uma resposta em 2,26 ms e fechou às 21:18:07,292 UTC com `allow: 2`, correspondentes ao pedido e à resposta. Os dois fechos tinham `final: true` e `by_attack` vazio. Foi validada a atribuição e o fecho no produtor da firewall. A leitura pelo executor e pelo dashboard da Pessoa 5 é uma prova de integração separada.

### Falha e recuperação do JSONL na SEED

Em 30/11/2026, já em `sem-ensaio`, o caminho `logs/eventos.jsonl` foi temporariamente substituído por uma ligação a um diretório, com o ficheiro original guardado para reposição. O escritor registou `IsADirectoryError` às 21:20:47,420 UTC. A última escrita bem-sucedida constava às 21:20:42,404 UTC. O cliente deu timeout ao fim de 2002 ms. Após repor o ficheiro, o HTTP voltou a devolver `TP4 servidor OK` e surgiu um evento `error` de recuperação no JSONL às 21:20:54,196 UTC.

Os **6,776 s** são o intervalo entre a deteção da falha de escrita e o instante registado no evento de recuperação. Os **2002 ms** são a duração de um pedido sem resposta. A classificação de um ensaio incompleto pelo coletor continua pendente e exige uma repetição com um ID ativo.

### Indisponibilidade HTTP observada pelo cliente

Em 30/11/2026, 18 sondas HTTP foram iniciadas em sequência na VM SEED, com timeout de 0,8 s e pausa de 0,4 s após cada sonda. O último HTTP 200 antes da interrupção terminou às 22:08:32,840 UTC. A marca de envio de `SIGTERM` ao leitor foi às 22:08:33,102 UTC. As quatro sondas seguintes devolveram `HTTP=000` e `curl=28`. A primeira resposta após a falha foi observada às 22:08:38,732 UTC. As nove sondas seguintes também receberam HTTP 200.

O tempo até à primeira resposta observada foi **5,630 s** desde a marca de envio do sinal e **5,892 s** desde a última resposta antes da interrupção. A precisão está limitada pela cadência das sondas e pelo tempo de execução de `docker exec`. Esta medição complementa os 5,60 s entre as mensagens de paragem e relançamento do leitor na prova anterior.

### Referência de carga HTTP ligeira na SEED

Em 30/11/2026, no perfil `defendida`, o cliente fez 30 pedidos HTTP sequenciais com 0,2 s de pausa e timeout de 2 s. A recolha foi feita para `logs/capacidade-http.txt` na VM.

| Medida | Resultado |
|---|---|
| Sucesso HTTP | 30 de 30 respostas HTTP 200, 100% |
| Latência observada pelo `curl` | Média de 2,910 ms, mediana de 2,685 ms, mínimo de 2,081 ms e máximo de 5,908 ms |
| NFQUEUE 0 | A sequência avançou de 100 para 400. Os contadores de descarte na fila e de entrega ao processo ficaram ambos em zero. |
| Recursos da firewall | Uma amostra de `docker stats` durante o ensaio registou 1,15% de CPU e 25,87 MiB de memória, 0,66% do limite indicado. |
| JSONL | Aumentou de 265713 para 266057 bytes, um crescimento de 344 bytes no intervalo de recolha. |

O teste estabelece uma referência de tráfego legítimo com carga ligeira. A amostra de recursos é pontual e o crescimento do JSONL inclui as janelas periódicas produzidas no intervalo. As medições de capacidade máxima ou de tráfego concorrente exigem um ensaio dedicado.
