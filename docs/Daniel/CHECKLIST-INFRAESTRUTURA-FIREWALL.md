# Checklist de Infraestrutura e Firewall

**TP4 · Pessoa 1** · [Plano pessoal e diário de decisões](PLANO-PESSOAL-INFRAESTRUTURA-FIREWALL.md) · [Validação da firewall](../firewall/VALIDACAO-FIREWALL.md) · [Plano da equipa](../PLANO-TP4.md) · [Contrato de eventos](../contrato-eventos.md)

Usa esta lista para acompanhar o trabalho. Marca `[x]` quando tiveres verificado o critério indicado e acrescenta junto da tarefa a data, o ambiente e a referência ao teste, ensaio ou revisão. Se surgir trabalho novo, acrescenta uma caixa `[ ]` na fase respetiva e descreve como saberás que ficou resolvido. Se uma alteração invalidar uma verificação anterior, reabre a tarefa e regista o motivo.

## 1. Primeiras correções no Windows

- [x] **Reproduzir os dois defeitos com testes de regressão.** Antes da correção, os testes mostraram um evento de ação a representar um de três pacotes limitados e contagens que saíam do ensaio correto.
- [x] **Publicar todas as ações pendentes, mesmo em silêncio.** O caso dos 23 pedidos ICMP registou 20 permissões, três limitações e um alerta. O agregado representou os três pacotes e conservou a hora da primeira ação.
- [x] **Fechar cada janela sob o ensaio correto.** O teste A → B → `sem-ensaio` confirmou uma unidade por ensaio e o respetivo `final: true`. Os eventos tardios de fim de alerta e de bloqueio mantiveram o ID de abertura.

**Evidência dos três pontos.** Oito testes locais passaram com `python -B -m unittest discover -s tests -v`. [Testes](../../tests/test_telemetria.py) · [Diário de implementação](PLANO-PESSOAL-INFRAESTRUTURA-FIREWALL.md#6-diário-de-implementação-dos-três-primeiros-passos)

## 2. Motor, vereditos e falhas de telemetria

- [x] **Separar decidir, aplicar e registar.** A fila simulada confirmou que o adaptador devolve um único veredito e regista a ação aplicada. A falha de escrita após aceitar preserva o veredito e a falha de decisão descarta antes do registo.
- [x] **Tratar a indisponibilidade do JSONL.** No Windows, foi demonstrada a suspensão de novas permissões, o diagnóstico em `stderr` e a retoma após gravar um evento de recuperação. O ensaio parcial fica sem `final: true`.

**Evidência local.** Os 16 testes passaram, incluindo a recuperação com ficheiro real. [Testes](../../tests/test_telemetria.py) · [Diário de decisões](PLANO-PESSOAL-INFRAESTRUTURA-FIREWALL.md#7-diário-de-implementação-do-motor-vereditos-e-falhas-de-telemetria)

## 3. Política por serviço

- [x] **Definir os perfis de política.** A configuração inclui o perfil defendido, a exceção Telnet e dois perfis de diagnóstico com as mesmas permissões em modos diferentes.
- [x] **Implementar as permissões e o retorno.** Os testes locais confirmam HTTP, eco ICMP, bloqueio de ligações novas iniciadas pelo servidor e `drop` por omissão no perfil defendido.
- [x] **Definir a precedência dos controlos.** O teste local verifica conflito e desempate, `detect_only` e `enforce`, e confirma que uma proposta `allow` não abre Telnet quando está vedado.
- [x] **Validar configuração e âmbito das ações.** Os testes cobrem configuração inválida, metadados em falta, descarte, limitação e expiração de bloqueios. Uma proposta `reject` continua a ter o veredito e registo `drop`.
- [x] **Limitar o estado em memória.** Os testes cobrem expiração e saturação das tabelas de ligações, alertas, bloqueios, agregados e do detetor de exemplo.

**Evidência no Windows.** A prova do tráfego e dos eventos na NFQUEUE continua na secção 4. [Testes de política](../../tests/test_politica.py) · [Diário de decisões](PLANO-PESSOAL-INFRAESTRUTURA-FIREWALL.md#8-diário-de-implementação-da-política-por-serviço)

## 4. Infraestrutura e verificação na VM SEED

- [x] **Auditar o Compose e o Dockerfile.** O YAML, a sintaxe dos comandos e a separação das dependências de compilação foram verificados localmente. **Sem VM para a auditoria estática.** O build real faz parte da referência de arranque na VM. [Decisões da auditoria](PLANO-PESSOAL-INFRAESTRUTURA-FIREWALL.md#9-auditoria-do-compose-e-do-dockerfile)

- [x] **Preparar o arranque, a reversão das bridges e a recolha de evidência.** Testes com comandos simulados verificam a falha de instalação, a ausência de leitor, a reversão parcial e a repetição do script. **Sem VM para esta implementação.** [Diário de decisões](PLANO-PESSOAL-INFRAESTRUTURA-FIREWALL.md#10-preparação-da-validação-na-vm)

- [x] **Registar a referência de arranque.** Em 30/11/2026, a cópia do ZIP arrancou na VM SEED com quatro contentores e o perfil `defendida`. O pedido do cliente recebeu HTTP 200. [Ambiente e identificação da cópia](PLANO-PESSOAL-INFRAESTRUTURA-FIREWALL.md#referência-de-arranque-recolhida-na-seed)
- [x] **Provar o percurso de ida e volta.** Na VM SEED, as rotas e os contadores confirmaram o percurso. O contador da NFQUEUE subiu de 0 para 10 e o mesmo pedido HTTP deu sucesso → timeout com o leitor interrompido → sucesso após a recuperação. [Prova de interrupção e retoma](PLANO-PESSOAL-INFRAESTRUTURA-FIREWALL.md#prova-de-interrupção-e-retoma-do-leitor-na-seed)
- [ ] **Verificar o isolamento e os privilégios.** Rever `DOCKER-USER` na VM e `FORWARD` no contentor. Confirmar que gestão e monitorização não encaminham entre zonas. Documentar os privilégios efetivos e verificar que a preparação das bridges pode ser repetida e revertida sem duplicar regras. **Preparação no Windows, validação na VM SEED.** Podes rever o Compose e o script localmente. As regras e capacidades efetivas são verificadas na VM.
  - [x] **Rever as zonas e as capacidades da topologia base.** A SEED mostrou ambas as redes internas, as rotas via firewall e as máscaras de capacidades dos quatro contentores. [Referência de arranque](PLANO-PESSOAL-INFRAESTRUTURA-FIREWALL.md#referência-de-arranque-recolhida-na-seed)
  - [x] **Reaplicação e reversão verificadas na SEED.** Duas aplicações consecutivas deixaram uma regra por bridge. A remoção deixou a regra `RETURN`, a reposição restaurou apenas as duas regras TP4 e o cliente voltou a receber `TP4 servidor OK`. [Evidência](PLANO-PESSOAL-INFRAESTRUTURA-FIREWALL.md#reaplicação-das-regras-das-bridges)
  - [ ] **Confirmar o isolamento com a monitorização ligada.** Verificar na VM SEED que a gestão e a monitorização respeitam a separação das zonas.
- [x] **Tornar a prontidão verificável.** A verificação de saúde testa a regra de encaminhamento e a presença do leitor da fila. A falha de instalação produziu um erro explícito e impediu o arranque do Python no teste simulado no Windows.
  - [x] **Prontidão normal observada na SEED.** O teste direto confirmou a regra e o leitor da NFQUEUE. O Compose mostrou `Up (healthy)`.
- [x] **Demonstrar falha e recuperação.** **Verificado na VM SEED.** O HTTP passou antes e depois da interrupção do leitor e deu timeout durante a falha. Os logs registaram cerca de 5,60 s até o Python voltar a escutar. O HTTP e a NFQUEUE voltaram a funcionar após reiniciar o contentor e após reiniciar a VM e voltar a aplicar a preparação das bridges. [Prova de interrupção e retoma](PLANO-PESSOAL-INFRAESTRUTURA-FIREWALL.md#prova-de-interrupção-e-retoma-do-leitor-na-seed)
- [x] **Medir a indisponibilidade HTTP durante a interrupção do leitor.** Na SEED, quatro pedidos sucessivos deram timeout e o primeiro HTTP 200 foi observado 5,630 s após a marca de envio de `SIGTERM`. As sondas usaram timeout de 0,8 s e uma pausa de 0,4 s entre pedidos. [Evidência](PLANO-PESSOAL-INFRAESTRUTURA-FIREWALL.md#indisponibilidade-http-observada-pelo-cliente)
- [x] **Validar a falha e a recuperação do JSONL na VM.** O destino deixou de aceitar escritas, o cliente recebeu timeout, o diagnóstico incluiu a causa e o HTTP voltou após a reposição do ficheiro. O JSONL registou um evento de recuperação. [Evidência](PLANO-PESSOAL-INFRAESTRUTURA-FIREWALL.md#falha-e-recuperação-do-jsonl-na-seed)
- [ ] **Validar a classificação de um ensaio incompleto pelo coletor.** **VM SEED com a Pessoa 5.** Produzir uma lacuna com um ensaio ativo e confirmar que o coletor sinaliza o resultado como incompleto. O teste em `sem-ensaio` comprovou a recuperação do produtor.
- [x] **Validar a política e os eventos no percurso real.** Na VM SEED, HTTP e ICMP passaram, TCP/23 teve o comportamento previsto nos dois perfis e o JSONL refletiu o descarte no perfil defendido. Dois ensaios consecutivos fecharam com IDs e contagens distintos.
  - [x] **Validar o perfil `defendida` na SEED.** HTTP respondeu, o ping recebeu 3 de 3 respostas e TCP/23 deu timeout. O JSONL atribuiu um descarte à política e a estatística contou o mesmo descarte. [Evidência](PLANO-PESSOAL-INFRAESTRUTURA-FIREWALL.md#política-defendida-no-percurso-real)
  - [x] **Validar a exceção `ensaio_telnet` na SEED e repor `defendida`.** O cliente estabeleceu a ligação TCP/23 e o comando de reposição recriou a firewall com o perfil defendido. [Evidência](PLANO-PESSOAL-INFRAESTRUTURA-FIREWALL.md#política-defendida-no-percurso-real)
  - [x] **Validar dois ensaios consecutivos na SEED.** `T91-benign-baseline-1` fechou com 10 permissões para HTTP e `T92-benign-baseline-2` com duas para o ping. Ambos tiveram `final: true` e contagens sem ataques. [Evidência](PLANO-PESSOAL-INFRAESTRUTURA-FIREWALL.md#dois-ensaios-consecutivos-na-seed)
- [x] **Medir o efeito de uma carga HTTP ligeira.** Na SEED, 30 de 30 pedidos receberam HTTP 200, com média de 2,910 ms e sem descartes na NFQUEUE. A amostra de recursos e o crescimento do JSONL estão no diário. A capacidade máxima exigiria um ensaio com carga crescente. [Evidência](PLANO-PESSOAL-INFRAESTRUTURA-FIREWALL.md#referência-de-carga-http-ligeira-na-seed)

## 5. Integração, entrega e demonstração

- [ ] **Validar a versão do contrato com a Pessoa 5.** Confirmar que o leitor interpreta os cinco tipos de eventos da firewall, agrega pelo `trial_id` e distingue um fecho, uma janela vazia e dados ausentes. Guardar a versão e a revisão testadas. **Pessoas 1 e 5.** Alinham a versão do contrato. A Pessoa 1 pode correr o teste assim que tiver o coletor da Pessoa 5.
- [ ] **Conferir as sondas e a recuperação da monitorização.** Usar uma sonda do lado do cliente e verificar como o dashboard mostra disponibilidade, ações e resultado. Confirmar que a falha do dashboard com escrita local saudável mantém a firewall a decidir e que a recolha recupera. **Pessoa 1, com os ficheiros da Pessoa 5.** A configuração das sondas, da recolha e do dashboard é necessária para testar a instalação final.
- [ ] **Integrar os detetores com os colegas.** Verificar as propostas e os vereditos, a expiração e a continuidade de um fluxo legítimo. Desativar o detetor de exemplo nos perfis dos cenários das aulas. **Pessoa 1 e o responsável de cada detetor.** Pessoa 2 para SYN Flood e ICMP Spoofing. Pessoa 3 para TCP RST e Session Hijacking. Pessoa 4 para Sniff and Spoof, Sniffing Telnet e Reverse Shell. A Pessoa 1 pode integrar cada conjunto assim que o código estiver disponível.
- [ ] **Guardar a evidência da Pessoa 1 por ensaio.** Juntar revisão, perfil, contadores, medições do serviço e limitações observadas. Referenciar no relatório as condições comparadas e as repetições, incluindo as que tiveram resultados inesperados. **Pessoa 1.** Pode organizar já a evidência recolhida e acrescentar a dos ensaios integrados quando forem feitos.
- [ ] **Reproduzir e preparar a demonstração.** Pedir a outra pessoa que arranque uma cópia limpa e reproduza um fluxo permitido, um bloqueio e uma recuperação. Atualizar o README, o diagrama implantado e o relatório com a contribuição individual e a validação do uso de IA. **Pessoa 1 para preparar e qualquer colega das Pessoas 2 a 5 para a reprodução independente.**
