# TP4 | Validação de SYN Flood e ICMP Spoofing

Professor,

Sou a Pessoa 2 do grupo do TP4 e fiquei responsável pelos cenários de SYN Flood e ICMP Spoofing. A parte de deteção e defesa está integrada na firewall. Gostava de confirmar que tipo de demonstração em rede é necessário para fechar a minha parte.

## O que já validei na VM SEED

- **SYN Flood.** Comparei os dois perfis na rede da SEED, com 20 segmentos SYN enviados por execução. Em `p2_observacao` houve um alerta e zero ações `limit`. Em `defendida` houve um alerta e 12 registos de ação `limit`. Os dois perfis responderam HTTP 200 aos 10 pedidos e tiveram zero descartes na NFQUEUE. A latência média observada foi de 12,617 ms em `p2_observacao` e 4,938 ms em `defendida`, com uma execução por perfil.
- **ICMP Spoofing.** A firewall descarta ICMP com origem incompatível com a rede de entrada. Em memória, confirmei que o descarte é atribuído ao detetor no perfil `defendida` e à política base no perfil `p2_observacao`. A verificação de zona pode deixar passar uma origem falsificada dentro da própria sub-rede.
- **Tráfego legítimo.** Na rede da VM, o ping recebeu 3 respostas em 3 pedidos. No ensaio de referência com o perfil `defendida`, os 10 pedidos HTTP tiveram sucesso, com latência média de 6,728 ms e zero descartes na NFQUEUE.

## O que me falta demonstrar

- **ICMP Spoofing na rede da VM.** Confirmar, com o registo da firewall e a observação do lado do servidor, o que acontece ao ICMP com origem incompatível. O exemplo `spoof.py` da aula está configurado com endereços de outra topologia.

## Perguntas para a entrega

1. A comparação de SYN Flood apresentada é suficiente para a entrega ou são necessárias mais repetições por perfil?
2. Para ICMP Spoofing, é obrigatória a demonstração na rede além dos testes em memória e do ping legítimo? Se for, devemos usar o `spoof.py` da aula ou outro procedimento na topologia do TP4?

Tenho os logs dos testes e da referência HTTP e posso enviá-los, se forem úteis.

Obrigado.
