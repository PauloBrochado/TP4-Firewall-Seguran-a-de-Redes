# Registos da VM SEED para a monitorização

- [eventos-seed-completo.jsonl](eventos-seed-completo.jsonl) reúne o registo
  integral da firewall para testar o coletor e o dashboard. Contém 2 263 eventos
  JSON válidos e 960 bytes nulos após a última linha válida, preservados do
  original. Inclui os fechos dos ensaios `T91-benign-baseline-1` e
  `T92-benign-baseline-2` e um evento de recuperação em `sem-ensaio`.
- [http-interrupcao.txt](http-interrupcao.txt) regista as respostas HTTP,
  os timeouts e a recuperação após a interrupção do leitor da NFQUEUE.
  Serve de referência para as medições da sonda do cliente.

Durante os ensaios, o coletor deve usar o registo que a firewall escreve
em `logs/eventos.jsonl`. O [contrato de eventos](../../docs/contrato-eventos.md)
descreve os campos e os tipos de evento. Os procedimentos e resultados estão
no [registo de validação](../../docs/firewall/VALIDACAO-FIREWALL.md).
