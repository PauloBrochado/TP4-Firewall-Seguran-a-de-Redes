# TP4 · Afonso (Pessoa 2)

## SYN Flood

A firewall conta os handshakes TCP pendentes por origem e por serviço. Em `defendida`, descarta novos SYN de abertura quando já existem 8 handshakes pendentes da mesma origem ou 64 para o serviço. Os handshakes já admitidos podem continuar. Um estado pendente expira após 10 segundos por omissão. Em `p2_observacao`, o detetor regista o alerta sem aplicar a limitação. [Detetor SYN Flood](../../firewall/detetores/syn_flooding.py) · [Configuração](../../firewall/politica.json)

Na SEED, foram enviados 20 SYN em cada perfil enquanto a sonda fazia 10 pedidos HTTP. Ambos os perfis registaram um alerta, os 10 pedidos devolveram HTTP 200 e os contadores de perda da NFQUEUE ficaram a zero.

| Perfil | SYN descartados pelo detetor | HTTP 200 | Latência média HTTP |
|---|---:|---:|---:|
| `p2_observacao` | 0 | 10/10 | 12,617 ms |
| `defendida` | 12 | 10/10 | 4,938 ms |

Houve uma execução por perfil. Estes valores descrevem o que se observou e são insuficientes para atribuir a diferença de latência à defesa. [Evidência SYN](../../scripts/evidencia-syn-p2.tar.gz)

**Limite de cobertura.** O contador por origem assume origens estáveis. Num SYN flood com origens falsificadas e aleatórias, cada segmento parece vir de uma origem nova com um só handshake pendente, pelo que o limite por origem deixa de distinguir o ataque; aí só o limite por serviço (64) trava a saturação e, ao ser atingido, pode recusar também aberturas legítimas ao mesmo serviço. A defesa é ainda aplicacional: corre no percurso NFQUEUE→Python, por isso protege o backlog do serviço, mas não impede a saturação da própria firewall sob taxas muito elevadas de pacotes.

## ICMP Spoofing

A firewall verifica se a origem IPv4 declarada é compatível com a rede da interface de entrada. Quando deteta ICMP de origem incompatível, a política base descarta o pacote. Em `defendida`, o descarte é atribuído ao detetor `icmp_spoofing`. Em `p2_observacao`, o detetor regista o alerta e o descarte é atribuído à política base. A verificação de zona pode deixar passar uma origem falsificada dentro da própria sub-rede. [Detetor ICMP Spoofing](../../firewall/detetores/icmp_spoofing.py)

Na SEED, cada perfil registou um alerta e descartou os três pedidos com origem incompatível. A captura no servidor registou zero pacotes dessa origem e o ping legítimo obteve três respostas em três pedidos nos dois perfis. [Evidência ICMP](../../scripts/evidencia-icmp-p2.tar.gz)

| Perfil | Descarte atribuído a | Pacotes descartados | Ping legítimo |
|---|---|---:|---:|
| `p2_observacao` | Política base | 3 | 3/3 |
| `defendida` | Detetor `icmp_spoofing` | 3 | 3/3 |

### Proteção da origem dentro da rede dos clientes

A proteção no host complementa o detetor acima. À entrada de `br-tp4-cli`, valida os endereços de origem da rede dos clientes pela porta real da bridge. Com a regra ativa, um pacote que declare o IP do cliente e entre pela porta do atacante é descartado antes de chegar à firewall Python. O host incrementa o contador da regra de descarte e regista ocorrências no log do kernel com o prefixo `TP4 origem IPv4`. Esta regra aplica-se a origens IPv4 da rede dos clientes. [Guião de proteção](../../scripts/proteger-origem-tp4.sh)

Na VM SEED, com o Compose a correr e o comando `nft` disponível, aplica a regra e verifica o tráfego legítimo:

```bash
sudo bash scripts/proteger-origem-tp4.sh apply
docker exec tp4-cliente ping -c 3 -W 1 10.44.30.10
sudo bash scripts/proteger-origem-tp4.sh status
sudo journalctl -k -g 'TP4 origem IPv4'
```

Reaplica a proteção depois de recriar um dos três contentores ligados à bridge dos clientes ou de reiniciar a VM. A reaplicação resolve as portas atuais e reinicia o contador da regra.

O ensaio `ensaiar-spoof-intra-p2.sh` automatiza esta validação: o atacante falsifica o IP do cliente dentro da bridge, e o guião compara o percurso sem e com a regra e confirma o ping legítimo. [Guião do ensaio](../../scripts/ensaiar-spoof-intra-p2.sh) · [Origem falsificada](../../scripts/spoof-intra-p2.py)

Na SEED, em 23/12/2026 (ensaio `P2-SPOOF-INTRA-20261223T000846Z-26661`, nftables v0.9.3), o atacante `10.44.10.20` falsificou o IP do cliente `10.44.10.10` dentro da bridge dos clientes. Sem a regra, os três pedidos chegaram ao servidor. Com a regra ativa, zero pedidos chegaram e o contador de descarte marcou três. O ping legítimo manteve três respostas em três pedidos, com RTT médio de 2,658 ms. Isto fecha o caso que a verificação de zona da firewall Python deixa passar: uma origem falsificada dentro da própria sub-rede.

| Condição | Pedidos falsificados no servidor | Contador de descarte | Ping legítimo |
|---|---:|---:|---:|
| Sem a regra | 3 | — | 3/3 |
| Com a regra | 0 | 3 | 3/3 |

## Testes e evidência

Na raiz do projeto na SEED, com o contentor `tp4-firewall` criado, os testes executam-se num contentor sem rede.

```bash
bash scripts/testar-p2-em-memoria.sh syn
bash scripts/testar-p2-em-memoria.sh icmp
```

Os arquivos de evidência reúnem a configuração, a sonda e os eventos JSONL por `trial_id`. O arquivo ICMP inclui também a captura do lado do servidor. O checklist contém os IDs, os resultados detalhados e as notas para a integração com a Pessoa 5. [Checklist da Pessoa 2](CHECKLIST-SYN-FLOOD-E-ICMP-SPOOFING.md)
