# TP4 · Afonso (Pessoa 2)

## SYN Flood

A firewall conta os handshakes TCP pendentes por origem e por serviço. Em `defendida`, descarta novos SYN de abertura quando já existem 8 handshakes pendentes da mesma origem ou 64 para o serviço. Os handshakes já admitidos podem continuar. Um estado pendente expira após 10 segundos por omissão. Em `p2_observacao`, o detetor regista o alerta sem aplicar a limitação. [Detetor SYN Flood](../../firewall/detetores/syn_flooding.py) · [Configuração](../../firewall/politica.json)

Na SEED, foram enviados 20 SYN em cada perfil enquanto a sonda fazia 10 pedidos HTTP. Ambos os perfis registaram um alerta, os 10 pedidos devolveram HTTP 200 e os contadores de perda da NFQUEUE ficaram a zero.

| Perfil | SYN descartados pelo detetor | HTTP 200 | Latência média HTTP |
|---|---:|---:|---:|
| `p2_observacao` | 0 | 10/10 | 12,617 ms |
| `defendida` | 12 | 10/10 | 4,938 ms |

Houve uma execução por perfil. Estes valores descrevem o que se observou e são insuficientes para atribuir a diferença de latência à defesa. [Evidência SYN](../../scripts/evidencia-syn-p2.tar.gz)

## ICMP Spoofing

A firewall verifica se a origem IPv4 declarada é compatível com a rede da interface de entrada. Quando deteta ICMP de origem incompatível, a política base descarta o pacote. Em `defendida`, o descarte é atribuído ao detetor `icmp_spoofing`. Em `p2_observacao`, o detetor regista o alerta e o descarte é atribuído à política base. A verificação de zona pode deixar passar uma origem falsificada dentro da própria sub-rede. [Detetor ICMP Spoofing](../../firewall/detetores/icmp_spoofing.py)

Na SEED, cada perfil registou um alerta e descartou os três pedidos com origem incompatível. A captura no servidor registou zero pacotes dessa origem e o ping legítimo obteve três respostas em três pedidos nos dois perfis. [Evidência ICMP](../../scripts/evidencia-icmp-p2.tar.gz)

| Perfil | Descarte atribuído a | Pacotes descartados | Ping legítimo |
|---|---|---:|---:|
| `p2_observacao` | Política base | 3 | 3/3 |
| `defendida` | Detetor `icmp_spoofing` | 3 | 3/3 |

## Testes e evidência

Na raiz do projeto na SEED, com o contentor `tp4-firewall` criado, os testes executam-se num contentor sem rede.

```bash
bash scripts/testar-p2-em-memoria.sh syn
bash scripts/testar-p2-em-memoria.sh icmp
```

Os arquivos de evidência reúnem a configuração, a sonda e os eventos JSONL por `trial_id`. O arquivo ICMP inclui também a captura do lado do servidor. O checklist contém os IDs, os resultados detalhados e as notas para a integração com a Pessoa 5. [Checklist da Pessoa 2](CHECKLIST-SYN-FLOOD-E-ICMP-SPOOFING.md)
