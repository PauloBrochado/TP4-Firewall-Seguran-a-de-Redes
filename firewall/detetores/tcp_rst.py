"""Detetor de RST TCP forjado (ataque do TP2, Task 2).

Segue o estado de cada ligação (próximo seq esperado e TTL normal). Quando chega
um RST, considera-o forjado se:
  - o seq não bate exatamente com o esperado (indicador forte, RFC 5961); ou
  - o TTL difere do habitual desse emissor (indicador secundário).

Ação: drop (descarta só o pacote). Nunca "block", porque a origem do RST está
falsificada; ao fazer drop a sessão real sobrevive e o estado não é apagado.
"""

from scapy.all import TCP

from politica import positivo

from .base import Deteccao, Detetor

FLAG_SYN = 0x02
FLAG_RST = 0x04
FLAG_FIN = 0x01


class TcpRst(Detetor):
    nome = "tcp_rst"
    ataque = "tcp_rst"

    def __init__(self, config):
        super().__init__(config)
        self.ttl_tolerancia = config.get("ttl_tolerancia", 3)
        if type(self.ttl_tolerancia) is not int or self.ttl_tolerancia < 0:
            raise ValueError("ttl_tolerancia deve ser um inteiro não negativo")
        self.expira_s = positivo(config.get("expira_s", 120), "expira_s")
        self.max_fluxos = positivo(config.get("max_fluxos", 4096), "max_fluxos", inteiro=True)

        # chave direcional (src, sport, dst, dport) -> estado do sentido
        self.fluxos = {}
        self.em_alerta = set()

    @staticmethod
    def _chave(ip_src, sport, ip_dst, dport):
        return (ip_src, sport, ip_dst, dport)

    @staticmethod
    def _seglen(tcp):
        """Números de sequência que o segmento consome (dados + SYN + FIN)."""
        seglen = len(tcp.payload)
        if tcp.flags & FLAG_SYN:
            seglen += 1
        if tcp.flags & FLAG_FIN:
            seglen += 1
        return seglen

    def _registar_dados(self, ip, tcp, agora):
        """Atualiza o estado com um segmento normal."""
        chave = self._chave(ip.src, tcp.sport, ip.dst, tcp.dport)
        fluxo = self.fluxos.get(chave)
        if fluxo is None:
            if len(self.fluxos) >= self.max_fluxos:
                return
            fluxo = self.fluxos[chave] = {"next_seq": None, "ttl": ip.ttl, "visto": agora}

        prox = int(tcp.seq) + self._seglen(tcp)
        if fluxo["next_seq"] is None or prox > fluxo["next_seq"]:
            fluxo["next_seq"] = prox
        fluxo["ttl"] = int(ip.ttl)
        fluxo["visto"] = agora

    def _verificar_rst(self, ip, tcp):
        """Decide se um RST é legítimo ou forjado. Devolve uma Deteccao ou None."""
        chave = self._chave(ip.src, tcp.sport, ip.dst, tcp.dport)
        fluxo = self.fluxos.get(chave)

        contadores = {"rst_seq": int(tcp.seq), "rst_ttl": int(ip.ttl)}

        if fluxo is None:
            # Sem estado deste sentido não há como validar pelo seq -> deixa passar.
            return None

        esperado = fluxo["next_seq"]
        contadores["seq_esperado"] = esperado
        contadores["ttl_fluxo"] = fluxo["ttl"]

        motivos = []
        if esperado is not None and int(tcp.seq) != int(esperado):
            motivos.append("seq do RST não bate (esperado {}, veio {})".format(esperado, int(tcp.seq)))
        if abs(int(ip.ttl) - int(fluxo["ttl"])) > self.ttl_tolerancia:
            motivos.append("TTL anómalo (fluxo={}, RST={})".format(fluxo["ttl"], int(ip.ttl)))

        if not motivos:
            return None  # RST legítimo

        # RST forjado: não apagamos o estado, para a sessão real sobreviver.
        nova = chave not in self.em_alerta
        self.em_alerta.add(chave)
        return Deteccao(
            detetor=self.nome,
            ataque=self.ataque,
            acao="drop",
            nova=nova,
            severidade="high",
            motivo="RST forjado: " + "; ".join(motivos),
            contadores=contadores,
            alerta_alvo=repr(chave),
        )

    def analisar(self, ctx):
        ip = ctx.ip
        if TCP not in ip:
            return None
        tcp = ip[TCP]

        if tcp.flags & FLAG_RST:
            return self._verificar_rst(ip, tcp)

        self._registar_dados(ip, tcp, ctx.tempo_mono)
        return None

    def limpar(self, agora):
        """Esquece ligações paradas e devolve as chaves dos alertas terminados."""
        terminados = []
        for chave in list(self.fluxos):
            if agora - self.fluxos[chave]["visto"] > self.expira_s:
                del self.fluxos[chave]
                if chave in self.em_alerta:
                    self.em_alerta.discard(chave)
                    terminados.append(repr(chave))
        return terminados
