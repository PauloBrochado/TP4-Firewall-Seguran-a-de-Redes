"""Detetor de TCP Session Hijacking (ataque do TP2, Task 3).

Assinatura: numa sessão TCP, cada seq deve corresponder a um só conteúdo. Se o
atacante injeta um segmento, a firewall acaba por ver dois segmentos do mesmo
sentido com o MESMO seq mas conteúdo DIFERENTE (uma retransmissão legítima
repetiria o conteúdo). Essa colisão é a pegada da injeção.

Ação: marca a ligação como comprometida e descarta o seu tráfego (quarentena).
Nota: a deteção só é possível depois da colisão, ou seja, já depois de o comando
injetado ter passado -> resultado típico "detetado", não "evitado".
"""

from scapy.all import TCP

from politica import positivo

from .base import Deteccao, Detetor

FLAG_SYN = 0x02
FLAG_RST = 0x04
FLAG_FIN = 0x01

# Bytes do payload guardados para comparar conteúdos no mesmo seq.
IMPRESSAO_BYTES = 24


class TcpSessionHijacking(Detetor):
    nome = "tcp_session_hijacking"
    ataque = "tcp_session_hijacking"

    def __init__(self, config):
        super().__init__(config)
        self.expira_s = positivo(config.get("expira_s", 120), "expira_s")
        self.max_fluxos = positivo(config.get("max_fluxos", 4096), "max_fluxos", inteiro=True)
        self.max_seqs = positivo(config.get("max_seqs_por_fluxo", 512),
                                 "max_seqs_por_fluxo", inteiro=True)

        # chave direcional (src,sport,dst,dport) -> {seq: impressao_do_payload}
        self.vistos = {}
        self.ordem = {}
        # ligações canónicas (independentes do sentido) marcadas como comprometidas
        self.comprometidas = set()
        self.ultimo = {}
        self.em_alerta = set()

    @staticmethod
    def _dir(ip, tcp):
        return (ip.src, tcp.sport, ip.dst, tcp.dport)

    @staticmethod
    def _conexao(ip, tcp):
        """Identificador da ligação igual nos dois sentidos."""
        a = (ip.src, tcp.sport)
        b = (ip.dst, tcp.dport)
        return tuple(sorted((a, b)))

    @staticmethod
    def _impressao(tcp):
        carga = bytes(tcp.payload)
        return (len(carga), carga[:IMPRESSAO_BYTES])

    def _deteccao_quarentena(self, conexao, nova):
        return Deteccao(
            detetor=self.nome,
            ataque=self.ataque,
            acao="drop",
            nova=nova,
            severidade="high",
            motivo=("sessão comprometida por injeção (hijacking): "
                    "a descartar o tráfego da ligação"),
            contadores={"conexao": repr(conexao)},
            alerta_alvo=repr(conexao),
        )

    def analisar(self, ctx):
        ip = ctx.ip
        if TCP not in ip:
            return None
        tcp = ip[TCP]

        conexao = self._conexao(ip, tcp)
        self.ultimo[conexao] = ctx.tempo_mono

        # Ligação já marcada: quarentena.
        if conexao in self.comprometidas:
            return self._deteccao_quarentena(conexao, nova=False)

        # Só segmentos com dados (a injeção carrega um comando).
        if not (tcp.flags & (FLAG_SYN | FLAG_RST | FLAG_FIN)) and len(tcp.payload) > 0:
            dir_chave = self._dir(ip, tcp)
            vistos = self.vistos.setdefault(dir_chave, {})
            ordem = self.ordem.setdefault(dir_chave, [])

            seq = int(tcp.seq)
            impressao = self._impressao(tcp)
            anterior = vistos.get(seq)

            if anterior is not None and anterior != impressao:
                # Mesmo seq, conteúdo diferente -> injeção.
                self.comprometidas.add(conexao)
                nova = conexao not in self.em_alerta
                self.em_alerta.add(conexao)
                return Deteccao(
                    detetor=self.nome,
                    ataque=self.ataque,
                    acao="drop",
                    nova=nova,
                    severidade="high",
                    motivo=("segmento injetado: mesmo seq {} com conteúdo diferente "
                            "(dessincronização)".format(seq)),
                    contadores={
                        "seq": seq,
                        "tam_visto": anterior[0],
                        "tam_novo": impressao[0],
                    },
                    alerta_alvo=repr(conexao),
                )

            if anterior is None:
                vistos[seq] = impressao
                ordem.append(seq)
                if len(ordem) > self.max_seqs:
                    del vistos[ordem.pop(0)]

        return None

    def limpar(self, agora):
        """Esquece ligações paradas e fecha os alertas terminados."""
        terminados = []
        for conexao in list(self.ultimo):
            if agora - self.ultimo[conexao] <= self.expira_s:
                continue
            del self.ultimo[conexao]
            self.comprometidas.discard(conexao)
            if conexao in self.em_alerta:
                self.em_alerta.discard(conexao)
                terminados.append(repr(conexao))
            (a_ip, a_porta), (b_ip, b_porta) = conexao
            for dir_chave in ((a_ip, a_porta, b_ip, b_porta),
                              (b_ip, b_porta, a_ip, a_porta)):
                self.vistos.pop(dir_chave, None)
                self.ordem.pop(dir_chave, None)
        if len(self.ultimo) > self.max_fluxos:
            for conexao in sorted(self.ultimo, key=self.ultimo.get)[:-self.max_fluxos]:
                self.ultimo.pop(conexao, None)
                self.comprometidas.discard(conexao)
        return terminados
