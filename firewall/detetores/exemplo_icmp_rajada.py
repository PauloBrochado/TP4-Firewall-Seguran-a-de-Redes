"""Detetor de EXEMPLO (nao e um ataque das aulas).

Serve de modelo para os detetores verdadeiros. Mostra o padrao mais comum:
um contador deslizante por origem (rolling counter) numa janela temporal.

  Indicador : mais de max_pacotes ICMP echo request da mesma origem em janela_s segundos
  Resposta  : limit (descarta so os pacotes em excesso, o resto passa)
  Fim       : o alerta termina quando a contagem na janela volta ao limite ou abaixo
"""

from collections import deque

from scapy.all import ICMP

from politica import positivo

from .base import Deteccao, Detetor

ECHO_REQUEST = 8


class ExemploIcmpRajada(Detetor):
    nome = "exemplo_icmp_rajada"
    ataque = "exemplo_icmp_rajada"

    def __init__(self, config):
        super().__init__(config)
        self.janela = positivo(config["janela_s"], "janela ICMP")
        self.maximo = config["max_pacotes"]
        if type(self.maximo) is not int or self.maximo < 0:
            raise ValueError("max_pacotes deve ser um inteiro não negativo")
        self.max_origens = positivo(config.get("max_origens", 1024), "max_origens", inteiro=True)
        self.historico = {}                   # origem -> últimos max_pacotes + 1 instantes
        self.em_alerta = set()                # origens com alerta ativo

    def _esquecer_antigos(self, fila, agora):
        while fila and fila[0] < agora - self.janela:
            fila.popleft()

    def analisar(self, ctx):
        ip = ctx.ip
        if ICMP not in ip or ip[ICMP].type != ECHO_REQUEST:
            return None

        src = ip.src
        fila = self.historico.get(src)
        if fila is None:
            if len(self.historico) >= self.max_origens:
                return Deteccao(self.nome, self.ataque, "limite de origens monitorizadas",
                                "limit", {"max_origens": self.max_origens}, nova=False)
            fila = self.historico[src] = deque(maxlen=self.maximo + 1)
        self._esquecer_antigos(fila, ctx.tempo_mono)
        fila.append(ctx.tempo_mono)

        if len(fila) <= self.maximo:
            return None

        nova = src not in self.em_alerta
        self.em_alerta.add(src)
        return Deteccao(
            detetor=self.nome,
            ataque=self.ataque,
            acao="limit",
            nova=nova,
            severidade="low",
            motivo=(f"pelo menos {len(fila)} ICMP echo request de {src} em {self.janela} s "
                    f"(limite {self.maximo})"),
            contadores={
                "echo_requests_na_janela": len(fila),
                "limite": self.maximo,
                "janela_s": self.janela,
            },
        )

    def limpar(self, agora):
        terminados = []
        for src in list(self.historico):
            fila = self.historico[src]
            self._esquecer_antigos(fila, agora)
            if src in self.em_alerta and len(fila) <= self.maximo:
                self.em_alerta.discard(src)
                terminados.append(src)
            if not fila:
                del self.historico[src]
        return terminados
