"""Limita novas admissões TCP pela pressão de handshakes pendentes."""

from politica import positivo

from .base import Deteccao, Detetor


class SynFlooding(Detetor):
    nome = "syn_flooding"
    ataque = nome

    def __init__(self, config):
        super().__init__(config)
        self.max_origem = positivo(config["max_pendentes_origem"],
                                   "max_pendentes_origem", inteiro=True)
        self.max_servico = positivo(config["max_pendentes_servico"],
                                    "max_pendentes_servico", inteiro=True)
        if self.max_origem > self.max_servico:
            raise ValueError("O limite SYN por origem deve caber no limite por serviço")
        self.silencio_s = positivo(config["silencio_s"], "silencio_s")
        self.ultimo_excesso = {}

    def analisar(self, ctx):
        if ctx.pendentes_syn is None:
            return None

        por_origem, por_servico = ctx.pendentes_syn
        if por_origem < self.max_origem and por_servico < self.max_servico:
            return None

        tcp = ctx.ip.payload
        servico = f"{ctx.ip.dst}:{tcp.dport}"
        self.ultimo_excesso[servico] = ctx.tempo_mono
        return Deteccao(
            detetor=self.nome,
            ataque=self.ataque,
            motivo=f"limite de handshakes TCP pendentes em {servico}",
            acao="limit",
            contadores={
                "pendentes_origem": por_origem,
                "pendentes_servico": por_servico,
                "limite_origem": self.max_origem,
                "limite_servico": self.max_servico,
            },
            nova=None,
            alerta_alvo=servico,
        )

    def limpar(self, agora):
        terminados = [servico for servico, ultimo in self.ultimo_excesso.items()
                      if agora - ultimo >= self.silencio_s]
        for servico in terminados:
            del self.ultimo_excesso[servico]
        return terminados
