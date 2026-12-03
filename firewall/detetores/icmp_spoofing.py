"""Atribui descartes ICMP com origem incompatível com a zona de entrada."""

from scapy.layers.inet import ICMP

from .base import Deteccao, Detetor


class IcmpSpoofing(Detetor):
    nome = "icmp_spoofing"
    ataque = nome

    def analisar(self, ctx):
        return None

    def analisar_origem_incompativel(self, ctx):
        icmp = ctx.ip.payload
        if not isinstance(icmp, ICMP):
            return None
        return Deteccao(
            detetor=self.nome,
            ataque=self.ataque,
            motivo=f"origem IPv4 incompatível com a zona de entrada {ctx.zona_entrada}",
            acao="drop",
            contadores={"icmp_tipo": icmp.type, "icmp_codigo": icmp.code},
            nova=None,
            alerta_alvo=ctx.zona_entrada,
        )
