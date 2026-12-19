"""Defesa contra sniff-and-spoof (TP1, tasks 1.4 e 2.3), com tráfego só em memória.

O ataque (`ataques/sniff_n_spoof.py`) escuta pedidos ICMP echo e forja respostas.
A posição L3 da firewall divide o ataque em dois casos:

  Modo LAN — a resposta forjada fica entre cliente e atacante, na mesma LAN, e
  NÃO atravessa a firewall. A firewall não a vê e não a pode defender (o limite
  é de camada 2: ARP estático, port security). Não há aqui nada que o motor
  decida, por isso este caso não tem teste a este nível — é uma limitação, não
  um bug.

  Modo firewall — o atacante injeta respostas ICMP (type 0) ATRAVÉS da firewall,
  destinadas ao servidor, sem pedido prévio. A política só deixa passar uma
  resposta ICMP que corresponda a um pedido de eco autorizado ainda em aberto;
  uma resposta sem esse estado é descartada. É a defesa de fronteira testada aqui.

Nota de rigor: o motor descarta a resposta forjada como decisão de política
(`detector=politica`, `attack=null`, "resposta ICMP sem pedido autorizado"). O
docstring do script fala de um rótulo `sniff_and_spoof`, mas o evento não o
carrega — a contenção existe, a etiqueta é a da política geral.
"""

import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from scapy.layers.inet import ICMP, IP
from scapy.packet import Raw

FIREWALL = Path(__file__).resolve().parents[1] / "firewall"
sys.path.insert(0, str(FIREWALL))

from detetores import carregar
from detetores.base import Contexto
from motor import Motor
from politica import selecionar_perfil

CLIENTE = "10.44.10.10"
SERVIDOR = "10.44.30.10"
UTC = "2026-11-26T10:00:00.000+00:00"
ENSAIO = "T15-sniff_and_spoof-defended-1"


class TestSniffAndSpoof(unittest.TestCase):
    def setUp(self):
        self.config = json.loads((FIREWALL / "politica.json").read_text(encoding="utf-8"))

    def motor(self, perfil):
        politica = selecionar_perfil(self.config, perfil)
        with patch("motor.time.monotonic", return_value=0):
            return Motor(politica, carregar(politica))

    def contexto(self, carga, instante=0, *, retorno=False, origem=None, destino=None):
        interfaces = ("eth1", "eth0") if retorno else ("eth0", "eth1")
        caminho = ("servidores", "clientes") if retorno else ("clientes", "servidores")
        src, dst = (SERVIDOR, CLIENTE) if retorno else (CLIENTE, SERVIDOR)
        pacote = IP(src=origem or src, dst=destino or dst) / carga
        return Contexto(IP(bytes(pacote)), UTC, instante, *interfaces, *caminho, ENSAIO)

    def decidir(self, motor, carga, instante=0, **opcoes):
        resultado = motor.decidir(self.contexto(carga, instante, **opcoes))
        if resultado.decisao.acao == "allow":
            motor.confirmar(resultado)
        return resultado

    def test_resposta_forjada_sem_pedido_e_descartada(self):
        """Modo firewall: um echo reply sem pedido autorizado cai por política."""
        motor = self.motor("defendida")
        forjada = ICMP(type=0, id=0x4242, seq=0) / Raw(load=b"sniff-and-spoof")
        decisao = self.decidir(motor, forjada).decisao
        self.assertEqual(decisao.acao, "drop")
        self.assertEqual(decisao.detetor, "politica")

    def test_resposta_forjada_nao_aproveita_pedido_legitimo(self):
        """Mesmo com id/seq de um pedido real, a resposta no sentido errado não casa."""
        motor = self.motor("defendida")
        self.assertEqual(self.decidir(motor, ICMP(type=8, id=33, seq=7), 0.1).decisao.acao, "allow")
        # Resposta forjada cliente->servidor (sentido do pedido, não do retorno).
        forjada = ICMP(type=0, id=33, seq=7) / Raw(load=b"x")
        decisao = self.decidir(motor, forjada, 0.2).decisao
        self.assertEqual(decisao.acao, "drop")
        self.assertEqual(decisao.detetor, "politica")

    def test_eco_legitimo_e_o_seu_retorno_sao_permitidos(self):
        """A defesa não quebra o diagnóstico ICMP legítimo (pedido + uma resposta)."""
        motor = self.motor("defendida")
        self.assertEqual(self.decidir(motor, ICMP(type=8, id=33, seq=7), 0.1).decisao.acao, "allow")
        resposta = ICMP(type=0, id=33, seq=7)
        self.assertEqual(self.decidir(motor, resposta, 0.2, retorno=True).decisao.acao, "allow")
        # O estado é consumido: uma segunda resposta (duplicada ou forjada) já cai.
        self.assertEqual(self.decidir(motor, resposta, 0.3, retorno=True).decisao.acao, "drop")


if __name__ == "__main__":
    unittest.main()
