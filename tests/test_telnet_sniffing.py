"""Defesa contra sniffing de passwords Telnet (TP1, task 2.1C), só em memória.

O ataque (`ataques/sniffing_telnet.py`) é PASSIVO: o atacante apenas escuta a LAN
e reconstrói o que o cliente escreve na sessão Telnet (porta 23), incluindo a
password em texto limpo. Não gera pacotes, por isso a firewall não consegue ver
o observador — não há aqui um detetor possível.

A defesa é PREVENTIVA: no perfil `defendida` o Telnet está fechado por política,
com o rótulo `telnet_password_sniffing`. Sem sessão Telnet através da fronteira,
não há credenciais em texto limpo para escutar. No perfil `ensaio_telnet` o
Telnet é aberto de propósito (cenário sem mitigação / ensaio), e aí a escuta
seria possível — o que torna a política de `defendida` a única defesa eficaz.
"""

import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from scapy.layers.inet import IP, TCP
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
ENSAIO = "T05-telnet_password_sniffing-defended-1"


class TestTelnetSniffing(unittest.TestCase):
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

    def abrir_tcp(self, motor, porta):
        passos = [
            (TCP(sport=50000, dport=porta, flags="S", seq=10), False),
            (TCP(sport=porta, dport=50000, flags="SA", seq=20, ack=11), True),
            (TCP(sport=50000, dport=porta, flags="A", seq=11, ack=21), False),
        ]
        for i, (segmento, retorno) in enumerate(passos):
            self.assertEqual(
                self.decidir(motor, segmento, 0.1 + i / 10, retorno=retorno).decisao.acao,
                "allow",
            )

    def test_abertura_telnet_vedada_em_defendida(self):
        """Prevenção: o SYN para a porta 23 cai com o rótulo telnet_password_sniffing."""
        motor = self.motor("defendida")
        decisao = self.decidir(motor, TCP(sport=50000, dport=23, flags="S", seq=10)).decisao
        self.assertEqual(decisao.acao, "drop")
        self.assertEqual(decisao.detetor, "politica")
        self.assertEqual(decisao.ataque, "telnet_password_sniffing")

    def test_dados_telnet_tambem_caem_em_defendida(self):
        """Mesmo um segmento de dados solto para a porta 23 é vedado."""
        motor = self.motor("defendida")
        credenciais = TCP(sport=50000, dport=23, flags="PA", seq=11, ack=21) / Raw(load=b"admin\r\n")
        decisao = self.decidir(motor, credenciais).decisao
        self.assertEqual(decisao.acao, "drop")
        self.assertEqual(decisao.detetor, "politica")
        self.assertEqual(decisao.ataque, "telnet_password_sniffing")

    def test_defesa_nao_quebra_http_legitimo(self):
        """A prevenção é cirúrgica: o HTTP do servidor continua a funcionar."""
        motor = self.motor("defendida")
        self.abrir_tcp(motor, 80)
        pedido = TCP(sport=50000, dport=80, flags="PA", seq=11, ack=21) / Raw(load=b"GET / HTTP/1.0\r\n\r\n")
        self.assertEqual(self.decidir(motor, pedido, 0.4).decisao.acao, "allow")

    def test_ensaio_telnet_abre_a_sessao_por_contraste(self):
        """No perfil de ensaio o Telnet abre — é o cenário onde a escuta seria possível."""
        motor = self.motor("ensaio_telnet")
        self.abrir_tcp(motor, 23)
        dados = TCP(sport=50000, dport=23, flags="PA", seq=11, ack=21) / Raw(load=b"admin\r\n")
        self.assertEqual(self.decidir(motor, dados, 0.4).decisao.acao, "allow")


if __name__ == "__main__":
    unittest.main()
