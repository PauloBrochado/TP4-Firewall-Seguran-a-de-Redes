"""Cenarios da Pessoa 4: reverse_shell, sniff_and_spoof e telnet_password_sniffing.

Trafego de teste construido apenas em memoria, com relogio controlado, no mesmo
estilo de test_politica.py. Cobre o detetor reverse_shell e os rotulos de ataque
que a politica atribui aos descartes de cada cenario.
"""

import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from scapy.layers.inet import ICMP, IP, TCP

FIREWALL = Path(__file__).resolve().parents[1] / "firewall"
sys.path.insert(0, str(FIREWALL))

from detetores import carregar
from detetores.base import Contexto
from detetores.reverse_shell import ReverseShell
from motor import Motor
from politica import selecionar_perfil

CLIENTE = "10.44.10.10"
ATACANTE = "10.44.10.20"
SERVIDOR = "10.44.30.10"
UTC = "2026-12-03T10:00:00.000+00:00"
ENSAIO = "T20-reverse_shell-defended-1"


class Base(unittest.TestCase):
    def setUp(self):
        self.config = json.loads((FIREWALL / "politica.json").read_text(encoding="utf-8"))

    def motor(self, perfil=None):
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


class TestDetetorReverseShell(Base):
    def detetor(self):
        return ReverseShell({"modo": "enforce", "janela_s": 10, "max_origens": 1024})

    def test_dispara_em_syn_de_saida_do_servidor(self):
        det = self.detetor()
        ctx = self.contexto(TCP(sport=45000, dport=9090, flags="S"), retorno=True,
                            destino=ATACANTE)
        d = det.analisar(ctx)
        self.assertEqual((d.ataque, d.acao, d.severidade, d.nova),
                         ("reverse_shell", "drop", "high", True))
        self.assertEqual(d.contadores["porta_destino"], 9090)
        self.assertEqual(d.contadores["tentativas_na_janela"], 1)

    def test_ignora_retorno_legitimo_e_sentido_cliente(self):
        det = self.detetor()
        # SYN-ACK de retorno de uma ligacao iniciada pelo cliente: nao e nova saida.
        self.assertIsNone(det.analisar(self.contexto(
            TCP(sport=80, dport=50000, flags="SA"), retorno=True)))
        # SYN do cliente para o servidor: sentido oposto, nao e reverse shell.
        self.assertIsNone(det.analisar(self.contexto(TCP(sport=50000, dport=80, flags="S"))))
        # Dados de saida do servidor sem ser SYN: nao abre uma nova ligacao.
        self.assertIsNone(det.analisar(self.contexto(
            TCP(sport=45000, dport=9090, flags="A"), retorno=True, destino=ATACANTE)))

    def test_alerta_termina_quando_a_origem_para(self):
        det = self.detetor()
        syn = TCP(sport=45000, dport=9090, flags="S")
        self.assertTrue(det.analisar(self.contexto(syn, 1, retorno=True, destino=ATACANTE)).nova)
        # Segundo SYN na janela: ja nao e "nova".
        self.assertFalse(det.analisar(self.contexto(syn, 2, retorno=True, destino=ATACANTE)).nova)
        self.assertEqual(det.limpar(5), [])          # ainda dentro da janela
        self.assertEqual(det.limpar(100), [SERVIDOR])  # janela expirou -> alerta termina
        self.assertEqual(det.historico, {})

    def test_perfil_vulneravel_deixa_passar_e_alerta(self):
        motor = self.motor("reverse_shell_vulneravel")
        resultado = self.decidir(motor, TCP(sport=45000, dport=9090, flags="S", seq=10),
                                 0.1, retorno=True, destino=ATACANTE)
        self.assertEqual(resultado.decisao.acao, "allow")
        self.assertEqual([d.ataque for d, _ in resultado.alertas], ["reverse_shell"])
        self.assertEqual([modo for _, modo in resultado.alertas], ["detect_only"])

    def test_perfil_defendido_descarta_o_syn_de_retorno(self):
        motor = self.motor("reverse_shell_defendida")
        resultado = self.decidir(motor, TCP(sport=45000, dport=9090, flags="S", seq=10),
                                 0.1, retorno=True, destino=ATACANTE)
        self.assertEqual((resultado.decisao.acao, resultado.decisao.detetor,
                          resultado.decisao.ataque), ("drop", "reverse_shell", "reverse_shell"))
        self.assertEqual(motor.servicos.estados, {})  # o canal de retorno nunca abre


class TestRotulosDaPolitica(Base):
    def test_reverse_shell_rotulado_na_omissao_mesmo_sem_canal(self):
        # Perfil defendido base: a ligacao de saida do servidor cai na omissao drop,
        # mas e rotulada como reverse_shell para a monitorizacao.
        motor = self.motor("defendida")
        d = self.decidir(motor, TCP(sport=45000, dport=9090, flags="S"),
                         retorno=True, destino=ATACANTE).decisao
        self.assertEqual((d.acao, d.detetor, d.ataque), ("drop", "politica", "reverse_shell"))

    def test_sniff_and_spoof_rotula_resposta_icmp_forjada(self):
        motor = self.motor("defendida")
        # Eco ICMP forjado (type 0) a tentar atravessar a firewall sem pedido previo.
        d = self.decidir(motor, ICMP(type=0, id=7, seq=1), retorno=True).decisao
        self.assertEqual((d.acao, d.detetor, d.ataque), ("drop", "politica", "sniff_and_spoof"))

    def test_telnet_mantem_rotulo_de_sniffing(self):
        motor = self.motor("defendida")
        d = self.decidir(motor, TCP(sport=50000, dport=23, flags="S")).decisao
        self.assertEqual((d.acao, d.ataque), ("drop", "telnet_password_sniffing"))


if __name__ == "__main__":
    unittest.main()
