"""Política por serviço com tráfego de teste construído apenas em memória."""

import json
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from scapy.layers.inet import ICMP, IP, TCP, UDP

FIREWALL = Path(__file__).resolve().parents[1] / "firewall"
sys.path.insert(0, str(FIREWALL))

from detetores import carregar
from detetores.base import Contexto, Deteccao, Detetor
from firewall import Adaptador, mapa_zonas
from motor import Motor
from politica import selecionar_perfil

CLIENTE = "10.44.10.10"
SERVIDOR = "10.44.30.10"
UTC = "2026-11-26T10:00:00.000+00:00"
ENSAIO = "T01-benign-baseline-1"


class Proposta(Detetor):
    def __init__(self, nome, acao, *, modo="enforce", duracao=2, alvo=None):
        super().__init__({"modo": modo})
        self.nome = nome
        self.acao = acao
        self.duracao = duracao
        self.alvo = alvo

    def analisar(self, ctx):
        return Deteccao(self.nome, "exemplo_icmp_rajada", "proposta de teste",
                       self.acao, alvo=self.alvo, duracao_s=self.duracao)


class TestPolitica(unittest.TestCase):
    def setUp(self):
        self.config = json.loads((FIREWALL / "politica.json").read_text(encoding="utf-8"))

    def motor(self, perfil=None, detetores=()):
        politica = selecionar_perfil(self.config, perfil)
        with patch("motor.time.monotonic", return_value=0):
            return Motor(politica, detetores)

    def contexto(self, carga, instante=0, *, retorno=False, origem=None,
                 destino=None, zonas=None, mac=None, **ip):
        interfaces = ("eth1", "eth0") if retorno else ("eth0", "eth1")
        caminho = ("servidores", "clientes") if retorno else ("clientes", "servidores")
        src, dst = (SERVIDOR, CLIENTE) if retorno else (CLIENTE, SERVIDOR)
        pacote = IP(src=origem or src, dst=destino or dst, **ip) / carga
        return Contexto(IP(bytes(pacote)), UTC, instante, *interfaces, *(zonas or caminho),
                        ENSAIO, mac)

    def decidir(self, motor, carga, instante=0, **opcoes):
        resultado = motor.decidir(self.contexto(carga, instante, **opcoes))
        if resultado.decisao.acao == "allow":
            motor.confirmar(resultado)
        return resultado

    def abrir_tcp(self, motor, porta=80):
        passos = [
            (TCP(sport=50000, dport=porta, flags="S", seq=10), False),
            (TCP(sport=porta, dport=50000, flags="SA", seq=20, ack=11), True),
            (TCP(sport=50000, dport=porta, flags="A", seq=11, ack=21), False),
        ]
        for i, (segmento, retorno) in enumerate(passos):
            self.assertEqual(self.decidir(motor, segmento, 0.1 + i / 10, retorno=retorno).decisao.acao,
                             "allow")

    def test_http_admite_handshake_dados_e_retorno_associado(self):
        motor = self.motor()
        self.abrir_tcp(motor)
        pedido = TCP(sport=50000, dport=80, flags="PA", seq=11, ack=21) / b"GET / HTTP/1.0\r\n\r\n"
        self.assertEqual(self.decidir(motor, pedido, 0.4).decisao.acao, "allow")
        resposta = TCP(sport=80, dport=50000, flags="PA", seq=21, ack=29) / b"HTTP/1.0 200 OK\r\n\r\n"
        self.assertEqual(self.decidir(motor, resposta, 0.5, retorno=True).decisao.acao, "allow")
        outro = TCP(sport=80, dport=50001, flags="S", seq=20)
        self.assertEqual(self.decidir(motor, outro, 0.6, retorno=True).decisao.acao, "drop")

    def test_retorno_sem_abertura_e_abertura_em_porta_vedada_sao_bloqueados(self):
        motor = self.motor()
        segmentos = [
            (TCP(sport=80, dport=50000, flags="A"), True),
            (TCP(sport=50000, dport=80, flags="A"), False),
            (TCP(sport=50000, dport=22, flags="S"), False),
            (TCP(sport=50000, dport=80, flags="S"), True),
        ]
        for segmento, retorno in segmentos:
            self.assertEqual(self.decidir(motor, segmento, retorno=retorno).decisao.acao, "drop")
        self.assertEqual(motor.servicos.estados, {})

    def test_handshake_incoerente_e_fecho_com_prazo(self):
        motor = self.motor()
        syn = TCP(sport=50000, dport=80, flags="S", seq=10)
        self.assertEqual(self.decidir(motor, syn, 0.1).decisao.acao, "allow")
        resposta = TCP(sport=80, dport=50000, flags="SA", seq=20, ack=99)
        self.assertEqual(self.decidir(motor, resposta, 0.2, retorno=True).decisao.acao, "drop")
        resposta.ack = 11
        self.assertEqual(self.decidir(motor, resposta, 0.3, retorno=True).decisao.acao, "allow")
        ack = TCP(sport=50000, dport=80, flags="A", seq=11, ack=21)
        self.assertEqual(self.decidir(motor, ack, 0.4).decisao.acao, "allow")
        fin = TCP(sport=50000, dport=80, flags="FA", seq=11, ack=21)
        self.assertEqual(self.decidir(motor, fin, 0.5).decisao.acao, "allow")
        ack_final = TCP(sport=80, dport=50000, flags="A", seq=21, ack=12)
        self.assertEqual(self.decidir(motor, ack_final, 15.4, retorno=True).decisao.acao, "allow")
        self.assertEqual(self.decidir(motor, ack_final, 15.6, retorno=True).decisao.acao, "drop")

    def test_veredito_da_fila_confirma_estado_apenas_em_caso_de_sucesso(self):
        motor = self.motor()
        telemetria = Mock(disponivel=True)
        adaptador = Adaptador(motor, telemetria, {"eth0": "clientes", "eth1": "servidores"})
        syn = Mock(indev=1, outdev=2)
        syn.get_payload.return_value = bytes(self.contexto(TCP(sport=50000, dport=80)).ip)
        syn.accept.side_effect = OSError("veredito indisponível")
        with patch("firewall.nome_interface", side_effect={1: "eth0", 2: "eth1"}.get):
            with patch("eventos.trial_atual", return_value=ENSAIO):
                with patch("firewall.time.monotonic", return_value=0.1):
                    with self.assertRaises(OSError):
                        adaptador.tratar_pacote(syn)
                    self.assertEqual(motor.servicos.estados, {})
                    telemetria.registar.assert_not_called()
                    syn.accept.side_effect = None
                    adaptador.tratar_pacote(syn)
        self.assertEqual(len(motor.servicos.estados), 1)
        syn.drop.assert_not_called()

    def test_syn_descartado_por_detetor_nao_abre_retorno(self):
        motor = self.motor(detetores=[Proposta("detetor", "drop")])
        self.assertEqual(self.decidir(motor, TCP(sport=50000, dport=80)).decisao.acao, "drop")
        self.assertEqual(motor.servicos.estados, {})
        retorno = TCP(sport=80, dport=50000, flags="SA", ack=1)
        decisao = self.decidir(motor, retorno, 0.1, retorno=True).decisao
        self.assertEqual((decisao.acao, decisao.detetor), ("drop", "politica"))

    def test_icmp_exige_eco_autorizado_e_consume_a_resposta(self):
        motor = self.motor()
        resposta = ICMP(type=0, id=33, seq=7)
        self.assertEqual(self.decidir(motor, resposta, retorno=True).decisao.acao, "drop")
        self.assertEqual(self.decidir(motor, ICMP(id=33, seq=7), 0.1).decisao.acao, "allow")
        self.assertEqual(self.decidir(motor, resposta, 0.2, retorno=True).decisao.acao, "allow")
        self.assertEqual(self.decidir(motor, resposta, 0.3, retorno=True).decisao.acao, "drop")
        self.assertEqual(self.decidir(motor, ICMP(id=33, seq=7), 0.4).decisao.acao, "allow")
        self.assertEqual(self.decidir(motor, resposta, 6, retorno=True).decisao.acao, "drop")

    def test_telnet_vedado_ou_autorizado_ate_ao_prazo_do_perfil(self):
        syn_telnet = TCP(sport=50000, dport=23, flags="S", seq=10)
        recusada = self.decidir(self.motor(), syn_telnet).decisao
        self.assertEqual((recusada.acao, recusada.detetor, recusada.ataque),
                         ("drop", "politica", "telnet_password_sniffing"))
        motor = self.motor("ensaio_telnet")
        self.abrir_tcp(motor, 23)
        dados = TCP(sport=50000, dport=23, flags="A", seq=11, ack=21)
        for instante in (100, 200, 300, 400, 500, 599):
            self.assertEqual(self.decidir(motor, dados, instante).decisao.acao, "allow")
        self.assertEqual(self.decidir(motor, dados, 600).decisao.ataque, "telnet_password_sniffing")
        self.assertEqual(self.decidir(motor, syn_telnet, 600.1).decisao.acao, "drop")
        self.assertEqual(self.decidir(motor, TCP(sport=50001, dport=80), 600.2).decisao.acao,
                         "allow")

    def test_sniff_and_spoof_resposta_icmp_sem_pedido_e_rotulada(self):
        motor = self.motor()
        forjada = ICMP(type=0, id=0x4242, seq=0)
        decisao = self.decidir(motor, forjada).decisao
        self.assertEqual((decisao.acao, decisao.detetor, decisao.ataque),
                         ("drop", "politica", "sniff_and_spoof"))

    def test_reverse_shell_servidor_a_iniciar_ligacao_e_rotulado(self):
        motor = self.motor()
        saida = TCP(sport=40000, dport=9090, flags="S", seq=10)
        decisao = self.decidir(motor, saida, retorno=True).decisao
        self.assertEqual((decisao.acao, decisao.detetor, decisao.ataque),
                         ("drop", "politica", "reverse_shell"))
        self.assertEqual(motor.servicos.estados, {})
        # Um SYN de saída do cliente (origem não protegida) continua sem rótulo.
        normal = self.decidir(motor, TCP(sport=40000, dport=9090, flags="S")).decisao
        self.assertEqual((normal.acao, normal.ataque), ("drop", None))

    def test_anti_spoofing_ligado_bloqueia_spoof_de_utilizador_valido(self):
        # Perfil com anti-spoofing IP<->MAC: o cliente real liga primeiro e fixa
        # o seu MAC; o atacante que reusa o IP do cliente com outro MAC é descartado.
        motor = self.motor("defendida_antispoof")
        cliente = TCP(sport=50000, dport=80, flags="S", seq=10)
        self.assertEqual(self.decidir(motor, cliente, 0.1, mac="02:aa:aa:aa:aa:aa").decisao.acao,
                         "allow")
        spoof = TCP(sport=50001, dport=80, flags="S", seq=99)
        bloqueada = self.decidir(motor, spoof, 0.2, mac="02:bb:bb:bb:bb:bb").decisao
        self.assertEqual((bloqueada.acao, bloqueada.detetor), ("drop", "politica"))
        self.assertIn("MAC inconsistente", bloqueada.motivo)
        # O cliente verdadeiro (mesmo MAC) continua a passar.
        self.assertEqual(self.decidir(motor, TCP(sport=50002, dport=80, flags="S", seq=5), 0.3,
                                      mac="02:aa:aa:aa:aa:aa").decisao.acao, "allow")

    def test_anti_spoofing_desligado_deixa_passar_o_spoof(self):
        # Sem o perfil de anti-spoofing (firewall "desligada" para esta defesa) o
        # mesmo spoof de IP com outro MAC atravessa: prova que a defesa é o que muda.
        motor = self.motor()
        self.assertEqual(self.decidir(motor, TCP(sport=50000, dport=80, flags="S", seq=10), 0.1,
                                      mac="02:aa:aa:aa:aa:aa").decisao.acao, "allow")
        spoof = TCP(sport=50001, dport=80, flags="S", seq=99)
        self.assertEqual(self.decidir(motor, spoof, 0.2, mac="02:bb:bb:bb:bb:bb").decisao.acao,
                         "allow")

    def test_anti_spoofing_sem_mac_disponivel_nao_descarta(self):
        # Se o get_hw não trouxer MAC, a verificação não se aplica (não parte o lab).
        motor = self.motor("defendida_antispoof")
        self.assertEqual(self.decidir(motor, TCP(sport=50000, dport=80, flags="S", seq=10), 0.1,
                                      mac=None).decisao.acao, "allow")
        self.assertEqual(self.decidir(motor, TCP(sport=50001, dport=80, flags="S", seq=9), 0.2,
                                      mac=None).decisao.acao, "allow")

    def test_metadados_e_percurso_sao_validados_antes_dos_detetores(self):
        detetor = Mock(spec=Detetor)
        motor = self.motor(detetores=[detetor])
        casos = [(TCP(dport=80), {"zonas": ("?", "servidores")}),
                 (TCP(dport=80), {"origem": SERVIDOR}),
                 (TCP(dport=80), {"destino": "10.44.30.255"}),
                 (TCP(dport=80), {"flags": "MF"}),
                 (UDP(dport=80), {})]
        for carga, opcoes in casos:
            self.assertEqual(self.decidir(motor, carga, **opcoes).decisao.acao, "drop")
        detetor.analisar.assert_not_called()

    def test_precedencia_modos_e_desempate(self):
        detetores = [Proposta("z", "drop"), Proposta("a", "drop"),
                     Proposta("limite", "limit"), Proposta("observador", "block", modo="detect_only"),
                     Proposta("permissao", "allow")]
        motor = self.motor(detetores=detetores)
        resultado = self.decidir(motor, TCP(dport=80))
        self.assertEqual((resultado.decisao.acao, resultado.decisao.detetor), ("drop", "a"))
        self.assertIn("detect_only", [modo for _, modo in resultado.alertas])
        self.assertEqual(motor.bloqueios, {})
        motor = self.motor(detetores=[detetores[-1]])
        self.assertEqual(self.decidir(motor, TCP(dport=23)).decisao.detetor, "politica")
        self.assertEqual(self.decidir(motor, TCP(dport=80)).decisao.acao, "allow")

    def test_capacidade_das_ligacoes_e_expiracao(self):
        self.config["limites"]["max_ligacoes"] = 1
        motor = self.motor()
        abertura = TCP(sport=50000, dport=80, seq=10)
        self.assertEqual(self.decidir(motor, abertura, 0.1).decisao.acao, "allow")
        self.assertEqual(self.decidir(motor, abertura, 0.2).decisao.acao, "allow")
        excesso = self.decidir(motor, ICMP(), 0.3).decisao
        self.assertEqual(excesso.acao, "drop")
        self.assertIn("limite", excesso.motivo)
        self.assertEqual(len(motor.servicos.estados), 1)
        self.assertEqual(self.decidir(motor, ICMP(), 10.2).decisao.acao, "allow")

    def test_bloqueios_expiram_e_saturacao_ou_alvo_invalido_so_descartam_o_pacote(self):
        self.config["limites"]["max_bloqueios"] = 1
        motor = self.motor(detetores=[Proposta("detetor", "block")])
        self.assertEqual(self.decidir(motor, ICMP()).decisao.acao, "block")
        self.assertEqual(self.decidir(motor, ICMP(), 0.1, origem="10.44.10.11").decisao.acao, "drop")
        self.assertEqual(len(motor.bloqueios), 1)
        motor.detetores = []
        self.assertEqual(self.decidir(motor, ICMP(), 0.2).decisao.acao, "block")
        resultado = self.decidir(motor, ICMP(), 2)
        self.assertEqual(resultado.decisao.acao, "allow")
        self.assertEqual([ip for ip, _ in resultado.expiracoes.bloqueios], [CLIENTE])
        for proposta in (Proposta("detetor", "block", alvo=SERVIDOR),
                         Proposta("detetor", "block", duracao=0),
                         Proposta("detetor", "block", duracao=121)):
            motor = self.motor(detetores=[proposta])
            self.assertEqual(self.decidir(motor, ICMP()).decisao.acao, "drop")
            self.assertEqual(motor.bloqueios, {})

    def test_alertas_e_detetor_de_exemplo_tem_limites(self):
        self.config["limites"].update(max_alertas=1, alerta_s=3)
        motor = self.motor(detetores=[Proposta("detetor", "limit")])
        self.decidir(motor, ICMP())
        resultado = self.decidir(motor, ICMP(), 0.1, origem="10.44.10.11")
        self.assertIn("limite de alertas", resultado.expiracoes.alertas[0][-1])
        self.assertEqual(len(motor.alertas), 1)
        self.assertIn("prazo", motor.tick(4).alertas[0][-1])
        self.assertEqual(motor.alertas, {})

        self.config["detetores"]["exemplo_icmp_rajada"].update(max_origens=1, max_pacotes=1)
        detetor, = [d for d in carregar(selecionar_perfil(self.config, "diagnostico_defesa"))
                    if d.nome == "exemplo_icmp_rajada"]
        for _ in range(8):
            detetor.analisar(self.contexto(ICMP()))
        self.assertEqual(len(detetor.historico[CLIENTE]), 2)
        nova_origem = detetor.analisar(self.contexto(ICMP(), origem="10.44.10.11"))
        self.assertEqual(nova_origem.acao, "limit")
        self.assertEqual(len(detetor.historico), 1)
        detetor.limpar(6)
        self.assertEqual(detetor.historico, {})

    def test_validacao_de_configuracao_e_perfis_do_diagnostico(self):
        with self.assertRaisesRegex(ValueError, "Perfil desconhecido"):
            selecionar_perfil(self.config, "inexistente")
        # As defesas tcp_rst e tcp_session_hijacking estão sempre em enforce; o
        # detetor de exemplo é o único cuja ativação depende do perfil.
        nomes_por_omissao = {d.nome for d in carregar(selecionar_perfil(self.config))}
        self.assertNotIn("exemplo_icmp_rajada", nomes_por_omissao)
        self.assertEqual(nomes_por_omissao, {"tcp_rst", "tcp_session_hijacking"})
        for perfil, modo in (("diagnostico_defesa", "enforce"),
                             ("diagnostico_observacao", "detect_only")):
            detetor, = [d for d in carregar(selecionar_perfil(self.config, perfil))
                        if d.nome == "exemplo_icmp_rajada"]
            self.assertEqual(detetor.modo, modo)
        for objeto, chave, valor in (
            (self.config["zonas"], "clientes", "10.44.30.0/24"),
            (self.config["servicos"]["http"], "destino", CLIENTE),
            (self.config["servicos"]["http"], "porta", 0),
            (self.config["servicos"]["telnet"], "duracao_s", -1),
            (self.config["limites"], "max_ligacoes", True),
        ):
            with self.subTest(chave=chave), patch.dict(objeto, {chave: valor}):
                with self.assertRaises(ValueError):
                    self.motor()
        self.config["detetores"]["exemplo_icmp_rajada"]["modo"] = "invalido"
        with self.assertRaisesRegex(ValueError, "Modo inválido"):
            carregar(selecionar_perfil(self.config))

    def test_mapa_zonas_reconhece_interfaces_veth(self):
        enderecos = (
            "2: eth0@if12 inet 10.44.10.254/24 scope global eth0\n"
            "3: eth1@if13 inet 10.44.30.254/24 scope global eth1\n"
        )
        with patch("firewall.subprocess.run", return_value=Mock(stdout=enderecos)):
            self.assertEqual(mapa_zonas(self.config["zonas"]),
                             {"eth0": "clientes", "eth1": "servidores"})
