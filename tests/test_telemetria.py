"""Regressões do motor com relógio controlado e pacotes apenas em memória."""

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

from scapy.layers.inet import ICMP, IP, TCP

FIREWALL = Path(__file__).resolve().parents[1] / "firewall"
sys.path.insert(0, str(FIREWALL))

import eventos
from firewall import Adaptador
from detetores import carregar
from detetores.base import Deteccao, Detetor
from motor import Motor
from politica import selecionar_perfil
from telemetria import Telemetria


class TestTelemetria(unittest.TestCase):
    def setUp(self):
        self.config = json.loads((FIREWALL / "politica.json").read_text(encoding="utf-8"))
        diagnostico = selecionar_perfil(self.config, "diagnostico_defesa")
        # Exercita as janelas com a política plana, sem depender de uma regra de serviço.
        self.politica = {**diagnostico, "acao_por_omissao": "allow"}
        del self.politica["servicos_permitidos"]
        self.trial = "T01-exemplo_icmp_rajada-defended-1"
        self.segundos = 0
        self.origem_utc = datetime(2026, 11, 26, 10, tzinfo=timezone.utc)
        self.saida = io.StringIO()
        self.diagnostico = io.StringIO()
        self.verificar_destino_real = eventos.verificar_destino
        self.gravar_linha_real = eventos._gravar_linha
        contextos = ExitStack()
        self.addCleanup(contextos.close)
        contextos.enter_context(patch("motor.time.monotonic", side_effect=lambda: self.segundos))
        contextos.enter_context(patch.object(eventos, "agora_utc", side_effect=self.agora_utc))
        contextos.enter_context(patch.object(eventos, "trial_atual", side_effect=lambda: self.trial))
        contextos.enter_context(patch.object(eventos, "verificar_destino"))
        contextos.enter_context(patch.object(eventos, "_gravar_linha", side_effect=self.gravar))
        contextos.enter_context(patch("firewall.nome_interface", side_effect={1: "eth0", 2: "eth1"}.get))
        contextos.enter_context(redirect_stderr(self.diagnostico))
        contextos.enter_context(redirect_stdout(io.StringIO()))

    def agora_utc(self):
        return (self.origem_utc + timedelta(seconds=self.segundos)).isoformat(timespec="milliseconds")

    def gravar(self, linha):
        self.saida.write(linha + "\n")

    def adaptador(self, detetores, *, politica=None):
        politica = self.politica if politica is None else politica
        ensaio = self.trial
        self.trial = eventos.SEM_ENSAIO
        adaptador = Adaptador(Motor(politica, detetores), Telemetria(politica),
                             {"eth0": "clientes", "eth1": "servidores"})
        self.trial = ensaio
        adaptador.tick()
        return adaptador

    def pacote(self, adaptador, instante, *, destino="10.44.30.10", trial_id=None, ip=None):
        self.segundos = instante
        pkt = self.fila(destino)
        if ip is not None:
            pkt.get_payload.return_value = bytes(ip)
        with patch.object(eventos, "trial_atual", return_value=trial_id or self.trial):
            adaptador.tratar_pacote(pkt)
        return pkt

    def fila(self, destino="10.44.30.10"):
        pkt = Mock(spec=["indev", "outdev", "get_payload", "accept", "drop"])
        pkt.indev, pkt.outdev = 1, 2
        pkt.get_payload.return_value = bytes(IP(src="10.44.10.10", dst=destino) / ICMP(type=8))
        return pkt

    def tick(self, adaptador, instante):
        self.segundos = instante
        adaptador.tick()

    def eventos(self, tipo):
        linhas = (json.loads(linha) for linha in self.saida.getvalue().splitlines())
        return [linha for linha in linhas if linha["type"] == tipo]

    def test_syn_flooding_regista_limite_e_fecho_do_ensaio(self):
        self.config["detetores"]["syn_flooding"]["max_pendentes_origem"] = 1
        politica = selecionar_perfil(self.config, "defendida")
        self.trial = ensaio = "T01-syn_flooding-defended-1"
        adaptador = self.adaptador(carregar(politica), politica=politica)

        ip = IP(src="10.44.10.10", dst="10.44.30.10")
        primeiro = self.pacote(adaptador, 0.1, ip=ip / TCP(sport=50000, dport=80, flags="S"))
        segundo = self.pacote(adaptador, 0.2, ip=ip / TCP(sport=50001, dport=80, flags="S"))
        primeiro.accept.assert_called_once_with()
        segundo.drop.assert_called_once_with()
        self.trial = eventos.SEM_ENSAIO
        self.tick(adaptador, 0.5)

        alerta, = self.eventos("detection")
        acao, = self.eventos("enforcement")
        fecho, = [e for e in self.eventos("traffic_stats") if e.get("final")]
        self.assertEqual((alerta["trial_id"], alerta["attack"], alerta["mode"]),
                         (ensaio, "syn_flooding", "enforce"))
        self.assertEqual((acao["trial_id"], acao["detector"], acao["decision"]),
                         (ensaio, "syn_flooding", "limit"))
        self.assertEqual(fecho["trial_id"], ensaio)
        self.assertEqual(fecho["counters"]["by_decision"], {"allow": 1, "limit": 1})

    def test_icmp_spoofing_regista_descarte_nos_dois_perfis(self):
        for perfil, modo, detetor in (
            ("defendida", "enforce", "icmp_spoofing"),
            ("p2_observacao", "detect_only", "politica"),
        ):
            with self.subTest(perfil=perfil):
                self.segundos = 0
                self.saida.seek(0)
                self.saida.truncate()
                self.trial = ensaio = f"T02-icmp_spoofing-{perfil}-1"
                politica = selecionar_perfil(self.config, perfil)
                adaptador = self.adaptador(carregar(politica), politica=politica)
                ip = IP(src="10.44.30.11", dst="10.44.30.10") / ICMP(type=8)
                self.pacote(adaptador, 0.1, ip=ip).drop.assert_called_once_with()
                self.pacote(adaptador, 0.2).accept.assert_called_once_with()
                self.trial = eventos.SEM_ENSAIO
                self.tick(adaptador, 0.5)

                alerta, = self.eventos("detection")
                acao, = self.eventos("enforcement")
                fecho, = [e for e in self.eventos("traffic_stats") if e.get("final")]
                self.assertEqual((alerta["trial_id"], alerta["attack"], alerta["mode"]),
                                 (ensaio, "icmp_spoofing", modo))
                self.assertEqual((acao["trial_id"], acao["detector"], acao["decision"]),
                                 (ensaio, detetor, "drop"))
                self.assertEqual(acao["traffic"], alerta["traffic"])
                self.assertEqual(fecho["trial_id"], ensaio)
                self.assertEqual(fecho["counters"]["by_decision"], {"allow": 1, "drop": 1})

    def test_acoes_pendentes_sao_publicadas_em_silencio(self):
        adaptador = self.adaptador(carregar(self.politica))
        for i in range(23):
            self.pacote(adaptador, i / 100)
        self.tick(adaptador, 5)
        self.tick(adaptador, 15)

        self.assertEqual(len(self.eventos("detection")), 1)
        estatisticas = self.eventos("traffic_stats")
        self.assertEqual(estatisticas[0]["counters"]["by_decision"], {"allow": 20, "limit": 3})
        acoes = self.eventos("enforcement")
        self.assertEqual(sum(acao["counters"]["pacotes_agregados"] for acao in acoes), 3)
        self.assertEqual(acoes[0]["time"], "2026-11-26T10:00:00.200+00:00")

    def test_detect_only_alerta_e_mantem_os_pacotes_permitidos(self):
        self.politica["detetores"]["exemplo_icmp_rajada"]["modo"] = "detect_only"
        adaptador = self.adaptador(carregar(self.politica))
        for i in range(23):
            self.pacote(adaptador, i / 100)
        self.tick(adaptador, 5)
        alertas = self.eventos("detection")
        self.assertEqual([e["mode"] for e in alertas], ["detect_only"])
        self.assertEqual(self.eventos("enforcement"), [])
        self.assertEqual(self.eventos("traffic_stats")[0]["counters"]["by_decision"],
                         {"allow": 23})

    def test_janelas_e_fecho_pertencem_ao_ensaio_certo(self):
        adaptador = self.adaptador([])
        ensaio_a = self.trial
        ensaio_b = "T02-exemplo_icmp_rajada-defended-2"
        self.pacote(adaptador, 0.1)
        self.trial = ensaio_b
        self.pacote(adaptador, 0.2)
        self.trial = "sem-ensaio"
        self.tick(adaptador, 0.5)
        self.tick(adaptador, 6)

        estatisticas = self.eventos("traffic_stats")
        totais = {
            ensaio: sum(
                evento["counters"]["by_decision"].get("allow", 0)
                for evento in estatisticas if evento["trial_id"] == ensaio
            )
            for ensaio in (ensaio_a, ensaio_b)
        }
        self.assertEqual(totais, {ensaio_a: 1, ensaio_b: 1})
        self.assertEqual(
            [e["trial_id"] for e in estatisticas if e.get("final")],
            [ensaio_a, ensaio_b],
        )
        self.assertAlmostEqual(estatisticas[0]["window_s"], 0.2)
        self.assertAlmostEqual(estatisticas[1]["window_s"], 0.3)
        self.assertEqual(estatisticas[2]["window_s"], 5)
        self.assertEqual(estatisticas[2]["time"], "2026-11-26T10:00:05.500+00:00")
        self.assertEqual(estatisticas[2]["counters"], {"by_decision": {}, "by_attack": {}})

    def test_acoes_com_mesma_origem_mantem_destino_e_decisao(self):
        self.politica["acao_por_omissao"] = "drop"
        adaptador = self.adaptador([])
        self.pacote(adaptador, 0.2)
        self.pacote(adaptador, 0.4, destino="10.44.30.11")
        self.politica["acao_por_omissao"] = "limit"
        self.pacote(adaptador, 0.6)
        self.tick(adaptador, 1)
        self.tick(adaptador, 2)
        acoes = self.eventos("enforcement")
        self.assertEqual(
            [(e["traffic"]["dst"], e["decision"], e["counters"]["pacotes_agregados"])
             for e in acoes],
            [("10.44.30.10", "drop", 1), ("10.44.30.11", "drop", 1),
             ("10.44.30.10", "limit", 1)],
        )

    def test_saturacao_dos_agregados_mantem_volume_e_assinala_evidencia_parcial(self):
        self.politica["acao_por_omissao"] = "drop"
        self.politica["limites"]["max_agregados"] = 1
        adaptador = self.adaptador([])
        self.pacote(adaptador, 0.1)
        self.pacote(adaptador, 0.2, destino="10.44.30.11")
        self.pacote(adaptador, 0.3, destino="10.44.30.12")
        self.pacote(adaptador, 0.4)
        self.assertEqual(len(adaptador.telemetria.agregados), 1)
        self.trial = eventos.SEM_ENSAIO
        self.tick(adaptador, 0.5)

        erro, = self.eventos("error")
        self.assertIn("Limite de agregados", erro["reason"])
        acao, = self.eventos("enforcement")
        self.assertEqual(acao["counters"]["pacotes_agregados"], 2)
        estatisticas, = self.eventos("traffic_stats")
        self.assertEqual(estatisticas["counters"]["by_decision"], {"drop": 4})
        self.assertNotIn("final", estatisticas)
        self.assertTrue(adaptador.telemetria.disponivel)

    def test_pacote_com_ensaio_capturado_antes_da_mudanca(self):
        self.politica["acao_por_omissao"] = "drop"
        adaptador = self.adaptador([])
        ensaio_a = self.trial
        self.trial = eventos.SEM_ENSAIO
        self.pacote(adaptador, 0.2, trial_id=ensaio_a)
        self.tick(adaptador, 0.4)
        linhas = [json.loads(linha) for linha in self.saida.getvalue().splitlines()]
        self.assertEqual([e["type"] for e in linhas], ["enforcement", "traffic_stats"])
        self.assertEqual([e["trial_id"] for e in linhas], [ensaio_a, ensaio_a])
        self.assertTrue(linhas[1]["final"])

    def test_fim_de_alerta_e_bloqueio_mantem_ensaio_de_abertura(self):
        class DetetorTeste(Detetor):
            nome = "teste"
            ataque = "exemplo_icmp_rajada"

            def analisar(self, ctx):
                return Deteccao(self.nome, self.ataque, "teste de ciclo de vida", "block",
                                duracao_s=2, alerta_alvo="alvo-de-teste")

            def limpar(self, agora_mono):
                return ["alvo-de-teste"] if agora_mono >= 3 else []

        adaptador = self.adaptador([DetetorTeste({})])
        ensaio_a = self.trial
        self.pacote(adaptador, 0.2)
        self.trial = "T02-exemplo_icmp_rajada-defended-2"
        self.pacote(adaptador, 0.4)
        self.tick(adaptador, 3)
        fechos = self.eventos("detection_clear")
        self.assertEqual([(e["target"], e["trial_id"]) for e in fechos],
                         [("alvo-de-teste", ensaio_a)])
        acoes = [(e["decision"], e["trial_id"]) for e in self.eventos("enforcement")]
        self.assertEqual(acoes, [("block", ensaio_a), ("block", self.trial), ("unblock", ensaio_a)])

    def test_fecho_exato_emite_marcador_vazio(self):
        adaptador = self.adaptador([])
        ensaio_a = self.trial
        self.pacote(adaptador, 1)
        self.trial = eventos.SEM_ENSAIO
        self.tick(adaptador, 5)
        self.tick(adaptador, 15)
        janelas = self.eventos("traffic_stats")
        self.assertEqual([e["window_s"] for e in janelas], [5, 0, 5, 5])
        self.assertEqual([e["trial_id"] for e in janelas], [ensaio_a] * 2 + [self.trial] * 2)
        self.assertTrue(janelas[1]["final"])
        self.assertEqual(janelas[1]["counters"], {"by_decision": {}, "by_attack": {}})

    def test_escrita_falha_so_depois_do_veredito_e_suspende_novas_permissoes(self):
        config = self.politica["detetores"]["exemplo_icmp_rajada"]
        config.update(max_pacotes=0, modo="detect_only")
        adaptador = self.adaptador(carregar(self.politica))
        pkt = self.fila()

        def falhar(linha):
            self.assertEqual(json.loads(linha)["type"], "detection")
            pkt.accept.assert_called_once_with()
            raise PermissionError("escrita recusada")

        self.segundos = 0.2
        with patch.object(eventos, "_gravar_linha", side_effect=falhar):
            adaptador.tratar_pacote(pkt)
        pkt.drop.assert_not_called()
        bloqueado = self.pacote(adaptador, 0.3)
        bloqueado.drop.assert_called_once_with()
        bloqueado.accept.assert_not_called()
        self.assertIn("Telemetria indisponivel", self.diagnostico.getvalue())
        self.assertIn("PermissionError", self.diagnostico.getvalue())

    def test_falha_da_decisao_descarta_antes_de_tentar_registar_erro(self):
        adaptador = self.adaptador([])
        pkt = self.fila()

        def falhar(linha):
            self.assertEqual(json.loads(linha)["type"], "error")
            pkt.drop.assert_called_once_with()
            raise OSError("destino indisponivel")

        with patch.object(adaptador.motor, "decidir", side_effect=RuntimeError("erro de decisao")):
            with patch.object(eventos, "_gravar_linha", side_effect=falhar):
                adaptador.tratar_pacote(pkt)
        pkt.accept.assert_not_called()
        pkt.drop.assert_called_once_with()
        self.assertIn("erro de decisao", self.diagnostico.getvalue())
        self.assertFalse(adaptador.telemetria.disponivel)

    def test_falha_no_veredito_nao_repete_nem_contabiliza_acao(self):
        adaptador = self.adaptador([])
        pkt = self.fila()
        pkt.accept.side_effect = OSError("falha ao devolver veredito")
        with self.assertRaises(OSError):
            adaptador.tratar_pacote(pkt)
        pkt.drop.assert_not_called()
        pkt.accept.assert_called_once_with()
        self.tick(adaptador, 5)
        self.assertEqual(self.eventos("traffic_stats")[0]["counters"]["by_decision"], {})

    def test_reject_sem_resposta_regista_o_descarte_real(self):
        self.politica["acao_por_omissao"] = "reject"
        adaptador = self.adaptador([])
        pkt = self.pacote(adaptador, 0.1)
        pkt.drop.assert_called_once_with()
        pkt.accept.assert_not_called()
        self.tick(adaptador, 5)
        self.assertEqual([e["decision"] for e in self.eventos("enforcement")], ["drop"])
        self.assertEqual(self.eventos("traffic_stats")[0]["counters"]["by_decision"],
                         {"drop": 1})

    def test_falha_em_repouso_so_retoma_apos_escrita_e_nao_certifica_ensaio_parcial(self):
        adaptador = self.adaptador([])
        ensaio_a = self.trial
        self.pacote(adaptador, 0.1).accept.assert_called_once_with()
        self.tick(adaptador, 5)
        self.pacote(adaptador, 5.1).accept.assert_called_once_with()
        with patch.object(eventos, "_gravar_linha", side_effect=OSError("sem espaco")) as gravar:
            self.tick(adaptador, 10)
            self.pacote(adaptador, 10.5).drop.assert_called_once_with()
            self.tick(adaptador, 11)
            self.assertEqual(gravar.call_count, 2)
        self.pacote(adaptador, 11.5).drop.assert_called_once_with()
        self.tick(adaptador, 12)
        self.pacote(adaptador, 12.1).accept.assert_called_once_with()
        self.trial = "T02-exemplo_icmp_rajada-defended-2"
        self.pacote(adaptador, 12.3).accept.assert_called_once_with()
        ensaio_b = self.trial
        self.trial = eventos.SEM_ENSAIO
        self.tick(adaptador, 12.5)

        erro, = self.eventos("error")
        for trecho in ("inicio=2026-11-26T10:00:10.000", "fim=2026-11-26T10:00:12.000",
                       "ultima_escrita=2026-11-26T10:00:05.000", f"ensaio_no_inicio={ensaio_a}"):
            self.assertIn(trecho, erro["reason"])
        estatisticas = self.eventos("traffic_stats")
        self.assertEqual([e["trial_id"] for e in estatisticas if e.get("final")], [ensaio_b])
        self.assertEqual(len(estatisticas), 3)
        self.assertEqual([e["counters"]["by_decision"] for e in estatisticas],
                         [{"allow": 1}, {"allow": 1}, {"allow": 1}])

    def test_ensaio_ja_ativo_ao_arrancar_fica_sem_fecho_confirmado(self):
        adaptador = Adaptador(Motor(self.politica, []), Telemetria(self.politica), {})
        self.pacote(adaptador, 0.1)
        self.trial = eventos.SEM_ENSAIO
        self.tick(adaptador, 1)
        self.assertNotIn("final", self.eventos("traffic_stats")[0])

    def test_destino_inacessivel_no_arranque_impede_aceitacao_ate_recuperar(self):
        with tempfile.TemporaryDirectory() as pasta, ExitStack() as contexto:
            log = Path(pasta) / "logs" / "eventos.jsonl"
            contexto.enter_context(patch.object(eventos, "LOG_FILE", log))
            contexto.enter_context(patch.object(eventos, "verificar_destino",
                                                self.verificar_destino_real))
            contexto.enter_context(patch.object(eventos, "_gravar_linha", self.gravar_linha_real))
            adaptador = self.adaptador([])
            self.pacote(adaptador, 0.1).drop.assert_called_once_with()
            self.assertFalse(log.exists())
            log.parent.mkdir()
            self.tick(adaptador, 1)
            self.pacote(adaptador, 1.1).accept.assert_called_once_with()
            linha, = log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(json.loads(linha)["type"], "error")

    def test_falha_do_espelho_de_consola_preserva_o_jsonl_e_a_disponibilidade(self):
        adaptador = self.adaptador([])
        consola = Mock()
        consola.write.side_effect = OSError("consola indisponivel")
        with redirect_stdout(consola):
            self.tick(adaptador, 5)
        self.assertEqual(len(self.eventos("traffic_stats")), 1)
        self.pacote(adaptador, 5.1).accept.assert_called_once_with()


class TestFicheiroEnsaio(unittest.TestCase):
    def test_rele_id_apos_substituicao_atomica_com_o_mesmo_mtime(self):
        with tempfile.TemporaryDirectory() as pasta:
            atual = Path(pasta) / "trial_atual"
            proximo = Path(pasta) / "trial_proximo"
            atual.write_text("T01-benign-baseline-1\n", encoding="utf-8")
            info = atual.stat()
            with patch.object(eventos, "TRIAL_FILE", atual), patch.object(
                eventos, "_trial", {"assinatura": None, "valor": eventos.SEM_ENSAIO},
            ):
                self.assertEqual(eventos.trial_atual(), "T01-benign-baseline-1")
                proximo.write_text("T02-benign-baseline-2\n", encoding="utf-8")
                os.utime(proximo, ns=(info.st_atime_ns, info.st_mtime_ns))
                proximo.replace(atual)
                self.assertEqual(eventos.trial_atual(), "T02-benign-baseline-2")


if __name__ == "__main__":
    unittest.main()
