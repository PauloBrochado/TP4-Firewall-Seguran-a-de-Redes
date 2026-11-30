"""Contabilidade dos vereditos, janelas de ensaio e disponibilidade do JSONL."""

import time
from collections import Counter
from copy import deepcopy
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from math import isfinite

import eventos
from motor import Decisao
from politica import limites


@dataclass
class Agregado:
    decisao: Decisao
    trafego: dict
    tempo_utc: str
    trial_id: str
    pacotes: int = 1


class Telemetria:
    def __init__(self, politica):
        self.intervalo_stats = politica["intervalo_estatisticas_s"]
        self.intervalo_enf = politica["intervalo_eventos_enforcement_s"]
        self.max_agregados = limites(politica)["max_agregados"]
        self.saturou_agregados = False
        if not all(isfinite(i) and i > 0 for i in (self.intervalo_stats, self.intervalo_enf)):
            raise ValueError("Os intervalos de telemetria devem ser positivos e finitos")

        self.trial_id = eventos.trial_atual()
        # Um ensaio que ja estava ativo pode ter dados anteriores ao processo.
        self.ensaio_com_lacuna = self.trial_id != eventos.SEM_ENSAIO
        self.lacuna = None
        self.proxima_tentativa = 0
        self.ultima_escrita = None
        self.agregados = {}
        self.por_acao = Counter()
        self.por_ataque = Counter()
        agora = time.monotonic()
        self.inicio_enf = agora
        self.inicio_stats = agora
        try:
            eventos.verificar_destino()
        except OSError as erro:
            self._sinalizar_falha(erro, agora, eventos.agora_utc())

    @property
    def disponivel(self):
        return self.lacuna is None

    def _publicar(self, escrever, *args, **campos):
        escrever(*args, **campos)
        self.ultima_escrita = eventos.agora_utc()

    def _sinalizar_falha(self, erro, agora, tempo_utc):
        causa = f"{type(erro).__name__}: {erro}"
        self.lacuna = (tempo_utc, self.trial_id, causa)
        self.proxima_tentativa = agora + 1
        self.agregados.clear()
        self.por_acao.clear()
        self.por_ataque.clear()
        ultima = self.ultima_escrita or "nenhuma"
        eventos.diagnostico(
            f"Telemetria indisponivel desde {tempo_utc}, ensaio {self.trial_id}, "
            f"ultima escrita {ultima}, causa {causa}"
        )

    def _tentar_recuperar(self, agora, tempo_utc, trial_id):
        if agora < self.proxima_tentativa:
            return
        inicio, ensaio_inicio, causa = self.lacuna
        ultima = self.ultima_escrita or "nenhuma"
        mensagem = (
            f"Lacuna de telemetria: inicio={inicio}, fim={tempo_utc}, "
            f"ultima_escrita={ultima}, ensaio_no_inicio={ensaio_inicio}, "
            f"ensaio_na_retoma={trial_id}, causa={causa}"
        )
        try:
            self._publicar(eventos.erro, mensagem, trial_id=trial_id, tempo_utc=tempo_utc)
        except OSError:
            self.proxima_tentativa = agora + 1
            return
        self.lacuna = None
        self.trial_id = trial_id
        self.ensaio_com_lacuna = True
        self.saturou_agregados = False
        self.inicio_enf = agora
        self.inicio_stats = agora
        eventos.diagnostico(mensagem)

    def tick(self, agora, tempo_utc, trial_id):
        if not self.disponivel:
            self._tentar_recuperar(agora, tempo_utc, trial_id)
            return
        try:
            self._avancar_janelas(agora, tempo_utc, trial_id)
        except Exception as erro:
            self._sinalizar_falha(erro, agora, tempo_utc)

    def _avancar_janelas(self, agora, tempo_utc, trial_id):
        janelas_enf = int((agora - self.inicio_enf) / self.intervalo_enf)
        if janelas_enf:
            self._publicar_agregados()
            self.saturou_agregados = False
            self.inicio_enf += janelas_enf * self.intervalo_enf

        fim = self.inicio_stats + self.intervalo_stats
        while fim <= agora:
            utc_fim = datetime.fromisoformat(tempo_utc) - timedelta(seconds=agora - fim)
            self._publicar_estatisticas(fim, utc_fim.isoformat(timespec="milliseconds"))
            fim = self.inicio_stats + self.intervalo_stats

        if trial_id != self.trial_id:
            self._publicar_agregados()
            self.saturou_agregados = False
            final = self.trial_id != eventos.SEM_ENSAIO and not self.ensaio_com_lacuna
            if final or agora > self.inicio_stats or self.por_acao:
                self._publicar_estatisticas(agora, tempo_utc, final=final)
            self.inicio_enf = agora
            self.trial_id = trial_id
            self.ensaio_com_lacuna = False

    def registar(self, ctx, resultado, decisao_aplicada):
        """Chamado apos o veredito. Um erro de registo nunca repete o veredito."""
        try:
            self._publicar_expiracoes(resultado.expiracoes, ctx.tempo_utc)
            for deteccao, modo in resultado.alertas:
                self._publicar(eventos.deteccao, ctx, deteccao, modo, trial_id=ctx.trial_id)
            self._contar(ctx, decisao_aplicada)
        except Exception as erro:
            self._sinalizar_falha(erro, ctx.tempo_mono, ctx.tempo_utc)

    def registar_expiracoes(self, expiracoes, agora, tempo_utc):
        try:
            self._publicar_expiracoes(expiracoes, tempo_utc)
        except Exception as erro:
            self._sinalizar_falha(erro, agora, tempo_utc)

    def registar_erro(self, erro, agora, tempo_utc, trial_id):
        mensagem = f"{type(erro).__name__}: {erro}"
        if not self.disponivel:
            eventos.diagnostico(mensagem)
            return
        try:
            self._publicar(eventos.erro, mensagem, trial_id=trial_id, tempo_utc=tempo_utc)
        except OSError as falha:
            eventos.diagnostico(mensagem)
            self._sinalizar_falha(falha, agora, tempo_utc)

    def _contar(self, ctx, decisao):
        self.por_acao[decisao.acao] += 1
        if decisao.acao == "allow":
            return
        self.por_ataque[decisao.ataque or "politica"] += 1
        trafego = ctx.trafego()
        chave = (ctx.trial_id, decisao.detetor, decisao.ataque, decisao.acao,
                 tuple(sorted(trafego.items())))
        agregado = self.agregados.get(chave)
        if agregado is None:
            if len(self.agregados) >= self.max_agregados:
                if not self.saturou_agregados:
                    self.saturou_agregados = True
                    self.ensaio_com_lacuna = True
                    self._publicar(
                        eventos.erro, "Limite de agregados atingido, ações de novas chaves omitidas",
                        tempo_utc=ctx.tempo_utc, trial_id=ctx.trial_id,
                    )
                return
            primeira = replace(decisao, contadores=deepcopy(decisao.contadores))
            self.agregados[chave] = Agregado(primeira, trafego, ctx.tempo_utc, ctx.trial_id)
        else:
            agregado.pacotes += 1

    def _publicar_agregados(self):
        for agregado in self.agregados.values():
            self._publicar(eventos.enforcement, agregado.trafego, agregado.decisao, agregado.pacotes,
                           tempo_utc=agregado.tempo_utc, trial_id=agregado.trial_id)
        self.agregados.clear()

    def _publicar_estatisticas(self, fim, tempo_utc, *, final=False):
        self._publicar(eventos.estatisticas, fim - self.inicio_stats, self.por_acao, self.por_ataque,
                       tempo_utc=tempo_utc, trial_id=self.trial_id, final=final)
        self.por_acao.clear()
        self.por_ataque.clear()
        self.inicio_stats = fim

    def _publicar_expiracoes(self, expiracoes, tempo_utc):
        for ip, bloqueio in expiracoes.bloqueios:
            self._publicar(eventos.fim_bloqueio, ip, bloqueio, tempo_utc=tempo_utc)
        for detetor, ataque, alvo, trial_id, motivo in expiracoes.alertas:
            self._publicar(eventos.deteccao_terminada, detetor, ataque, alvo,
                           tempo_utc=tempo_utc, trial_id=trial_id, motivo=motivo)
