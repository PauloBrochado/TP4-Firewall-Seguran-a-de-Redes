"""Decisao e estado dos detetores, sem acesso a fila ou ao ficheiro de eventos."""

import time
from dataclasses import dataclass, field, replace
from typing import Any, Dict, List, Optional, Tuple

from detetores.base import ACOES, Deteccao
from politica import PoliticaServicos, limites, positivo

SEVERIDADE = {acao: i for i, acao in enumerate(ACOES)}


@dataclass
class Decisao:
    acao: str
    motivo: str
    detetor: str
    ataque: Optional[str] = None
    contadores: Dict[str, Any] = field(default_factory=dict)


@dataclass
class Bloqueio:
    expira: float
    detetor: str
    ataque: str
    trial_id: str


@dataclass
class Expiracoes:
    bloqueios: List[Tuple[str, Bloqueio]] = field(default_factory=list)
    alertas: List[Tuple[str, str, str, str, str]] = field(default_factory=list)


@dataclass
class Resultado:
    decisao: Decisao
    alertas: List[Tuple[Deteccao, str]] = field(default_factory=list)
    expiracoes: Expiracoes = field(default_factory=Expiracoes)
    atualizacao: Optional[tuple] = None


class Motor:
    def __init__(self, politica, detetores):
        self.politica = politica
        self.detetores = detetores
        if politica["acao_por_omissao"] not in ACOES:
            raise ValueError("Ação por omissão inválida")
        self.limites = limites(politica)
        agora = time.monotonic()
        self.servicos = (PoliticaServicos(politica, agora)
                         if "servicos_permitidos" in politica else None)
        self.bloqueios = {}
        self.alertas = {}         # (detetor, alvo) -> (trial_id, ataque, expira)
        self.ultima_limpeza = agora

    def decidir(self, ctx):
        expiracoes = self.tick(ctx.tempo_mono)
        src = ctx.ip.src
        chave = (ctx.zona_entrada, src)
        permissao = self.servicos.avaliar(ctx) if self.servicos else None
        if permissao is not None and not permissao.permitida:
            return self._recusa_politica(ctx, permissao, expiracoes)

        bloqueio = self.bloqueios.get(chave)
        if bloqueio and bloqueio.expira > ctx.tempo_mono:
            restante = bloqueio.expira - ctx.tempo_mono
            decisao = Decisao("block", f"bloqueio temporario ativo (faltam {restante:.0f} s)",
                              bloqueio.detetor, bloqueio.ataque,
                              {"segundos_restantes": round(restante, 1)})
            return Resultado(decisao, expiracoes=expiracoes)

        alertas = []
        candidatas = []
        if permissao is not None and permissao.pendentes_syn is not None:
            ctx = replace(ctx, pendentes_syn=permissao.pendentes_syn)
        for detetor in self.detetores:
            deteccao = detetor.analisar(ctx)
            if deteccao is None:
                continue
            self._recolher_alerta(deteccao, detetor.modo, ctx, alertas, expiracoes)
            if detetor.modo == "enforce" and deteccao.acao != "allow":
                candidatas.append(deteccao)

        atualizacao = None
        if candidatas:
            pior = min(candidatas, key=lambda d: (-SEVERIDADE[d.acao], d.detetor))
            decisao = Decisao(pior.acao, pior.motivo, pior.detetor, pior.ataque, pior.contadores)
            if pior.acao == "block":
                motivo = self._guardar_bloqueio(pior, ctx, expiracoes)
                if motivo:
                    decisao = replace(decisao, acao="drop", motivo=f"{pior.motivo} ({motivo})")
        elif permissao is not None:
            decisao = Decisao("allow", permissao.motivo, "politica")
            atualizacao = permissao.atualizacao
        else:
            decisao = Decisao(self.politica["acao_por_omissao"], "politica por omissao", "politica")

        return Resultado(decisao, alertas, expiracoes, atualizacao)

    def _recusa_politica(self, ctx, permissao, expiracoes):
        decisao = Decisao("drop", permissao.motivo, "politica", permissao.ataque)
        alertas = []
        if permissao.origem_incompativel and ctx.ip.proto == 1:
            for detetor in self.detetores:
                deteccao = detetor.analisar_origem_incompativel(ctx)
                if deteccao is None:
                    continue
                self._recolher_alerta(deteccao, detetor.modo, ctx, alertas, expiracoes)
                if detetor.modo == "enforce" and deteccao.acao == "drop":
                    decisao = Decisao("drop", deteccao.motivo, deteccao.detetor,
                                      deteccao.ataque, deteccao.contadores)
        return Resultado(decisao, alertas, expiracoes)

    def _recolher_alerta(self, deteccao, modo, ctx, alertas, expiracoes):
        if deteccao.nova is False:
            return
        if deteccao.nova is None:
            chave = (deteccao.detetor, deteccao.alerta_alvo or ctx.ip.src)
            anterior = self.alertas.get(chave)
            if anterior is not None:
                if anterior[0] == ctx.trial_id:
                    return
                self._expirar_alerta(chave, expiracoes, "mudança de ensaio")
        alertas.append((deteccao, modo))
        self._guardar_alerta(deteccao, ctx, expiracoes)

    def confirmar(self, resultado):
        """Confirma o estado proposto só depois do accept() na fila."""
        if self.servicos and resultado.decisao.acao == "allow":
            self.servicos.confirmar(resultado.atualizacao)

    def _guardar_bloqueio(self, deteccao, ctx, expiracoes):
        alvo = deteccao.alvo or ctx.ip.src
        if alvo != ctx.ip.src:
            return "o bloqueio deve incidir sobre a origem observada"
        try:
            duracao = positivo(deteccao.duracao_s, "duração do bloqueio")
        except ValueError:
            return "duração do bloqueio inválida"
        if duracao > self.limites["max_bloqueio_s"]:
            return "duração do bloqueio acima do limite"
        chave = (ctx.zona_entrada, alvo)
        self._expirar_bloqueios(ctx.tempo_mono, expiracoes)
        if len(self.bloqueios) >= self.limites["max_bloqueios"]:
            return "limite de bloqueios atingido"
        self.bloqueios[chave] = Bloqueio(ctx.tempo_mono + duracao, deteccao.detetor,
                                         deteccao.ataque, ctx.trial_id)
        return None

    def _guardar_alerta(self, deteccao, ctx, expiracoes):
        chave = (deteccao.detetor, deteccao.alerta_alvo or ctx.ip.src)
        if chave not in self.alertas and len(self.alertas) >= self.limites["max_alertas"]:
            antigo = next(iter(self.alertas))
            self._expirar_alerta(antigo, expiracoes, "acompanhamento terminado por limite de alertas")
        self.alertas[chave] = (ctx.trial_id, deteccao.ataque,
                               ctx.tempo_mono + self.limites["alerta_s"])

    def _expirar_alerta(self, chave, expiracoes, motivo):
        detector, alvo = chave
        trial_id, ataque, _ = self.alertas.pop(chave)
        expiracoes.alertas.append((detector, ataque, alvo, trial_id, motivo))

    def _expirar_bloqueios(self, agora, expiracoes):
        for chave in [chave for chave, b in self.bloqueios.items() if b.expira <= agora]:
            expiracoes.bloqueios.append((chave[1], self.bloqueios.pop(chave)))

    def tick(self, agora):
        """Expira estado sem emitir eventos. O adaptador encaminha as observacoes."""
        expiracoes = Expiracoes()
        if agora - self.ultima_limpeza < 1:
            return expiracoes
        self.ultima_limpeza = agora

        if self.servicos:
            self.servicos.expirar(agora)
        self._expirar_bloqueios(agora, expiracoes)
        for detetor in self.detetores:
            for alvo in detetor.limpar(agora):
                chave = (detetor.nome, alvo)
                if chave in self.alertas:
                    self._expirar_alerta(chave, expiracoes, "indicador deixou de disparar")
        for chave in [chave for chave, (_, _, prazo) in self.alertas.items() if prazo <= agora]:
            self._expirar_alerta(chave, expiracoes, "prazo de acompanhamento do alerta expirou")
        return expiracoes
