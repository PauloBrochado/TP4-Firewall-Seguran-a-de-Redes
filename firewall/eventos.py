"""Telemetria: formato e escrita dos eventos JSON.

Cada evento e uma linha JSON em /logs/eventos.jsonl. Campos comuns a todos:
  time      timestamp UTC com milissegundos (ex. 2026-11-19T10:07:59.580+00:00)
  trial_id  identificador do ensaio em curso (lido de /logs/trial_atual)
  type      tipo de evento (ver abaixo)

Tipos de evento:
  detection        um detetor disparou (attack, detector, severity, mode,
                   traffic, reason, proposed_action, counters)
  detection_clear  o alerta de um detetor terminou (attack, detector, target)
  enforcement      a firewall aplicou uma acao diferente de allow (attack,
                   detector, traffic, decision, reason, counters). A chave
                   inclui ensaio, detetor, ataque, decisao e trafego. O contador
                   pacotes_agregados indica o total da chave na janela.
  traffic_stats    contagens por acao e por ataque nos ultimos N segundos
                   (volume de trafego allowed vs blocked/limited)
  error            erro interno da firewall

O resultado de cada ensaio (stopped / reduced / detected_only / not_detected /
benign) NAO e decidido pelos detetores. Fica num evento "trial_outcome"
escrito pelo executor de ensaios depois de avaliar a metrica de sucesso.

Os eventos de detection e de enforcement estao separados de proposito: o
enunciado pede para se ver se a acao se seguiu ao alerta.
"""

import json
import os
import sys
from datetime import datetime, timezone

LOG_FILE = "/logs/eventos.jsonl"
TRIAL_FILE = "/logs/trial_atual"
SEM_ENSAIO = "sem-ensaio"

_linha_incompleta = False
_trial = {"assinatura": None, "valor": SEM_ENSAIO}


def agora_utc():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _assinatura(info):
    return (info.st_dev, info.st_ino, info.st_mtime_ns, info.st_size)


def trial_atual():
    """Le o ID quando muda o ficheiro, incluindo por substituicao atomica."""
    try:
        assinatura = _assinatura(os.stat(TRIAL_FILE))
        if assinatura != _trial["assinatura"]:
            with open(TRIAL_FILE, encoding="utf-8") as f:
                _trial["valor"] = f.read().strip() or SEM_ENSAIO
                _trial["assinatura"] = _assinatura(os.fstat(f.fileno()))
    except FileNotFoundError:
        _trial.update(assinatura=None, valor=SEM_ENSAIO)
    return _trial["valor"]


def verificar_destino():
    """Confirma que o caminho pode ser aberto para acrescentar eventos."""
    with open(LOG_FILE, "ab", buffering=0):
        pass


def _gravar_linha(linha):
    global _linha_incompleta
    # Isola um fragmento deixado por uma escrita parcial. O leitor pode
    # reconhecer a linha invalida e continuar pelos eventos seguintes.
    dados = (("\n" if _linha_incompleta else "") + linha + "\n").encode("utf-8")
    with open(LOG_FILE, "ab", buffering=0) as ficheiro:
        escritos = ficheiro.write(dados)
        if escritos != len(dados):
            _linha_incompleta = _linha_incompleta or bool(escritos)
            raise OSError("escrita parcial de um evento JSONL")
    _linha_incompleta = False


def emitir(tipo, *, tempo_utc=None, trial_id=None, **campos):
    evento = {
        "time": tempo_utc if tempo_utc is not None else agora_utc(),
        "trial_id": trial_id if trial_id is not None else trial_atual(),
        "type": tipo,
    }
    evento.update(campos)
    linha = json.dumps(evento, allow_nan=False)
    _gravar_linha(linha)
    try:
        print(linha, flush=True)
    except (OSError, ValueError):
        pass  # o JSONL foi gravado, mesmo se o espelho de consola falhar


def diagnostico(mensagem):
    """Canal independente do JSONL, recolhido pelos logs do contentor."""
    try:
        print(mensagem, file=sys.stderr, flush=True)
    except (OSError, ValueError):
        pass


def deteccao(ctx, d, modo, *, trial_id):
    emitir("detection",
           tempo_utc=ctx.tempo_utc, trial_id=trial_id,
           attack=d.ataque, detector=d.detetor, severity=d.severidade, mode=modo,
           traffic=ctx.trafego(), reason=d.motivo, proposed_action=d.acao,
           counters=d.contadores)


def deteccao_terminada(detetor, ataque, alvo, *, tempo_utc, trial_id, motivo):
    emitir("detection_clear",
           tempo_utc=tempo_utc, trial_id=trial_id,
           attack=ataque, detector=detetor, target=alvo,
           reason=motivo)


def enforcement(trafego, decisao, agregados, *, tempo_utc, trial_id):
    contadores = dict(decisao.contadores)
    contadores["pacotes_agregados"] = agregados
    emitir("enforcement",
           tempo_utc=tempo_utc, trial_id=trial_id,
           attack=decisao.ataque, detector=decisao.detetor, traffic=trafego,
           decision=decisao.acao, reason=decisao.motivo, counters=contadores)


def fim_bloqueio(ip, bloqueio, *, tempo_utc):
    emitir("enforcement",
           tempo_utc=tempo_utc, trial_id=bloqueio.trial_id,
           attack=bloqueio.ataque, detector=bloqueio.detetor,
           traffic={"src": ip}, decision="unblock",
           reason="fim do bloqueio temporario", counters={})


def estatisticas(janela_s, por_acao, por_ataque, *, tempo_utc, trial_id, final=False):
    campos = {"final": True} if final else {}
    emitir("traffic_stats", window_s=janela_s,
           tempo_utc=tempo_utc, trial_id=trial_id,
           counters={"by_decision": dict(por_acao), "by_attack": dict(por_ataque)},
           **campos)


def erro(mensagem, *, trial_id=None, tempo_utc=None):
    emitir("error", tempo_utc=tempo_utc, trial_id=trial_id, reason=mensagem)
