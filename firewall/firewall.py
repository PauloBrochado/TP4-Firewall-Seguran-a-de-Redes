#!/usr/bin/env python3
"""TP4 - Firewall programavel - ponto de entrada.

Caminho de um pacote:
  kernel (iptables FORWARD -> NFQUEUE 0) -> ciclo select() -> tratar_pacote() -> Motor.decidir()
  -> detetores -> decisao -> veredito no kernel -> registo da acao aplicada

Modulos:
  firewall.py          leitura da fila, contexto do pacote, veredito
  motor.py             ordem de decisao e estado dos detetores
  telemetria.py        contadores, janelas e falhas de escrita
  eventos.py           formato e escrita dos eventos JSON
  detetores/base.py    contrato entre o nucleo e os detetores
  detetores/*.py       um ficheiro por detetor
  politica.json        politica por omissao, zonas e configuracao dos detetores
"""

import ipaddress
import json
import os
import select
import socket
import subprocess
import time
from dataclasses import replace

from scapy.all import IP

import eventos
from detetores import carregar
from detetores.base import ACOES, Contexto
from motor import Motor
from politica import selecionar_perfil
from telemetria import Telemetria

QUEUE_NUM = 0
POLITICA = "/app/politica.json"

_nomes_if = {}


def nome_interface(indice):
    """Converte o indice da interface (dado pelo kernel) no nome (ex. eth0)."""
    if indice not in _nomes_if:
        try:
            _nomes_if[indice] = socket.if_indextoname(indice)
        except OSError:
            _nomes_if[indice] = "?"
    return _nomes_if[indice]


def formatar_mac(hw):
    """MAC de origem da trama (bytes do get_hw da NFQUEUE) em texto, ou None.

    No FORWARD a NFQUEUE costuma expor o endereco de hardware de origem; quando
    nao esta disponivel (ou nao sao bytes), devolve None e a politica nao aplica
    a verificacao IP<->MAC a esse pacote.
    """
    if not isinstance(hw, (bytes, bytearray)) or len(hw) < 6:
        return None
    return ":".join(f"{b:02x}" for b in hw[:6])


def mapa_zonas(zonas):
    """Associa cada interface da firewall a uma zona, a partir do seu endereco IP."""
    saida = subprocess.run(["ip", "-o", "-4", "addr", "show"], check=True,
                           capture_output=True, text=True).stdout
    redes = {zona: ipaddress.ip_network(rede) for zona, rede in zonas.items()}
    mapa = {}
    for linha in saida.splitlines():
        partes = linha.split()            # ex.: 2: eth0 inet 10.44.10.254/24 ...
        interface, endereco = partes[1].split("@", 1)[0], partes[3]
        ip_interface = ipaddress.ip_interface(endereco).ip
        for zona, rede in redes.items():
            if ip_interface in rede:
                if interface in mapa and mapa[interface] != zona:
                    raise ValueError(f"Interface {interface} pertence a várias zonas")
                mapa[interface] = zona
    return mapa


class Adaptador:
    def __init__(self, motor, telemetria, zonas):
        self.motor = motor
        self.telemetria = telemetria
        self.zonas = zonas

    def tratar_pacote(self, pkt):
        trial_id = eventos.SEM_ENSAIO
        tempo_mono = time.monotonic()
        tempo_utc = eventos.agora_utc()
        try:
            trial_id = eventos.trial_atual()
            self.telemetria.tick(tempo_mono, tempo_utc, trial_id)
            resultado = None
            if self.telemetria.disponivel:
                if_entrada = nome_interface(pkt.indev)
                if_saida = nome_interface(pkt.outdev)
                ctx = Contexto(
                    ip=IP(pkt.get_payload()),
                    tempo_utc=tempo_utc,
                    tempo_mono=tempo_mono,
                    if_entrada=if_entrada,
                    if_saida=if_saida,
                    zona_entrada=self.zonas.get(if_entrada, "?"),
                    zona_saida=self.zonas.get(if_saida, "?"),
                    trial_id=trial_id,
                    mac_entrada=formatar_mac(pkt.get_hw() if hasattr(pkt, "get_hw") else None),
                )
                resultado = self.motor.decidir(ctx)
                if resultado.decisao.acao not in ACOES:
                    raise ValueError(f"Acao invalida: {resultado.decisao.acao}")
        except Exception as erro:
            pkt.drop()
            self.telemetria.registar_erro(erro, tempo_mono, tempo_utc, trial_id)
            return

        if resultado is None:
            pkt.drop()
            return

        decisao = resultado.decisao
        if decisao.acao == "reject":
            decisao = replace(decisao, acao="drop",
                              motivo=f"{decisao.motivo} (descarte sem rejeicao explicita)")

        if decisao.acao == "allow":
            pkt.accept()
            self.motor.confirmar(resultado)
        else:
            pkt.drop()
        self.telemetria.registar(ctx, resultado, decisao)

    def tick(self):
        agora = time.monotonic()
        tempo_utc = eventos.agora_utc()
        self.telemetria.tick(agora, tempo_utc, eventos.trial_atual())
        if self.telemetria.disponivel:
            expiracoes = self.motor.tick(agora)
            self.telemetria.registar_expiracoes(expiracoes, agora, tempo_utc)


def main():
    from netfilterqueue import NetfilterQueue

    with open(POLITICA, encoding="utf-8") as f:
        politica = selecionar_perfil(json.load(f), os.getenv("TP4_PERFIL"))
    detetores = carregar(politica)
    zonas = mapa_zonas(politica["zonas"])
    if "servicos_permitidos" in politica and set(zonas.values()) != set(politica["zonas"]):
        raise ValueError("Nem todas as zonas da política têm uma interface IPv4")
    adaptador = Adaptador(Motor(politica, detetores), Telemetria(politica), zonas)

    print(f"Perfil: {politica.get('perfil', 'legado')}, zonas: {zonas}", flush=True)
    print("Detetores: " + ", ".join(f"{d.nome} ({d.modo})" for d in detetores), flush=True)

    nfq = NetfilterQueue()
    nfq.bind(QUEUE_NUM, adaptador.tratar_pacote)
    fila = socket.fromfd(nfq.get_fd(), socket.AF_UNIX, socket.SOCK_STREAM)
    print(f"Firewall a escutar a NFQUEUE {QUEUE_NUM}", flush=True)

    # Ciclo principal (uma so thread): espera por pacotes no maximo 1 s.
    # Se chegarem, trata-os todos. Em qualquer caso chama motor.tick(), para
    # as estatisticas e o fim de alertas/bloqueios acontecerem mesmo sem trafego.
    try:
        while True:
            pronto, _, _ = select.select([fila], [], [], 1.0)
            if pronto:
                nfq.run(block=False)
            adaptador.tick()
    except KeyboardInterrupt:
        pass
    finally:
        fila.close()
        nfq.unbind()


if __name__ == "__main__":
    main()
