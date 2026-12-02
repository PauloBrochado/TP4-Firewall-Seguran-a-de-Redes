"""Registo dos detetores disponiveis.

Para acrescentar um detetor: importar a classe aqui, junta-la a DISPONIVEIS
e acrescentar a sua configuracao em politica.json (secao "detetores").
"""

from politica import MODOS_DETETOR

from .exemplo_icmp_rajada import ExemploIcmpRajada
from .tcp_rst import TcpRst
from .tcp_session_hijacking import TcpSessionHijacking

DISPONIVEIS = {
    ExemploIcmpRajada.nome: ExemploIcmpRajada,
    TcpRst.nome: TcpRst,
    TcpSessionHijacking.nome: TcpSessionHijacking,
}


def carregar(politica):
    """Cria os detetores configurados em politica.json (exceto os que estao em modo "off")."""
    ativos = []
    for nome, config in politica["detetores"].items():
        if nome not in DISPONIVEIS:
            raise ValueError(f"Detetor desconhecido em politica.json: {nome}")
        modo = config.get("modo", "enforce")
        if modo not in MODOS_DETETOR:
            raise ValueError(f"Modo inválido para {nome}: {modo}")
        if modo != "off":
            ativos.append(DISPONIVEIS[nome](config))
    return ativos
