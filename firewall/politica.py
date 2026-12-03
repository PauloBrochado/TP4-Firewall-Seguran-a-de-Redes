"""Perfis de serviço e autorização de IPv4 com estado de retorno."""

import ipaddress
from collections import Counter
from dataclasses import dataclass, replace
from math import isfinite
from typing import Optional

from scapy.layers.inet import ICMP, TCP

MODOS_DETETOR = ("off", "detect_only", "enforce")
LIMITES = {
    "max_ligacoes": 4096,
    "syn_s": 10,
    "tcp_s": 120,
    "fecho_tcp_s": 15,
    "icmp_s": 5,
    "max_alertas": 1024,
    "alerta_s": 120,
    "max_bloqueios": 256,
    "max_bloqueio_s": 120,
    "max_agregados": 2048,
}

FIN, SYN, RST, ACK = 1, 2, 4, 16
CONTROLO_TCP = FIN | SYN | RST | ACK


def positivo(valor, nome, *, inteiro=False):
    tipos = (int,) if inteiro else (int, float)
    if type(valor) not in tipos or not isfinite(valor) or valor <= 0:
        raise ValueError(f"{nome} deve ser um número {'inteiro ' if inteiro else ''}positivo e finito")
    return valor


def limites(politica):
    definidos = politica.get("limites", {})
    if not isinstance(definidos, dict) or definidos.keys() - LIMITES.keys():
        raise ValueError("Chaves inválidas nos limites da firewall")
    return {nome: positivo(definidos.get(nome, valor), nome, inteiro=nome.startswith("max_")
                           and nome != "max_bloqueio_s")
            for nome, valor in LIMITES.items()}


def selecionar_perfil(config, nome=None):
    """Resolve um perfil do ficheiro. Também aceita a configuração plana antiga."""
    if "perfis" not in config:
        if nome is not None:
            raise ValueError(f"A configuração antiga não define o perfil {nome}")
        return config

    nome = nome if nome is not None else config["perfil_por_omissao"]
    if nome not in config["perfis"]:
        raise ValueError(f"Perfil desconhecido: {nome}")
    perfil = config["perfis"][nome]
    servicos = config["servicos"]
    permitidos = perfil["permitir"]
    if (not isinstance(permitidos, list) or any(not isinstance(item, str) for item in permitidos)
            or set(permitidos) - servicos.keys()):
        raise ValueError(f"Serviços inválidos no perfil {nome}")
    modos = perfil.get("modos_detetores", {})
    if (not isinstance(modos, dict) or modos.keys() - config["detetores"].keys()
            or any(modo not in MODOS_DETETOR for modo in modos.values())):
        raise ValueError(f"Modos de detetor inválidos no perfil {nome}")
    return {
        **config,
        "perfil": nome,
        "acao_por_omissao": "drop",
        "servicos_permitidos": frozenset(permitidos),
        "detetores": {detetor: {**opcoes, "modo": modos.get(detetor, opcoes.get("modo", "enforce"))}
                     for detetor, opcoes in config["detetores"].items()},
    }


@dataclass(frozen=True)
class Regra:
    nome: str
    expira: float
    rotulo_bloqueio: Optional[str]


@dataclass(frozen=True)
class Estado:
    fase: str
    expira: float
    fim_regra: float
    ack_cliente: int = 0
    ack_servidor: int = 0


@dataclass
class Permissao:
    permitida: bool
    motivo: str
    ataque: Optional[str] = None
    atualizacao: Optional[tuple] = None
    origem_incompativel: bool = False
    pendentes_syn: Optional[tuple] = None


class PoliticaServicos:
    def __init__(self, politica, agora):
        self.limites = limites(politica)
        self.estados = {}
        self.syn_por_servico = Counter()
        self.syn_por_origem = Counter()
        self.zonas = {zona: ipaddress.IPv4Network(rede) for zona, rede in politica["zonas"].items()}
        redes = list(self.zonas.values())
        if len(redes) < 2 or any(rede.overlaps(outra) for i, rede in enumerate(redes)
                                 for outra in redes[i + 1:]):
            raise ValueError("São necessárias redes IPv4 distintas e sem sobreposição")
        self.permitidos = politica["servicos_permitidos"]
        self.regras = {}
        for nome, dados in politica["servicos"].items():
            entrada, saida = dados["entrada"], dados["saida"]
            destino = ipaddress.IPv4Address(dados["destino"])
            if entrada == saida or entrada not in self.zonas or saida not in self.zonas:
                raise ValueError(f"Zonas inválidas no serviço {nome}")
            if destino not in self.zonas[saida] or destino in (
                self.zonas[saida].network_address, self.zonas[saida].broadcast_address,
            ):
                raise ValueError(f"Destino inválido no serviço {nome}")
            protocolo = dados["protocolo"]
            porta = dados.get("porta")
            if protocolo == "tcp":
                if type(porta) is not int or not 1 <= porta <= 65535:
                    raise ValueError(f"Porta TCP inválida no serviço {nome}")
            elif protocolo != "icmp" or porta is not None:
                raise ValueError(f"Protocolo ou porta inválidos no serviço {nome}")
            duracao = dados.get("duracao_s")
            expira = float("inf") if duracao is None else agora + positivo(duracao, nome)
            chave = (entrada, saida, str(destino), protocolo, porta)
            if chave in self.regras:
                raise ValueError(f"Serviço duplicado: {nome}")
            rotulo = dados.get("rotulo_bloqueio")
            if rotulo is not None and (rotulo, protocolo, porta) != (
                "telnet_password_sniffing", "tcp", 23,
            ):
                raise ValueError(f"Rótulo de política inválido no serviço {nome}")
            self.regras[chave] = Regra(nome, expira, rotulo)

    def avaliar(self, ctx):
        ip = ctx.ip
        entrada = self.zonas.get(ctx.zona_entrada)
        saida = self.zonas.get(ctx.zona_saida)
        if entrada is None or saida is None or entrada == saida or any(
            interface in (None, "", "?") for interface in (ctx.if_entrada, ctx.if_saida)
        ):
            return Permissao(False, "interfaces ou zonas do percurso desconhecidas")

        if ip.version != 4 or ip.frag or ip.flags.MF:
            return Permissao(False, "IPv4 sem fragmentos requerido pela política")
        for origem, endereco, rede in ((True, ip.src, entrada), (False, ip.dst, saida)):
            ip_endereco = ipaddress.IPv4Address(endereco)
            if ip_endereco not in rede or ip_endereco in (rede.network_address, rede.broadcast_address):
                return Permissao(False, "endereço incompatível com a zona do percurso",
                                 origem_incompativel=origem)

        if ip.proto == 6 and isinstance(ip.payload, TCP):
            return self._tcp(ctx, ip.payload)
        if ip.proto == 1 and isinstance(ip.payload, ICMP):
            return self._icmp(ctx, ip.payload)
        return Permissao(False, "protocolo sem regra ou cabeçalho indisponível")

    def _regra(self, ctx, protocolo, porta):
        return self.regras.get((ctx.zona_entrada, ctx.zona_saida, ctx.ip.dst, protocolo, porta))

    def _negacao_servico(self, regra, agora):
        if regra is None:
            return Permissao(False, "serviço ou direção sem regra")
        if regra.nome not in self.permitidos or regra.expira <= agora:
            return Permissao(False, f"serviço {regra.nome} vedado no perfil ou fora do prazo",
                             regra.rotulo_bloqueio)
        return None

    def _estado(self, chave, agora):
        estado = self.estados.get(chave)
        if estado and estado.expira <= agora:
            self.confirmar((chave, None))
            return None
        return estado

    def _novo(self, chave, estado, motivo, agora):
        if chave not in self.estados and len(self.estados) >= self.limites["max_ligacoes"]:
            self.expirar(agora)
            if len(self.estados) >= self.limites["max_ligacoes"]:
                return Permissao(False, "limite de ligações ou pedidos pendentes atingido")
        return Permissao(True, motivo, atualizacao=(chave, estado))

    def _tcp(self, ctx, tcp):
        ip = ctx.ip
        agora = ctx.tempo_mono
        direta = ("tcp", ip.src, ip.dst, tcp.sport, tcp.dport)
        inversa = ("tcp", ip.dst, ip.src, tcp.dport, tcp.sport)
        flags = int(tcp.flags) & CONTROLO_TCP
        # Tanto novas ligações como retransmissões seguem o handshake sem dados.
        if flags & SYN and bytes(tcp.payload):
            return Permissao(False, "dados no SYN fora do âmbito da política")
        estado = self._estado(direta, agora)
        if estado:
            return self._tcp_existente(direta, estado, tcp, flags, agora, retorno=False)
        estado = self._estado(inversa, agora)
        if estado:
            return self._tcp_existente(inversa, estado, tcp, flags, agora, retorno=True)

        regra = self._regra(ctx, "tcp", tcp.dport)
        negacao = self._negacao_servico(regra, agora)
        if negacao:
            return negacao
        if flags != SYN or tcp.sport == 0:
            return Permissao(False, "TCP sem ligação autorizada ou SYN de abertura")
        ack_cliente = (tcp.seq + 1) % (2 ** 32)
        expira = min(agora + self.limites["syn_s"], regra.expira)
        permissao = self._novo(direta, Estado("syn", expira, regra.expira, ack_cliente),
                               f"abertura TCP autorizada para {regra.nome}", agora)
        permissao.pendentes_syn = (
            self.syn_por_origem[ip.src, ip.dst, tcp.dport],
            self.syn_por_servico[ip.dst, tcp.dport],
        )
        return permissao

    def _tcp_existente(self, chave, estado, tcp, flags, agora, *, retorno):
        if estado.fase in ("syn", "syn_ack"):
            if not retorno and flags == SYN and (tcp.seq + 1) % (2 ** 32) == estado.ack_cliente:
                return Permissao(True, "retransmissão do SYN autorizado")
            if retorno and flags == (SYN | ACK) and tcp.ack == estado.ack_cliente:
                ack_servidor = (tcp.seq + 1) % (2 ** 32)
                if estado.fase == "syn" or estado.ack_servidor == ack_servidor:
                    novo = replace(estado, fase="syn_ack", ack_servidor=ack_servidor)
                    return Permissao(True, "SYN-ACK da ligação autorizada", atualizacao=(chave, novo))
            if retorno and flags == (RST | ACK) and tcp.ack == estado.ack_cliente:
                return Permissao(True, "recusa da ligação pelo serviço", atualizacao=(chave, None))
            if (estado.fase == "syn_ack" and not retorno and flags == ACK
                    and tcp.seq == estado.ack_cliente and tcp.ack == estado.ack_servidor):
                expira = min(agora + self.limites["tcp_s"], estado.fim_regra)
                novo = replace(estado, fase="aberta", expira=expira)
                return Permissao(True, "handshake TCP confirmado", atualizacao=(chave, novo))
            return Permissao(False, "segmento incompatível com a fase do handshake")

        if (retorno and flags == (SYN | ACK) and tcp.ack == estado.ack_cliente
                and (tcp.seq + 1) % (2 ** 32) == estado.ack_servidor):
            return Permissao(True, "retransmissão do SYN-ACK autorizado")
        if flags in (RST, RST | ACK):
            return Permissao(True, "fim da ligação TCP por reset", atualizacao=(chave, None))
        if flags not in (ACK, FIN | ACK):
            return Permissao(False, "segmento incompatível com uma ligação TCP aberta")
        if estado.fase == "fecho":
            return Permissao(True, "segmento de ligação TCP em fecho")
        fase = "fecho" if flags & FIN else "aberta"
        prazo = self.limites["fecho_tcp_s"] if fase == "fecho" else self.limites["tcp_s"]
        expira = min(agora + prazo, estado.fim_regra)
        return Permissao(True, "segmento de ligação TCP autorizada",
                         atualizacao=(chave, replace(estado, fase=fase, expira=expira)))

    def _icmp(self, ctx, icmp):
        ip = ctx.ip
        agora = ctx.tempo_mono
        if icmp.type == 0 and icmp.code == 0:
            chave = ("icmp", ip.dst, ip.src, icmp.id, icmp.seq)
            if self._estado(chave, agora):
                return Permissao(True, "resposta ICMP a pedido autorizado", atualizacao=(chave, None))
            return Permissao(False, "resposta ICMP sem pedido autorizado")
        if icmp.type != 8 or icmp.code != 0:
            return Permissao(False, "tipo ICMP fora das regras de diagnóstico")
        regra = self._regra(ctx, "icmp", None)
        negacao = self._negacao_servico(regra, agora)
        if negacao:
            return negacao
        chave = ("icmp", ip.src, ip.dst, icmp.id, icmp.seq)
        expira = min(agora + self.limites["icmp_s"], regra.expira)
        return self._novo(chave, Estado("eco", expira, regra.expira),
                          "pedido ICMP de diagnóstico autorizado", agora)

    def confirmar(self, atualizacao):
        if atualizacao is None:
            return
        chave, estado = atualizacao
        anterior = self.estados.get(chave)
        era_pendente = anterior is not None and anterior.fase in ("syn", "syn_ack")
        fica_pendente = estado is not None and estado.fase in ("syn", "syn_ack")
        if era_pendente != fica_pendente:
            _, origem, destino, _, porta = chave
            variacao = 1 if fica_pendente else -1
            for contagem, indice in (
                (self.syn_por_origem, (origem, destino, porta)),
                (self.syn_por_servico, (destino, porta)),
            ):
                contagem[indice] += variacao
                if contagem[indice] == 0:
                    del contagem[indice]
        if estado is None:
            self.estados.pop(chave, None)
        else:
            self.estados[chave] = estado

    def expirar(self, agora):
        for chave in [chave for chave, estado in self.estados.items() if estado.expira <= agora]:
            self.confirmar((chave, None))
