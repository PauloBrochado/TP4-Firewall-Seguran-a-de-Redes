"""Detetor de Reverse Shell (TP2, task 4: reverse shell via TCP session hijacking).

Serve o cenario `reverse_shell` da Pessoa 4. O ataque tem duas etapas: injetar
numa sessao Telnet um comando que o servidor executa (ex. `/dev/tcp/.../9090`) e
deixar o servidor abrir uma ligacao de retorno (reverse shell) para o atacante.

A firewall encaminha entre as zonas `servidores` e `clientes`. Um servidor
protegido nunca inicia ligacoes para a rede dos clientes, por isso uma nova
ligacao TCP de saida dessa zona e o canal de retorno da reverse shell.

  Indicador : SYN puro iniciado na zona `servidores` em direcao a zona `clientes`
              (nova ligacao de saida do servidor protegido)
  Resposta  : drop (contem a ligacao antes de o handshake terminar)
  Fim       : o alerta termina quando a origem deixa de tentar abrir ligacoes de
              saida durante janela_s segundos (ver limpar())

Em `detect_only` regista a tentativa sem a travar, para medir a condicao nao
mitigada. Em `enforce` descarta o SYN, pelo que a sessao de retorno nunca abre.
"""

from collections import deque

from scapy.all import TCP

from politica import positivo

from .base import Deteccao, Detetor

SYN, ACK = 0x02, 0x10


class ReverseShell(Detetor):
    nome = "reverse_shell"
    ataque = "reverse_shell"

    def __init__(self, config):
        super().__init__(config)
        self.janela = positivo(config["janela_s"], "janela reverse_shell")
        self.max_origens = positivo(config.get("max_origens", 1024), "max_origens", inteiro=True)
        self.zona_protegida = config.get("zona_protegida", "servidores")
        self.zona_externa = config.get("zona_externa", "clientes")
        self.historico = {}       # origem -> (instantes dos SYN, destinos distintos)
        self.em_alerta = set()    # origens com alerta ativo

    def _esquecer_antigos(self, fila, agora):
        while fila and fila[0] < agora - self.janela:
            fila.popleft()

    def analisar(self, ctx):
        ip = ctx.ip
        if TCP not in ip:
            return None
        # Apenas SYN puro: um SYN-ACK ou dados de retorno de uma ligacao
        # iniciada pelo cliente nao sao uma nova ligacao de saida do servidor.
        if int(ip[TCP].flags) & (SYN | ACK) != SYN:
            return None
        if ctx.zona_entrada != self.zona_protegida or ctx.zona_saida != self.zona_externa:
            return None

        src = ip.src
        registo = self.historico.get(src)
        if registo is None:
            if len(self.historico) >= self.max_origens:
                return Deteccao(self.nome, self.ataque, "limite de origens monitorizadas",
                                "drop", {"max_origens": self.max_origens}, nova=False,
                                severidade="high")
            registo = self.historico[src] = (deque(), set())
        instantes, destinos = registo
        self._esquecer_antigos(instantes, ctx.tempo_mono)
        instantes.append(ctx.tempo_mono)
        destinos.add((ip.dst, ip[TCP].dport))

        nova = src not in self.em_alerta
        self.em_alerta.add(src)
        return Deteccao(
            detetor=self.nome,
            ataque=self.ataque,
            acao="drop",
            nova=nova,
            severidade="high",
            motivo=(f"ligacao de saida nao autorizada de {src} ({self.zona_protegida}) "
                    f"para {ip.dst}:{ip[TCP].dport} ({self.zona_externa}); "
                    f"canal de retorno de reverse shell"),
            contadores={
                "tentativas_na_janela": len(instantes),
                "destinos_distintos": len(destinos),
                "porta_destino": ip[TCP].dport,
                "janela_s": self.janela,
            },
        )

    def limpar(self, agora):
        terminados = []
        for src in list(self.historico):
            instantes, _ = self.historico[src]
            self._esquecer_antigos(instantes, agora)
            if not instantes:
                del self.historico[src]
                if src in self.em_alerta:
                    self.em_alerta.discard(src)
                    terminados.append(src)
        return terminados
