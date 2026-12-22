#!/usr/bin/env python3
"""TP4 - Executor de ensaios (Pessoa 5 - monitorizacao).

Corre um ensaio completo a partir da FICHA do ataque (ensaios/<ataque>.json),
seguindo o docs/contrato-eventos.md (secao 7):

  0. (opcional) corre o comando "preparar" da ficha, na VM
  1. confirma que nao ha outro ensaio em curso e que a firewall esta no perfil certo
  2. escreve trial_start (com o resultado esperado, definido ANTES do ensaio)
  3. publica o ID do ensaio em logs/trial_atual (substituicao atomica)
     -> a firewall passa a atribuir os pacotes a este ensaio
  4. poe o cliente legitimo a pedir o site de segundo a segundo
  5. espera antes_s, lanca o ataque no tp4-atacante durante duracao_s, espera depois_s
     (no cenario baseline nao ha ataque)
  6. escreve trial_end (fim da janela de medicao)
  7. repoe "sem-ensaio" em logs/trial_atual (substituicao atomica)
  8. espera pela ultima janela da firewall deste ensaio (traffic_stats com final: true)
  9. le as notas da firewall deste ensaio, decide o resultado e escreve trial_outcome
 10. (opcional) corre o comando "limpar" da ficha, na VM

Se o ensaio for interrompido (Ctrl+C ou erro), escreve trial_end com uma nota e
repoe sempre "sem-ensaio".

As notas do executor vao para o mesmo caderno da firewall (logs/eventos.jsonl).
O ficheiro tem de pertencer ao utilizador da VM (criar com "touch" antes de
arrancar a firewall). A firewall consegue escrever nele por ter DAC_OVERRIDE.

Como se decide se o ataque "conseguiu o que queria":
  - se a ficha tem "verificar": corre esse comando na VM no fim do ensaio. Se terminar
    com sucesso (codigo 0), o ataque conseguiu. {trial} e {caderno} sao substituidos pelo
    trial_id e pelo caminho do logs/eventos.jsonl. {saida} e substituido pelo ficheiro
    com tudo o que o ataque escreveu no ecra.
  - senao: o ataque conseguiu se o site respondeu a menos de limite_http % dos
    pedidos durante o ataque (para ataques que querem deitar o site abaixo).

Uso (na raiz do repositorio ou dentro de monitorizacao/):
  python3 monitorizacao/ensaio.py <ataque> <cenario> [--repeticao N] [--vezes N]

Exemplos:
  python3 monitorizacao/ensaio.py benign baseline
  python3 monitorizacao/ensaio.py exemplo_icmp_rajada unmitigated
  python3 monitorizacao/ensaio.py exemplo_icmp_rajada defended --vezes 3
"""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

# ----------------------------------------------------------------- configuracao
PASTA_SCRIPT = Path(__file__).resolve().parent                   # <repo>/monitorizacao
PASTA_FICHAS = PASTA_SCRIPT / "ensaios"                          # uma ficha por ataque
PASTA_LOGS = PASTA_SCRIPT.parent / "logs"                        # <repo>/logs
CADERNO = PASTA_LOGS / "eventos.jsonl"                           # firewall + executor
FICHEIRO_TRIAL = PASTA_LOGS / "trial_atual"                      # o ID do ensaio em curso
PASTA_ATAQUES = PASTA_LOGS / "ataques"                           # o que cada ataque escreveu no ecra

SEM_ENSAIO = "sem-ensaio"
CONTAINER_CLIENTE = "tp4-cliente"
CONTAINER_ATACANTE = "tp4-atacante"
CONTAINER_FIREWALL = "tp4-firewall"
ALVO_HTTP = "10.44.30.10:80"
URL_SERVICO = "http://10.44.30.10/"
CONTEUDO_ESPERADO = "TP4 servidor OK"

# Valores usados quando a ficha nao os indica
POR_OMISSAO = {"antes_s": 10, "duracao_s": 30, "depois_s": 10, "limite_http": 95,
               "comando": None, "verificar": None, "metrica": None, "acao_esperada": None,
               "preparar": None, "limpar": None, "perfis": {}}

ESPERA_FINAL_S = 20             # quanto esperar pela ultima janela da firewall
PAUSA_ENTRE_REPETICOES_S = 15


# ----------------------------------------------------------------- caderno
def agora_utc():
    """Hora em UTC com milissegundos, igual a das notas da firewall."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def escrever_nota(tipo, trial_id, **campos):
    """Acrescenta uma nota (uma linha JSON completa) ao caderno partilhado."""
    nota = {"time": agora_utc(), "trial_id": trial_id, "type": tipo}
    nota.update(campos)
    linha = (json.dumps(nota, ensure_ascii=False) + "\n").encode("utf-8")
    # O_APPEND + uma so escrita: a linha nao se mistura com as da firewall
    fd = os.open(CADERNO, os.O_WRONLY | os.O_APPEND)
    try:
        os.write(fd, linha)
    finally:
        os.close(fd)
    print(f"[nota] {tipo}")


def ler_caderno():
    """Devolve todas as notas validas do caderno (ignora linhas incompletas)."""
    notas = []
    if CADERNO.exists():
        with open(CADERNO, encoding="utf-8", errors="replace") as f:
            for linha in f:
                try:
                    notas.append(json.loads(linha))
                except json.JSONDecodeError:
                    continue
    return notas


def proximo_numero():
    """Procura o maior Tnn ja usado num trial_start e devolve o seguinte."""
    maior = 0
    for nota in ler_caderno():
        if nota.get("type") == "trial_start":
            m = re.match(r"T(\d+)-", str(nota.get("trial_id", "")))
            if m:
                maior = max(maior, int(m.group(1)))
    return maior + 1


def publicar_trial(valor):
    """Escreve o ID em logs/trial_atual por substituicao atomica (temporario + rename)."""
    fd, temporario = tempfile.mkstemp(dir=PASTA_LOGS, prefix=".trial_atual.")
    with os.fdopen(fd, "w") as f:
        f.write(valor + "\n")
    os.chmod(temporario, 0o644)
    os.replace(temporario, FICHEIRO_TRIAL)


def trial_atual():
    try:
        return FICHEIRO_TRIAL.read_text().strip() or SEM_ENSAIO
    except FileNotFoundError:
        return SEM_ENSAIO


# ----------------------------------------------------------------- verificacoes
def verificar_caderno():
    if not CADERNO.exists():
        CADERNO.touch()
    if not os.access(CADERNO, os.W_OK):
        sys.exit(f"Sem permissao para escrever em {CADERNO}.\n"
                 f"Corrigir com:  sudo chown $USER {CADERNO}")


def perfil_atual():
    """Le o perfil da firewall da linha 'Perfil: ...' que ela escreve ao arrancar."""
    r = subprocess.run(["docker", "logs", CONTAINER_FIREWALL], capture_output=True, text=True)
    linhas = [l for l in (r.stdout + r.stderr).splitlines() if l.startswith("Perfil:")]
    if not linhas:
        return None
    return linhas[-1].split(":", 1)[1].split(",")[0].strip()


def verificar_perfil(ficha, cenario):
    """Se a ficha indicar o perfil de cada cenario, confirma que a firewall esta nele."""
    esperado = ficha["perfis"].get(cenario)
    atual = perfil_atual()
    if esperado and atual != esperado:
        sys.exit(f"A firewall esta no perfil '{atual}', mas o cenario {cenario} desta ficha "
                 f"precisa de '{esperado}'.\nNa raiz do repositorio:\n"
                 f"  TP4_PERFIL={esperado} docker-compose up -d --no-deps --force-recreate firewall\n"
                 f"  docker exec {CONTAINER_FIREWALL} bash /app/start.sh --check")
    return atual


# ----------------------------------------------------------------- ficha do ataque
def ler_ficha(ataque):
    """Le ensaios/<ataque>.json e completa com os valores por omissao."""
    caminho = PASTA_FICHAS / f"{ataque}.json"
    if not caminho.exists():
        disponiveis = ", ".join(sorted(p.stem for p in PASTA_FICHAS.glob("*.json")))
        sys.exit(f"Nao existe a ficha {caminho}\nFichas disponiveis: {disponiveis}")
    ficha = dict(POR_OMISSAO)
    ficha.update(json.load(open(caminho)))
    return ficha


def correr_na_vm(nome, comando):
    """Corre um comando opcional da ficha (preparar / limpar) na VM."""
    if not comando:
        return
    print(f"[{nome}] {comando}")
    resultado = subprocess.run(comando, shell=True)
    if resultado.returncode != 0:
        print(f"[{nome}] AVISO: o comando terminou com o codigo {resultado.returncode}")


# ----------------------------------------------------------------- cliente legitimo
class ClienteLegitimo:
    """Pede o site de segundo a segundo, a partir do container do cliente.

    Um pedido conta como sucesso se responder HTTP 200 com o conteudo esperado.
    Guarda-se a hora de cada resposta, para separar antes, durante e depois.
    """

    def __init__(self, segundos):
        comando = (
            f"fim=$((SECONDS+{segundos})); "
            f"while [ $SECONDS -lt $fim ]; do "
            f"r=$(curl -s -m 2 -w ' %{{http_code}} %{{time_total}}' {URL_SERVICO}); "
            f"echo \"$r\" | tr -d '\\n'; echo; sleep 1; done"
        )
        self.processo = subprocess.Popen(
            ["docker", "exec", CONTAINER_CLIENTE, "bash", "-c", comando],
            stdout=subprocess.PIPE, text=True)
        self.medicoes = []          # lista de (hora, ok, latencia_ms)
        self.leitor = threading.Thread(target=self._ler, daemon=True)
        self.leitor.start()

    def _ler(self):
        for linha in self.processo.stdout:
            partes = linha.split()
            if len(partes) < 2:
                continue
            codigo, tempo = partes[-2], partes[-1]
            conteudo = " ".join(partes[:-2])
            ok = codigo == "200" and CONTEUDO_ESPERADO in conteudo
            try:
                self.medicoes.append((time.time(), ok, float(tempo) * 1000))
            except ValueError:
                continue

    def parar(self):
        if self.processo.poll() is None:
            self.processo.terminate()

    def esperar_fim(self):
        self.processo.wait()
        self.leitor.join(timeout=5)

    def resumo(self, inicio, fim):
        """Tentativas, sucessos, percentagem e latencia media entre duas horas."""
        janela = [m for m in self.medicoes if inicio <= m[0] < fim]
        ok = [m for m in janela if m[1]]
        latencias = [m[2] for m in ok]
        return {
            "tentativas": len(janela),
            "sucessos": len(ok),
            "sucesso_pct": round(100 * len(ok) / len(janela), 1) if janela else None,
            "latencia_media_ms": round(sum(latencias) / len(latencias), 1) if latencias else None,
        }


# ----------------------------------------------------------------- notas da firewall
def esperar_final(trial_id):
    """Espera pela ultima janela da firewall deste ensaio (traffic_stats com final: true)."""
    limite = time.time() + ESPERA_FINAL_S
    while time.time() < limite:
        for nota in ler_caderno():
            if (nota.get("type") == "traffic_stats" and nota.get("trial_id") == trial_id
                    and nota.get("final") is True):
                return True
        time.sleep(1)
    return False


def segundos_desde(hora_iso, inicio_epoch):
    return round(datetime.fromisoformat(hora_iso).timestamp() - inicio_epoch, 2)


# ----------------------------------------------------------------- um ensaio
def correr_ensaio(ficha, cenario, repeticao):
    ataque = ficha["ataque"]
    if trial_atual() != SEM_ENSAIO:
        sys.exit(f"Ha um ensaio em curso em {FICHEIRO_TRIAL} ({trial_atual()}). "
                 f"Se for um resto de um ensaio interrompido, repor com:\n"
                 f"  echo {SEM_ENSAIO} > {FICHEIRO_TRIAL}")
    perfil = verificar_perfil(ficha, cenario)

    trial_id = f"T{proximo_numero():02d}-{ataque}-{cenario}-{repeticao}"
    saida_ataque = PASTA_ATAQUES / f"{trial_id}.txt"
    if ficha["verificar"]:
        metrica = f"o ataque falha se nao se verificar: {ficha['metrica'] or ficha['verificar']}"
    else:
        metrica = (f"o ataque falha se pelo menos {ficha['limite_http']:g}% dos pedidos "
                   f"HTTP durante o ataque responderem 200 com o conteudo esperado")
    print(f"\n=== Ensaio {trial_id} (perfil da firewall: {perfil}) ===")

    # 0. Preparar
    correr_na_vm("preparar", ficha["preparar"])

    inicio = time.time()
    cliente = None
    ataque_ini = ataque_fim = None
    interrompido = None
    try:
        # 2. trial_start (o esperado fica escrito ANTES do ensaio)
        escrever_nota("trial_start", trial_id,
                      attack=ataque, scenario=cenario, repetition=repeticao,
                      params={"servico": "http", "alvo": ALVO_HTTP, "perfil": perfil,
                              "comando": ficha["comando"], "antes_s": ficha["antes_s"],
                              "duracao_s": ficha["duracao_s"], "depois_s": ficha["depois_s"],
                              "trafego_legitimo": "1 pedido HTTP por segundo a partir do tp4-cliente"},
                      expected={"detector": None if cenario == "baseline" else ataque,
                                "action": "allow" if cenario == "baseline" else ficha["acao_esperada"],
                                "success_metric": metrica})

        # 3. Publicar o ID: a partir daqui a firewall atribui os pacotes a este ensaio
        publicar_trial(trial_id)

        # 4. Cliente legitimo durante a janela toda
        cliente = ClienteLegitimo(ficha["antes_s"] + ficha["duracao_s"] + ficha["depois_s"])

        # 5. Antes, ataque, depois
        print(f"Antes do ataque: {ficha['antes_s']} s")
        time.sleep(ficha["antes_s"])
        ataque_ini = time.time()
        if cenario == "baseline":
            print(f"Sem ataque (baseline): {ficha['duracao_s']} s")
            time.sleep(ficha["duracao_s"])
        else:
            print(f"Ataque durante {ficha['duracao_s']} s: {ficha['comando']}")
            with open(saida_ataque, "w") as f_saida:
                processo = subprocess.Popen(
                    ["docker", "exec", CONTAINER_ATACANTE, "timeout", "-s", "INT",
                     str(ficha["duracao_s"]), "bash", "-c", ficha["comando"]],
                    stdout=f_saida, stderr=subprocess.STDOUT)
                try:
                    processo.wait(timeout=ficha["duracao_s"] + 5)
                except subprocess.TimeoutExpired:
                    processo.kill()
            restante = ficha["duracao_s"] - (time.time() - ataque_ini)
            if restante > 0:
                time.sleep(restante)
        ataque_fim = time.time()
        print(f"Depois do ataque: {ficha['depois_s']} s")
        cliente.esperar_fim()
    except KeyboardInterrupt:
        interrompido = "ensaio interrompido pelo utilizador (Ctrl+C)"
    except Exception as erro:
        interrompido = f"ensaio interrompido por erro: {type(erro).__name__}: {erro}"
    finally:
        if cliente:
            cliente.parar()
        # 6. trial_end (fim da janela de medicao) e 7. repor sem-ensaio, mesmo se interrompido
        campos = {"attack": ataque, "duration_s": round(time.time() - inicio, 1)}
        if interrompido:
            campos["notes"] = interrompido
        escrever_nota("trial_end", trial_id, **campos)
        publicar_trial(SEM_ENSAIO)

    if interrompido:
        print(f"\n{interrompido}. Sem trial_outcome: repetir o ensaio com um ID novo.")
        correr_na_vm("limpar", ficha["limpar"])
        sys.exit(1)

    # 8. Esperar pela ultima janela da firewall
    if not esperar_final(trial_id):
        print(f"\nAVISO: a firewall nao confirmou o fecho de {trial_id} (sem final: true em "
              f"{ESPERA_FINAL_S} s). Lacuna de evidencia: sem trial_outcome, repetir o ensaio.")
        correr_na_vm("limpar", ficha["limpar"])
        return trial_id, "inconclusivo"

    # 9. O que a firewall viu e o resultado
    notas = [n for n in ler_caderno() if n.get("trial_id") == trial_id]
    deteccoes = [n for n in notas if n.get("type") == "detection"]
    deteccoes_ataque = [n for n in deteccoes if n.get("attack") == ataque]
    acoes_ataque = [n for n in notas if n.get("type") == "enforcement"
                    and n.get("attack") == ataque and n.get("decision") != "unblock"]

    antes = cliente.resumo(inicio, ataque_ini)
    durante = cliente.resumo(ataque_ini, ataque_fim)
    depois = cliente.resumo(ataque_fim, time.time())

    measured = {
        "http_attempts": durante["tentativas"],
        "http_successes": durante["sucessos"],
        "http_success_pct": durante["sucesso_pct"],
        "http_latency_avg_ms": durante["latencia_media_ms"],
        "http_antes": antes, "http_durante": durante, "http_depois": depois,
        "detections": len(deteccoes),
        # contrato: contados a partir do trial_start
        "detection_delay_s": segundos_desde(deteccoes_ataque[0]["time"], inicio)
                             if deteccoes_ataque else None,
        "enforcement_delay_s": segundos_desde(acoes_ataque[0]["time"], inicio)
                               if acoes_ataque else None,
        # extra: a janela do ataque, em segundos desde o trial_start
        "attack_window_s": [round(ataque_ini - inicio, 2), round(ataque_fim - inicio, 2)],
    }

    if cenario == "baseline":
        outcome = "benign"
        notes = (f"FALSO POSITIVO: {len(deteccoes)} detecao(oes) sem ataque"
                 if deteccoes else "sem detecoes (sem falsos positivos)")
    else:
        # Uma defesa de politica (sem detetor) nao escreve "detection", so "enforcement"
        # com o nome do ataque. Isso tambem prova que a firewall reconheceu o ataque.
        detetado = bool(deteccoes_ataque or acoes_ataque)
        if ficha["verificar"]:
            comando = (ficha["verificar"].replace("{saida}", str(saida_ataque))
                       .replace("{trial}", trial_id).replace("{caderno}", str(CADERNO)))
            ataque_conseguiu = subprocess.run(comando, shell=True).returncode == 0
            criterio = f"verificacao do ataque: {'conseguiu' if ataque_conseguiu else 'falhou'}"
        else:
            sucesso = durante["sucesso_pct"]
            ataque_conseguiu = sucesso is None or sucesso < ficha["limite_http"]
            criterio = f"site durante o ataque={sucesso}% (limite {ficha['limite_http']:g}%)"
        measured["attack_achieved"] = ataque_conseguiu
        if not detetado:
            outcome = "not_detected"
        elif ataque_conseguiu:
            outcome = "detected_only"
        else:
            outcome = "stopped"
        notes = (f"detetado={detetado}, {criterio}. Comparar com o ensaio unmitigated "
                 f"da mesma ficha para atribuir o efeito a defesa.")

    escrever_nota("trial_outcome", trial_id,
                  attack=ataque, scenario=cenario, outcome=outcome,
                  success_metric=metrica, measured=measured, notes=notes)

    # 10. Limpar
    correr_na_vm("limpar", ficha["limpar"])

    print(f"\nResultado: {outcome}  ({notes})")
    print(f"HTTP antes:   {antes}")
    print(f"HTTP durante: {durante}")
    print(f"HTTP depois:  {depois}")
    print(f"Detecoes: {len(deteccoes)} | desde o trial_start: detecao "
          f"{measured['detection_delay_s']} s, acao {measured['enforcement_delay_s']} s "
          f"| ataque entre {measured['attack_window_s'][0]} s e {measured['attack_window_s'][1]} s")
    return trial_id, outcome


# ----------------------------------------------------------------- programa
def main():
    p = argparse.ArgumentParser(description="Corre ensaios do TP4 a partir das fichas em ensaios/.")
    p.add_argument("ataque", help="nome da ficha em ensaios/ (ex. syn_flooding, benign)")
    p.add_argument("cenario", choices=["baseline", "unmitigated", "defended"])
    p.add_argument("--repeticao", type=int, default=1, help="numero da primeira repeticao")
    p.add_argument("--vezes", type=int, default=1, help="quantas repeticoes seguidas correr")
    a = p.parse_args()

    ficha = ler_ficha(a.ataque)
    if a.cenario != "baseline" and not ficha["comando"]:
        sys.exit(f"A ficha {a.ataque}.json nao tem 'comando': so pode ser usada com baseline")

    verificar_caderno()
    PASTA_ATAQUES.mkdir(parents=True, exist_ok=True)

    resultados = []
    for i in range(a.vezes):
        if i > 0:
            print(f"\n(pausa de {PAUSA_ENTRE_REPETICOES_S} s entre repeticoes)")
            time.sleep(PAUSA_ENTRE_REPETICOES_S)
        resultados.append(correr_ensaio(ficha, a.cenario, a.repeticao + i))

    if a.vezes > 1:
        print("\n=== Resumo ===")
        for trial_id, outcome in resultados:
            print(f"{trial_id}: {outcome}")


if __name__ == "__main__":
    main()
