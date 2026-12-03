#!/usr/bin/env python3
"""Mede HTTP legítimo e os descartes da NFQUEUE na VM SEED."""

import statistics
import subprocess
import time
from datetime import datetime, timezone


def docker_exec(contentor, *comando):
    return subprocess.run(
        ["docker", "exec", contentor, *comando],
        capture_output=True, text=True, timeout=10,
    )


def descartes_fila():
    resultado = docker_exec("tp4-firewall", "cat", "/proc/net/netfilter/nfnetlink_queue")
    resultado.check_returncode()
    for linha in resultado.stdout.splitlines():
        campos = linha.split()
        if len(campos) >= 7 and campos[0] == "0":
            return int(campos[5]), int(campos[6])
    raise ValueError("NFQUEUE 0 sem leitor. Confirma o estado da firewall.")


def main():
    pedidos = 10
    print(datetime.now(timezone.utc).isoformat(timespec="seconds"), flush=True)
    try:
        perfil = docker_exec("tp4-firewall", "sh", "-c", 'printf "%s" "${TP4_PERFIL:-defendida}"')
        perfil.check_returncode()
        print(f"Perfil: {perfil.stdout}")
        antes = descartes_fila()
        latencias = []
        for numero in range(1, pedidos + 1):
            resposta = docker_exec(
                "tp4-cliente", "curl", "--silent", "--show-error", "--max-time", "3",
                "--write-out", "\n%{http_code} %{time_total}", "http://10.44.30.10/",
            )
            corpo, _, medicao = resposta.stdout.rpartition("\n")
            codigo, _, segundos = medicao.partition(" ")
            if resposta.returncode == 0 and codigo == "200" and corpo.strip() == "TP4 servidor OK":
                latencia = float(segundos) * 1000
                latencias.append(latencia)
                print(f"{numero:02d}/{pedidos} HTTP 200 em {latencia:.3f} ms")
            else:
                erro = resposta.stderr.strip() or f"HTTP {codigo or 'sem resposta'}, conteúdo inesperado"
                print(f"{numero:02d}/{pedidos} Falha: {erro}")
            if numero < pedidos:
                time.sleep(0.25)
        depois = descartes_fila()
    except (OSError, ValueError, subprocess.SubprocessError) as erro:
        print(f"Medição interrompida: {erro}")
        return 2

    print(f"HTTP com conteúdo esperado: {len(latencias)}/{pedidos} ({len(latencias) / pedidos:.0%})")
    if latencias:
        print(f"Latência média dos pedidos bem-sucedidos: {statistics.mean(latencias):.3f} ms")
    if any(fim < inicio for inicio, fim in zip(antes, depois)):
        print("Os contadores da NFQUEUE foram reiniciados durante a medição.")
        return 2
    print(f"Descartes por fila cheia: {depois[0] - antes[0]}")
    print(f"Descartes na entrega ao leitor: {depois[1] - antes[1]}")
    return 0 if len(latencias) == pedidos else 1


if __name__ == "__main__":
    raise SystemExit(main())
