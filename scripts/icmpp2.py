#!/usr/bin/env python3
"""Envia pedidos ICMP com origem incompatível no laboratório TP4."""

import argparse
import time

from scapy.all import ICMP, IP, send

DESTINO = "10.44.30.10"
ORIGEM = "10.44.30.11"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=int, default=3)
    args = parser.parse_args()
    if not 1 <= args.count <= 5:
        parser.error("Usa entre 1 e 5 pacotes.")

    for numero in range(1, args.count + 1):
        pacote = IP(src=ORIGEM, dst=DESTINO) / ICMP(type=8, code=0, id=0x5032, seq=numero)
        send(pacote, verbose=False)
        print(f"ICMP enviado: {numero}/{args.count}, origem {ORIGEM}, destino {DESTINO}", flush=True)
        time.sleep(0.2)


if __name__ == "__main__":
    main()
