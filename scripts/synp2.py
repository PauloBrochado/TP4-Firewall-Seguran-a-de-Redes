from scapy.all import IP, TCP, send
import argparse
import random

parser = argparse.ArgumentParser()
parser.add_argument("--target", required=True)
parser.add_argument("--port", type=int, default=80)
parser.add_argument("--count", type=int, default=20)
args = parser.parse_args()

if not 1 <= args.count <= 100:
    parser.error("Usa entre 1 e 100 pacotes no ensaio.")

for i in range(args.count):
    packet = IP(dst=args.target) / TCP(
        sport=random.randint(49152, 65535),
        dport=args.port,
        flags="S",
        seq=random.randint(0, 2**32 - 1)
    )

    send(packet, verbose=False)
    print(f"SYN enviado: {i + 1}/{args.count}")