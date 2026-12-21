# Base multi-arquitetura (resolve para arm64 numa VM ARM e amd64 em x86), para
# a firewall correr NATIVA: o iptables/NFQUEUE precisa de falar com o netfilter
# do kernel do anfitrião, o que não funciona com binários amd64 emulados sobre
# um kernel arm64. ubuntu:20.04 é praticamente o mesmo ambiente da imagem SEED
# (mesmo Python 3.8), por isso o NetfilterQueue compila como na SEED.
# Para reproduzir o ambiente SEED original em x86: --build-arg BASE_IMAGE=handsonsecurity/seed-ubuntu:large
ARG BASE_IMAGE=ubuntu:20.04
FROM ${BASE_IMAGE} AS base
ENV DEBIAN_FRONTEND=noninteractive

FROM base AS compilacao
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        gcc libc6-dev libnetfilter-queue-dev python3-dev python3-pip && \
    rm -rf /var/lib/apt/lists/*

RUN python3 -m pip install --no-cache-dir --no-deps \
    --target /opt/tp4-python NetfilterQueue==1.1.0

FROM base
# iproute2 (ip), iptables (legacy e nft), python3 e scapy — que a imagem SEED
# já trazia e o ubuntu base não. libnetfilter-queue1 é a biblioteca de runtime.
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        iproute2 iptables libnetfilter-queue1 python3 python3-pip && \
    python3 -m pip install --no-cache-dir scapy==2.8.0 && \
    rm -rf /var/lib/apt/lists/*

COPY --from=compilacao /opt/tp4-python /opt/tp4-python
ENV PYTHONPATH=/opt/tp4-python \
    PYTHONDONTWRITEBYTECODE=1

RUN command -v ip && command -v iptables && command -v iptables-legacy && command -v iptables-nft && \
    python3 -c "from netfilterqueue import NetfilterQueue; from scapy.layers.inet import IP"

WORKDIR /app
