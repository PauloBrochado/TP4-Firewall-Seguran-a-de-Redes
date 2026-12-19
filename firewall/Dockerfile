ARG SEED_IMAGE=handsonsecurity/seed-ubuntu:large
FROM ${SEED_IMAGE} AS seed

FROM seed AS compilacao
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        gcc libc6-dev libnetfilter-queue-dev python3-dev && \
    rm -rf /var/lib/apt/lists/*

RUN python3 -m pip install --no-cache-dir --no-deps \
    --target /opt/tp4-python NetfilterQueue==1.1.0

FROM seed
RUN apt-get update && \
    apt-get install -y --no-install-recommends libnetfilter-queue1 && \
    rm -rf /var/lib/apt/lists/*

COPY --from=compilacao /opt/tp4-python /opt/tp4-python
ENV PYTHONPATH=/opt/tp4-python \
    PYTHONDONTWRITEBYTECODE=1

RUN command -v ip && command -v iptables && \
    python3 -c "from netfilterqueue import NetfilterQueue; from scapy.layers.inet import IP"

WORKDIR /app
