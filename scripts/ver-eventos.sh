#!/bin/bash
# Vista legivel dos eventos da firewall para um ensaio (ou todos). Le o JSONL
# logs/eventos.jsonl e mostra, por ordem de tempo, uma linha por evento com
# hora, tipo, ataque, decisao/acao e motivo — a historia do ataque e da defesa.
#
# Uso (na raiz do projeto):
#   bash scripts/ver-eventos.sh [trial_id]
#   bash scripts/ver-eventos.sh T31-reverse_shell-defended-1
#   bash scripts/ver-eventos.sh                      # todos os eventos
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

FILTRO=${1:-}
FICHEIRO=${TP4_EVENTOS:-logs/eventos.jsonl}

if [[ ! -f $FICHEIRO ]]; then
    echo "Sem eventos em ${FICHEIRO}." >&2
    exit 1
fi

python3 - "$FICHEIRO" "$FILTRO" <<'PY'
import json, sys

ficheiro, filtro = sys.argv[1], sys.argv[2]
larg = {"detection": "DETECAO", "detection_clear": "FIM-ALERTA",
        "enforcement": "ACAO", "traffic_stats": "VOLUME", "error": "ERRO",
        "trial_start": "INICIO", "trial_end": "FIM", "trial_outcome": "RESULTADO"}

with open(ficheiro, encoding="utf-8") as f:
    for linha in f:
        linha = linha.strip()
        if not linha:
            continue
        try:
            e = json.loads(linha)
        except json.JSONDecodeError:
            continue
        if filtro and e.get("trial_id") != filtro:
            continue
        tipo = larg.get(e.get("type"), e.get("type", "?"))
        hora = e.get("time", "")[11:23]
        ataque = e.get("attack") or "-"
        decisao = e.get("decision") or e.get("proposed_action") or ""
        motivo = e.get("reason", "")
        t = e.get("traffic") or {}
        fluxo = ""
        if t.get("src"):
            fluxo = f"{t.get('src','')}->{t.get('dst','')}"
            if t.get("dport"):
                fluxo += f":{t['dport']}"
        if e.get("type") == "traffic_stats":
            bd = e.get("counters", {}).get("by_decision", {})
            motivo = " ".join(f"{k}={v}" for k, v in bd.items()) or "(vazio)"
        print(f"{hora}  {tipo:<10}  {ataque:<24}  {decisao:<8}  {fluxo:<28}  {motivo}")
PY
