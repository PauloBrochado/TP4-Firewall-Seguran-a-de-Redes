#!/usr/bin/env python3
"""Verifica no JSONL a evidência da firewall para um ensaio da Pessoa 2."""

import argparse
import json
import sys
from pathlib import Path


def ler_ensaio(ficheiro, trial_id):
    linhas_invalidas = 0
    with ficheiro.open(encoding="utf-8") as origem:
        for numero, linha in enumerate(origem, start=1):
            if not linha.strip():
                continue
            try:
                evento = json.loads(linha)
            except json.JSONDecodeError as erro:
                if trial_id in linha:
                    raise ValueError(f"{ficheiro}:{numero}: linha JSONL inválida deste ensaio") from erro
                linhas_invalidas += 1
                continue
            if not isinstance(evento, dict):
                raise ValueError(f"{ficheiro}:{numero}: era esperado um objeto JSON")
            if evento.get("trial_id") == trial_id:
                yield evento
    if linhas_invalidas:
        print(f"Aviso: {linhas_invalidas} linha(s) JSONL inválida(s) fora deste ensaio.",
              file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trial_id", help="Identificador publicado pelo executor de ensaios")
    parser.add_argument("ataque", choices=("syn_flooding", "icmp_spoofing"))
    parser.add_argument("perfil", choices=("defendida", "p2_observacao"))
    parser.add_argument("--jsonl", type=Path, default=Path("logs/eventos.jsonl"))
    parser.add_argument("--exportar", type=Path, help="Guardar os eventos do ensaio num novo JSONL")
    args = parser.parse_args()
    args.trial_id = args.trial_id.strip()
    if not args.trial_id or args.trial_id == "sem-ensaio":
        parser.error("Indica o ID de um ensaio. Um ID vazio ou sem-ensaio não identifica um ensaio.")

    try:
        eventos = list(ler_ensaio(args.jsonl, args.trial_id))
        if args.exportar and eventos:
            with args.exportar.open("x", encoding="utf-8") as destino:
                for evento in eventos:
                    destino.write(json.dumps(evento, ensure_ascii=False) + "\n")
    except (OSError, ValueError) as erro:
        parser.exit(2, f"{erro}\n")
    if not eventos:
        print(f"INCONCLUSIVO: não há eventos para {args.trial_id} em {args.jsonl}.")
        return 1

    observacao = args.perfil == "p2_observacao"
    modo = "detect_only" if observacao else "enforce"
    syn = args.ataque == "syn_flooding"
    acao = "limit" if syn else "drop"
    alertas = [
        e for e in eventos
        if e.get("type") == "detection" and e.get("attack") == args.ataque
        and e.get("detector") == args.ataque and e.get("mode") == modo
        and e.get("proposed_action") == acao
    ]
    acoes = [
        e for e in eventos
        if e.get("type") == "enforcement" and e.get("attack") == args.ataque
        and e.get("detector") == args.ataque and e.get("decision") == acao
    ]
    aplicou_mitigacao = bool(acoes)
    if observacao and not syn:
        # A política base continua a recusar o ICMP observado pelo detetor.
        trafego_alertado = [e.get("traffic") for e in alertas if e.get("traffic")]
        acoes = [
            e for e in eventos
            if e.get("type") == "enforcement" and e.get("detector") == "politica"
            and e.get("decision") == "drop" and e.get("traffic") in trafego_alertado
            and e.get("reason") == "endereço incompatível com a zona do percurso"
        ]

    fecho = any(e.get("type") == "traffic_stats" and e.get("final") is True
                for e in eventos)
    erros = [e for e in eventos if e.get("type") == "error"]
    if observacao:
        acao_ok = not aplicou_mitigacao and (syn or bool(acoes))
    else:
        acao_ok = aplicou_mitigacao
    print(f"Ensaio {args.trial_id} · {args.ataque} · {args.perfil}")
    print(f"Alertas em {modo}: {len(alertas)}")
    print(f"Registos de ação {acao}: {len(acoes)}")
    print(f"Fecho da firewall: {'confirmado' if fecho else 'pendente'}")
    for erro in erros:
        print(f"Erro registado: {erro.get('reason')}")

    if alertas and acao_ok and fecho and not erros:
        print("OK: a evidência da firewall corresponde ao perfil esperado.")
        return 0
    print("INCONCLUSIVO: verificar alertas, ação e fecho do ensaio no JSONL.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
