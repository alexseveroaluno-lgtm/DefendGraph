#!/usr/bin/env bash
# Reivindicação 1: alerta de força bruta SSH -> recomendações MITRE D3FEND.
# Executa o pipeline completo sem interface e confere o Defensive Advisory.
# Uso, a partir da raiz do repositório e com o ambiente virtual ativo:
#   bash experimentos/reivindicacao1.sh
set -euo pipefail
cd "$(dirname "$0")/.."
python3 experimentos/pipeline_headless.py "data/samples wazuh alerts/alert_wazuh_example.json" resultados/reivindicacao1
python3 experimentos/conferir_advisory.py resultados/reivindicacao1/tag_4_2_defensive_advisory.md experimentos/esperado_ssh_bruteforce.json
