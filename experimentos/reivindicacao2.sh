#!/usr/bin/env bash
# Reivindicação 2: alerta de injeção de SQL -> recomendações MITRE D3FEND.
# Executa o pipeline completo sem interface e confere o Defensive Advisory.
# Uso, a partir da raiz do repositório e com o ambiente virtual ativo:
#   bash experimentos/reivindicacao2.sh
set -euo pipefail
cd "$(dirname "$0")/.."
python3 experimentos/pipeline_headless.py "data/samples wazuh alerts/alert_wazuh_sql_injection_example.json" resultados/reivindicacao2
python3 experimentos/conferir_advisory.py resultados/reivindicacao2/tag_4_2_defensive_advisory.md experimentos/esperado_sql_injection.json
