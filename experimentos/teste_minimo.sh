#!/usr/bin/env bash
# Teste mínimo em linha de comando (cerca de 15 s): executa os passos 1.1 a 3.1
# com o alerta de força bruta SSH e confere que o alerta foi anotado com os
# artefatos D3FEND esperados e que a base passou na checagem de consistência
# do Pellet. Não substitui as reivindicações, que executam o pipeline completo.
# Uso, a partir da raiz do repositório e com o ambiente virtual ativo:
#   bash experimentos/teste_minimo.sh
set -euo pipefail
cd "$(dirname "$0")/.."
python3 experimentos/pipeline_headless.py "data/samples wazuh alerts/alert_wazuh_example.json" resultados/teste_minimo 3.1
ANOT=resultados/teste_minimo/tag_2_2_rdf_wazuh_alert_with_semantic_annotation.owl
falhas=0
for dao in Credential Log Password UserAccount; do
  if grep -q "d3fend.owl#${dao}" "$ANOT"; then echo "[OK] alerta anotado com d3f:${dao}"; else echo "[FALHA] d3f:${dao} ausente"; falhas=$((falhas+1)); fi
done
if [ -f resultados/teste_minimo/tag_3_1_dl_consistent_kb.owl ]; then echo "[OK] base consistente segundo o Pellet (passo 3.1)"; else echo "[FALHA] passo 3.1 não gerou a base consistente"; falhas=$((falhas+1)); fi
if [ "$falhas" -eq 0 ]; then echo "RESULTADO: teste mínimo aprovado."; else echo "RESULTADO: $falhas falha(s)."; exit 1; fi
