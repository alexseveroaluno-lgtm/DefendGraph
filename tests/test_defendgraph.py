"""
Testes automatizados do DefendGraph (pytest).

Rápidos (segundos): ingestão do alerta (passo 1.1), leitura do Defensive
Advisory pelo conferidor das reivindicações e anotação semântica com a
ontologia D3FEND (passos 1.1 a 2.2) para os dois alertas de exemplo.
As reivindicações completas (passos 1.1 a 4.3) estão em experimentos/.

Uso, a partir da raiz do repositório:
    python3 -m pytest -q tests
"""
import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.ui.tabs.tab_alert import parse_wazuh_single_alert  # noqa: E402

ALERTAS = ROOT / "data" / "samples wazuh alerts"
PARSE_TEMPLATE = ROOT / "data" / "templates" / "alert_fields_to_parse.json"


def _carregar(nome: str):
    spec = importlib.util.spec_from_file_location(nome, ROOT / "experimentos" / f"{nome}.py")
    modulo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modulo)
    return modulo


@pytest.mark.parametrize(
    "arquivo, decoder, mitre",
    [
        ("alert_wazuh_example.json", "sshd", "T1110.001"),
        ("alert_wazuh_sql_injection_example.json", "web-accesslog", "T1190"),
    ],
)
def test_ingestao_do_alerta(arquivo, decoder, mitre):
    alerta = json.loads((ALERTAS / arquivo).read_text(encoding="utf-8"))
    template = json.loads(PARSE_TEMPLATE.read_text(encoding="utf-8"))
    campos = parse_wazuh_single_alert(alert_data=alerta, parse_template=template)
    assert campos["Decoder Name"] == decoder
    assert mitre in campos["MITRE IDs"]


def test_conferidor_le_o_advisory():
    conferir = _carregar("conferir_advisory")
    texto = "\n".join([
        "- **Decoder Name:** sshd",
        "## MITRE D3FEND Countermeasures Related to Detection",
        "| D3FEND ID | Name | Definition |",
        "| --- | --- | --- |",
        "| D3-LAM | Local Account Monitoring | ... |",
        "| D3-AEM | Application Exception Monitoring | ... |",
        "## MITRE D3FEND Countermeasures Related to Hardening",
        "_No results were returned by CQ5_",
    ])
    assert conferir.campo(texto, "Decoder Name") == "sshd"
    assert conferir.ids_da_secao(texto, conferir.SECOES["deteccao"]) == ["D3-AEM", "D3-LAM"]
    assert conferir.ids_da_secao(texto, conferir.SECOES["hardening"]) == []


@pytest.mark.parametrize(
    "arquivo, artefatos",
    [
        ("alert_wazuh_example.json", ["Credential", "Log", "Password", "UserAccount"]),
        ("alert_wazuh_sql_injection_example.json", ["Database", "DatabaseQuery", "EmbeddedDatabaseApplication"]),
    ],
)
def test_anotacao_semantica_d3fend(tmp_path, arquivo, artefatos):
    pipeline = _carregar("pipeline_headless")
    saida = tmp_path / "saida"
    pipeline.run(ALERTAS / arquivo, saida, "2.2")
    anotado = (saida / "tag_2_2_rdf_wazuh_alert_with_semantic_annotation.owl").read_text(encoding="utf-8")
    for artefato in artefatos:
        assert f"d3fend.owl#{artefato}" in anotado
