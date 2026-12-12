"""
Confere o Defensive Advisory (Step 4.2) gerado contra os valores esperados.

Uso:
    python experimentos/conferir_advisory.py <tag_4_2_defensive_advisory.md> <esperado.json>
"""
import json
import sys
from pathlib import Path

SECOES = {
    "artefatos_d3fend": "MITRE D3FEND Digital Artifact Objects Related to Wazuh Alert",
    "tecnicas_attack": "ATT&CK Techniques Related to MITRE D3FEND Digital Artifact Objects",
    "deteccao": "MITRE D3FEND Countermeasures Related to Detection",
    "hardening": "MITRE D3FEND Countermeasures Related to Hardening",
}


def ids_da_secao(texto: str, titulo: str) -> list[str]:
    ids, dentro = [], False
    for linha in texto.splitlines():
        if linha.startswith("## "):
            dentro = linha[3:].strip() == titulo
            continue
        if dentro and linha.startswith("|"):
            celula = linha.split("|")[1].strip()
            if celula and not set(celula) <= {"-"} and celula not in ("ATT&CK ID", "D3FEND ID", "Digital Artifact Object"):
                ids.append(celula)
    return sorted(ids)


def campo(texto: str, rotulo: str) -> str:
    for linha in texto.splitlines():
        if linha.startswith(f"- **{rotulo}:**"):
            return linha.split(":**", 1)[1].strip()
    return ""


def main() -> None:
    texto = Path(sys.argv[1]).read_text(encoding="utf-8")
    esperado = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
    obtido = {
        "decoder": campo(texto, "Decoder Name"),
        "attack_wazuh": campo(texto, "MITRE ATT&CK ID (by Wazuh)"),
        **{chave: ids_da_secao(texto, titulo) for chave, titulo in SECOES.items()},
    }
    falhas = 0
    for chave, valor in esperado.items():
        ok = obtido.get(chave) == (sorted(valor) if isinstance(valor, list) else valor)
        falhas += not ok
        print(f"[{'IGUAL' if ok else 'DIFERENTE'}] {chave}: esperado={valor} obtido={obtido.get(chave)}")
    print("RESULTADO: reivindicação reproduzida." if falhas == 0 else f"RESULTADO: {falhas} item(ns) diferente(s).")
    sys.exit(1 if falhas else 0)


if __name__ == "__main__":
    main()
