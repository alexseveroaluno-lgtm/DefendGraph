"""
Executa o pipeline completo do DefendGraph sem a interface Streamlit,
chamando as mesmas funções, na mesma ordem dos Stages 1 a 4 da interface
(Step 2.4 com o método Full Global Baseline, o avaliado no artigo).

Uso (a partir da raiz do repositório):
    python3 experimentos/pipeline_headless.py "<alerta.json>" <pasta_de_saida> [ultimo_passo]

ultimo_passo (opcional, padrão 4.3) permite parar antes do fim; o teste mínimo
usa 3.1 (até a checagem de consistência com o Pellet), que leva segundos.

O pipeline grava os arquivos intermediários na pasta state/ (como a interface).
Para que duas reivindicações disparadas ao mesmo tempo não apaguem os arquivos
uma da outra, cada execução obtém um lock exclusivo (experimentos/.pipeline.lock)
e as execuções simultâneas rodam uma de cada vez.
"""
import fcntl
import json
import os
import shutil
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from pipeline_config import PIPELINE  # noqa: E402
from src.state import get_step_state_filename_fullpath, save_dict_to_json_file, write_owl_file  # noqa: E402
from src.ui.tabs.tab_alert import parse_wazuh_single_alert  # noqa: E402
from src.rdflib.convert_alert_to_rdf import convert_parsed_alert_to_rdf  # noqa: E402
from src.rdflib.create_alert_annotated_rdf import create_annotated_rdf  # noqa: E402
from src.rdflib.create_full_knowledge_graph import create_full_knowledge_graph  # noqa: E402
from src.rdflib.method_3_full_global_baseline import create_full_global_baseline_subgraph  # noqa: E402
from src.owl2ready.check_DL_consistency import check_DL_consistency  # noqa: E402
from src.owl2ready.create_materialized_kb import materialize_owlrl_assertions  # noqa: E402
from src.rdflib.competency_question_resolution import resolve_competency_questions  # noqa: E402
from src.utils.create_md_defensive_advisory_synthesis import generate_md_file_defensive_advisory  # noqa: E402
from src.view_esquematic.create_mmd_path_graph import generate_reasoning_path_mermaid_from_cq_results  # noqa: E402

D3FEND_OWL = ROOT / "data" / "mitre d3fend ontology" / "d3fend.owl"


def template(stage: str, step: str) -> Path:
    return Path(PIPELINE[stage]["steps"][step]["template"])


def run(alert_path: Path, out_dir: Path, ultimo_passo: str = "4.3") -> None:
    os.chdir(ROOT)
    lock = open(ROOT / "experimentos" / ".pipeline.lock", "w")
    print("Aguardando a vez de executar (lock do pipeline)...", flush=True)
    fcntl.flock(lock, fcntl.LOCK_EX)
    try:
        _run_locked(alert_path, out_dir, ultimo_passo)
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()


def _run_locked(alert_path: Path, out_dir: Path, ultimo_passo: str) -> None:
    shutil.rmtree("state", ignore_errors=True)
    Path("state").mkdir()

    steps = [
        ("1.1 Load Wazuh alert", lambda: save_dict_to_json_file(
            parse_wazuh_single_alert(alert_data=json.loads(alert_path.read_text(encoding="utf-8")),
                                     parse_template=json.loads(template("1", "1.1").read_text(encoding="utf-8"))),
            Path(get_step_state_filename_fullpath("1.1"))) is None),
        ("1.2 Convert parsed alert to RDF", lambda: convert_parsed_alert_to_rdf(template("1", "1.2"))),
        ("2.1 TBox (D3FEND) verification", lambda: write_owl_file(
            get_step_state_filename_fullpath("2.1"), D3FEND_OWL.read_text(encoding="utf-8")) is None),
        ("2.2 Alert semantic annotation", lambda: create_annotated_rdf(template("2", "2.2"))),
        ("2.3 ABox to TBox", lambda: create_full_knowledge_graph()),
        ("2.4 Full Global Baseline", lambda: create_full_global_baseline_subgraph(template("2", "2.4"))),
        ("3.1 Logical consistency (Pellet)", lambda: check_DL_consistency()),
        ("3.2 Materialization (OWL-RL)", lambda: materialize_owlrl_assertions()),
        ("4.1 Competency questions (SPARQL)", lambda: resolve_competency_questions(template("4", "4.1"))),
        ("4.2 Defensive advisory", lambda: generate_md_file_defensive_advisory(template("4", "4.2"))),
        ("4.3 Reasoning path graph", lambda: generate_reasoning_path_mermaid_from_cq_results()),
    ]

    total = time.time()
    for name, fn in steps:
        start = time.time()
        ok = fn()
        print(f"[{'OK' if ok else 'FALHA'}] {name} ({time.time() - start:.1f} s)", flush=True)
        if not ok:
            sys.exit(f"Falha no passo {name}.")
        if name.split()[0] == ultimo_passo:
            break
    print(f"Pipeline executado até o passo {ultimo_passo} em {time.time() - total:.0f} s.")

    shutil.rmtree(out_dir, ignore_errors=True)
    shutil.copytree("state", out_dir)
    print(f"Arquivos de cada passo copiados para {out_dir}/")


if __name__ == "__main__":
    if len(sys.argv) not in (3, 4):
        sys.exit(__doc__)
    run(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), *sys.argv[3:])
