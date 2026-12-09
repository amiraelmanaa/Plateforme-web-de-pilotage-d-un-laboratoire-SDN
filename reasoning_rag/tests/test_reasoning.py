import copy
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
os.environ["REASONING_LOG"] = "/tmp/reasoning_test.jsonl"

from reasoning_rag import reasoner, llm  # noqa: E402

EX = os.path.join(os.path.dirname(__file__), "..", "..", "data_examples", "incident_exemple.json")
INC = json.load(open(EX, encoding="utf-8"))
ACTIONS = {"limiter_debit", "acl_temporaire", "quarantaine_temporisee", "ne_rien_faire", "validation_humaine"}
MOTIFS = {"sortie_invalide", "action_hors_catalogue", "delai_depasse", "modele_indisponible"}


def _patch(sortie):
    old = llm.generer
    llm.generer = lambda *a, **k: sortie if isinstance(sortie, str) else (_ for _ in ()).throw(sortie)
    return old


def test_nominal():
    r = reasoner.raisonner(copy.deepcopy(INC))
    assert r["action"] in ACTIONS and r["justification_fiable"] is False
    assert r["id_incident"] == INC["incident_id"]


def test_json_casse():
    old = _patch("pas du json")
    try:
        r = reasoner.raisonner(copy.deepcopy(INC))
    finally:
        llm.generer = old
    assert r["type"] == "signal_erreur" and r["motif"] == "sortie_invalide" and r["tentatives"] == 2


def test_action_inventee():
    old = _patch(json.dumps({"classe_incident": "x", "technique_mitre": "T1110", "action": "formater_disque",
                             "cible": {}, "parametres": {}, "justification": "x"}))
    try:
        r = reasoner.raisonner(copy.deepcopy(INC))
    finally:
        llm.generer = old
    assert r["motif"] == "action_hors_catalogue"


def test_delai_et_indisponible():
    for exc, motif in ((llm.LLMDelai(), "delai_depasse"), (llm.LLMIndisponible("x"), "modele_indisponible")):
        old = _patch(exc)
        try:
            r = reasoner.raisonner(copy.deepcopy(INC))
        finally:
            llm.generer = old
        assert r["motif"] == motif


def test_entrees_bizarres_sans_exception():
    for bad in (None, {}, [], "x", {"incident_id": 5}, {"events": "a", "hotes_concernes": 3}):
        r = reasoner.raisonner(bad)
        assert r["type"] == "signal_erreur" and r["motif"] in MOTIFS


def test_ollama_absent():
    r = reasoner.raisonner(copy.deepcopy(INC), backend="ollama")
    assert r["type"] == "signal_erreur" or r["action"] in ACTIONS


if __name__ == "__main__":
    for n, f in list(globals().items()):
        if n.startswith("test_"):
            f()
            print("OK", n)
    print(json.dumps(reasoner.raisonner(copy.deepcopy(INC)), ensure_ascii=False, indent=2))
