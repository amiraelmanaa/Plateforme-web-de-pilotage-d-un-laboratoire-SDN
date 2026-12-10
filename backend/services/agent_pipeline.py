"""Routes de la chaine de reponse : raisonnement (Lot 6) -> garde-fou (Lot 7) -> execution (Lot 8).

Routeur FastAPI separe, inclus dans main.py par app.include_router(agent_router).
Mode d'execution : EXEC_MODE=reel (defaut, API OS-Ken) ou EXEC_MODE=simule (sans reseau)."""
import json
import os
import sys
from pathlib import Path

from fastapi import APIRouter, Body, HTTPException

RACINE = Path(__file__).resolve().parents[2]
if str(RACINE) not in sys.path:
    sys.path.insert(0, str(RACINE))
os.chdir(RACINE)  # les journaux logs/*.jsonl sont relatifs a la racine du depot

from guardrail import GardeFou, human_queue  # noqa: E402
from execution import ClientControleur, ClientSimule, Executeur, lire_comptes_rendus  # noqa: E402
from reasoning_rag import raisonner  # noqa: E402

try:
    from services.incident_builder import build_incidents
except ImportError:  # import depuis la racine du depot (tests)
    from backend.services.incident_builder import build_incidents

router = APIRouter(tags=["agent"])
GARDE_FOU = GardeFou()
EXECUTEUR = Executeur(ClientSimule() if os.environ.get("EXEC_MODE") == "simule" else ClientControleur(),
                      garde_fou=GARDE_FOU)
EVENTS = RACINE / "captures" / "normalized" / "all_events.jsonl"


def _incidents():
    if not EVENTS.exists():
        raise HTTPException(404, "Aucun fichier d'evenements IDS disponible.")
    evs = []
    for l in EVENTS.read_text(encoding="utf-8").splitlines():
        try:
            e = json.loads(l)
        except json.JSONDecodeError:
            continue
        if isinstance(e, dict):
            evs.append(e)
    return build_incidents(evs)


def _traiter(incident, executer=True, proposition=None):
    prop = proposition if proposition is not None else raisonner(incident)
    res = GARDE_FOU.evaluer(prop, incident)
    cr = EXECUTEUR.executer(res["decision_finale"]) if executer and res["a_executer"] else None
    f = res["decision_finale"]
    return {"incident_id": incident.get("incident_id"), "proposition": prop,
            "statut_garde_fou": f.get("statut"), "motif": f.get("motif_rejet"), "action": f.get("action"),
            "repli_utilise": res["repli_utilise"], "decision": f, "compte_rendu": cr}


@router.post("/api/agent/run")
def agent_run(corps: dict = Body(default={})):
    """Traite les incidents courants. Corps optionnel : {"incident_ids": [...], "executer": true}."""
    ids = set(corps.get("incident_ids") or [])
    incs = [i for i in _incidents() if not ids or i["incident_id"] in ids]
    out = [_traiter(i, corps.get("executer", True)) for i in incs]
    return {"total": len(out), "resultats": out}


@router.post("/api/agent/evaluer")
def agent_evaluer(corps: dict = Body(...)):
    """Demonstration : {"incident": {...}, "proposition": {...} (optionnelle), "executer": false}."""
    if not isinstance(corps.get("incident"), dict):
        raise HTTPException(400, "champ incident requis")
    return _traiter(corps["incident"], corps.get("executer", False), corps.get("proposition"))


@router.get("/api/guardrail/queue")
def file_humaine(etat: str = "en_attente"):
    items = human_queue.lister(None if etat == "tous" else etat)
    return {"total": len(items), "decisions": [{k: v for k, v in i.items() if k != "incident"} for i in items]}


@router.post("/api/guardrail/queue/{id_decision}/approuver")
def approuver(id_decision: str, corps: dict = Body(default={})):
    d = GARDE_FOU.approuver(id_decision, corps.get("analyste", "analyste"), corps.get("action"),
                            corps.get("niveau"), corps.get("duree"))
    if d is None:
        raise HTTPException(404, "decision absente de la file")
    cr = EXECUTEUR.executer(d) if d["statut"] == "validee" else None
    return {"decision": d, "compte_rendu": cr}


@router.post("/api/guardrail/queue/{id_decision}/refuser")
def refuser(id_decision: str, corps: dict = Body(default={})):
    it = GARDE_FOU.refuser(id_decision, corps.get("analyste", "analyste"))
    if it is None:
        raise HTTPException(404, "decision absente de la file")
    return {"etat": it["etat"]}


@router.get("/api/execution/reports")
def comptes_rendus(incident_id: str = None):
    EXECUTEUR.suivre()
    crs = lire_comptes_rendus(incident_id)
    return {"total": len(crs), "comptes_rendus": crs}


@router.get("/api/execution/actions")
def actions_en_cours():
    EXECUTEUR.suivre()
    return {"en_cours": [e["cr"] for e in EXECUTEUR.en_cours.values()]}


@router.post("/api/execution/actions/{id_action}/annuler")
def annuler(id_action: str):
    cr = EXECUTEUR.annuler(id_action)
    if cr is None:
        raise HTTPException(404, "action inconnue ou terminee")
    return cr
