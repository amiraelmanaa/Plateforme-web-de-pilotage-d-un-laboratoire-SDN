"""File de validation humaine (Lot 7).

Les decisions au statut validation_humaine sont ecrites ici et ne sont jamais
transmises automatiquement a l'execution. Un analyste peut les approuver (elles
repassent alors par les controles techniques puis sont signees) ou les refuser."""
import json
import os
import threading

FILE_PATH = os.environ.get("HUMAN_QUEUE_PATH", "logs/human_queue.jsonl")
_lock = threading.Lock()


def _lire():
    if not os.path.exists(FILE_PATH):
        return []
    out = []
    with open(FILE_PATH, encoding="utf-8") as f:
        for l in f:
            try:
                out.append(json.loads(l))
            except json.JSONDecodeError:
                continue
    return out


def _ecrire(items):
    d = os.path.dirname(FILE_PATH)
    if d:
        os.makedirs(d, exist_ok=True)
    with open(FILE_PATH, "w", encoding="utf-8") as f:
        for it in items:
            f.write(json.dumps(it, ensure_ascii=False) + "\n")


def ajouter(decision, incident, motif):
    with _lock:
        items = _lire()
        items.append({"etat": "en_attente", "motif": motif, "decision": decision,
                      "incident_id": incident.get("incident_id"), "incident": incident})
        _ecrire(items)


def lister(etat="en_attente"):
    return [i for i in _lire() if etat is None or i["etat"] == etat]


def trancher(id_decision, approuve, analyste="analyste"):
    """Marque l'entree comme approuvee/refusee et la retourne (ou None)."""
    with _lock:
        items = _lire()
        for it in items:
            if it["decision"]["id_decision"] == id_decision and it["etat"] == "en_attente":
                it["etat"] = "approuvee" if approuve else "refusee"
                it["analyste"] = analyste
                _ecrire(items)
                return it
    return None
