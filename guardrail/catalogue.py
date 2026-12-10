"""Lecture seule du catalogue d'actions et de l'inventaire topologique (Lot 7).

Le garde-fou ne modifie jamais ces fichiers : ils appartiennent respectivement
au groupe (catalogue) et a Amira (inventaire)."""
import json
import os
from functools import lru_cache

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CATALOGUE_PATH = os.environ.get("CATALOGUE_PATH", os.path.join(RACINE, "config", "catalogue_actions.json"))
INVENTAIRE_PATH = os.environ.get("INVENTAIRE_PATH", os.path.join(RACINE, "config", "topology_inventory.json"))


@lru_cache(maxsize=None)
def catalogue():
    with open(CATALOGUE_PATH, encoding="utf-8") as f:
        return json.load(f)


@lru_cache(maxsize=None)
def inventaire():
    with open(INVENTAIRE_PATH, encoding="utf-8") as f:
        return json.load(f)


def actions():
    return catalogue()["actions"]


def actions_reseau():
    return {a for a, d in actions().items() if d["reseau"]}


def niveaux():
    return catalogue()["niveaux"]


def duree_s(nom):
    """Duree en secondes d'une duree symbolique. Surchargeable pour les tests en VM
    (ex. DUREE_COURTE_S=20) afin de verifier l'expiration plus vite."""
    env = os.environ.get("DUREE_%s_S" % str(nom).upper())
    if env:
        return int(env)
    return catalogue()["durees_s"].get(nom)


def restriction(action):
    return actions().get(action, {}).get("restriction", 0)


def rang_niveau(niveau):
    return niveaux().get(niveau, {}).get("rang", 0)


def hotes():
    """{ip: {id, zone, switch, criticite}} construit depuis l'inventaire (lecture seule)."""
    defaut = catalogue().get("criticite_par_defaut", {})
    res = {}
    for a in inventaire().get("assets", []):
        ip = a.get("ip")
        if not ip:
            continue
        res[ip] = {"id": a.get("id"), "zone": a.get("zone"), "switch": a.get("connected_to"),
                   "criticite": a.get("criticality") or defaut.get(ip) or "inconnue"}
    return res


def criticite(ip):
    return hotes().get(ip, {}).get("criticite", "inconnue")


def switch_de(ip):
    return hotes().get(ip, {}).get("switch")


def dpid_de(ip):
    """Mininet attribue le dpid a partir du numero du switch : s1 -> 1."""
    sw = switch_de(ip)
    try:
        return int(str(sw).lstrip("s"))
    except (TypeError, ValueError):
        return None


def services():
    return {k: v for k, v in catalogue().get("services", {}).items() if k != "commentaire"}


def infrastructure_protegee():
    return set(catalogue().get("infrastructure_protegee", []))
