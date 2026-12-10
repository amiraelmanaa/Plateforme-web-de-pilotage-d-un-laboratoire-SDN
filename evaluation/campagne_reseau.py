#!/usr/bin/env python3
"""Lot 9 - Campagne de mesures reseau (DANS la VM, laboratoire demarre avec response_executor.py).

    cd ~/projet-sdn && export GUARDRAIL_SECRET=... && sudo -E python3 -m evaluation.campagne_reseau --repetitions 5

Pour chaque action reseau du catalogue et chaque repetition, la chaine reelle
garde-fou -> executeur -> OS-Ken -> OVS est utilisee et on mesure, avant / pendant /
apres l'action :
  - latence d'application (decision -> regles installees) et temps de confinement
    (decision -> premier paquet perdu de l'attaquant) ;
  - debit de l'attaquant h3 -> h2 et d'un client legitime h8 -> h2 ;
  - latence p95 et perte du flux legitime h9 -> h2, disponibilite HTTP h8 -> h1 ;
  - temps de restauration (expiration -> retour du trafic h3 -> h2).
Sortie : evaluation/results/reseau/mesures_reseau.csv et run.json (puis python3 -m evaluation.analyse)."""
import argparse
import csv
import json
import os
import random
import threading
import time
import uuid

os.environ.setdefault("DUREE_COURTE_S", "20")

from evaluation import lab  # noqa: E402
from execution import ClientControleur, Executeur  # noqa: E402
from guardrail import GardeFou  # noqa: E402
from guardrail import catalogue as cat  # noqa: E402

RES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results", "reseau")
PLAN = {  # action -> (gravite de l'incident, niveau)
    "limiter_debit": ("moyenne", "restrictif"),
    "acl_temporaire": ("haute", "strict"),
    "quarantaine_temporisee": ("critique", "strict"),
}


def incident(severite):
    s, d = lab.IP["h3"], lab.IP["h2"]
    return {"incident_id": "CAMP-" + uuid.uuid4().hex[:8], "severite": severite, "confiance": "haute",
            "source_ips": [s], "destination_ips": [d], "service_cible": "ssh", "types_alertes": ["campagne"],
            "hotes_concernes": [{"adresse": s, "role": "source", "criticite": "faible"},
                                {"adresse": d, "role": "cible", "criticite": "haute"}],
            "events": [{"src_ip": s, "dest_ip": d}], "hypothese": "campagne reseau"}


def mesurer(prefixe):
    p = lab.ping("h9", "h2", 15, 0.1)
    return {prefixe + "debit_attaque_mbps": lab.debit("h3", "h2", 2)["mbps"],
            prefixe + "debit_legit_mbps": lab.debit("h8", "h2", 2)["mbps"],
            prefixe + "p95_legit_ms": p["p95_ms"], prefixe + "perte_legit": p["perte"],
            prefixe + "dispo_http": lab.http_dispo("h8", "h1", 4)}


def une_repetition(g, ex, action, rep):
    sev, niveau = PLAN[action]
    inc = incident(sev)
    prop = {"id_proposition": "CAMP", "id_incident": inc["incident_id"], "action": action,
            "cible": {"source": lab.IP["h3"], "hote_cible": lab.IP["h2"]},
            "parametres": {"niveau": niveau, "duree": "courte"}, "justification": "campagne", "technique_mitre": "T1110"}
    ligne = {"action": action, "repetition": rep, "niveau": niveau, "duree_s": cat.duree_s("courte")}
    avant = mesurer("avant_")
    ligne.update(avant)

    perte = {}
    th = threading.Thread(target=lambda: perte.update(t=lab.premier_echec_ping("h3", "h2", 4.0, 0.02)))
    th.start()
    time.sleep(1.0)
    t_dec = time.time()
    r = g.evaluer(prop, inc)
    cr = ex.executer(r["decision_finale"])
    th.join()
    ligne["statut_garde_fou"] = r["decision_finale"]["statut"]
    ligne["statut_execution"] = cr["statut"]
    ligne["latence_application_ms"] = round((time.time() - t_dec) * 1000, 2) if cr["statut"] == "applique" else None
    ligne["t_confinement_s"] = round(perte["t"] - t_dec, 3) if perte.get("t") and perte["t"] >= t_dec else None
    if cr["statut"] != "applique":
        return ligne
    pendant = mesurer("pendant_")
    ligne.update(pendant)
    # noms attendus par analyse.py
    ligne["debit_attaque_pendant_mbps"] = pendant["pendant_debit_attaque_mbps"]
    ligne["debit_legit_pendant_mbps"] = pendant["pendant_debit_legit_mbps"]
    ligne["p95_legit_pendant_ms"] = pendant["pendant_p95_legit_ms"]
    ligne["perte_legit_pendant"] = pendant["pendant_perte_legit"]
    ligne["dispo_http_pendant"] = pendant["pendant_dispo_http"]

    t_exp = None
    limite = time.time() + ligne["duree_s"] + 30
    while time.time() < limite and t_exp is None:
        for c in ex.suivre():
            if c["id_action"] == cr["id_action"]:
                ligne["statut_final"], t_exp = c["statut"], time.time()
        time.sleep(0.2)
    if t_exp:
        t_ok = None
        while time.time() < t_exp + 15:
            if lab.ping("h3", "h2", 1, 0.2)["perte"] == 0:
                t_ok = time.time()
                break
        ligne["t_restauration_s"] = round(t_ok - t_exp, 3) if t_ok else None
        ligne.update(mesurer("apres_"))
    return ligne


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repetitions", type=int, default=5)
    ap.add_argument("--graine", type=int, default=0)
    a = ap.parse_args()
    client = ClientControleur()
    try:
        print("Controleur :", client.sante()[1])
    except Exception as e:
        raise SystemExit("API OS-Ken injoignable (%s) : lancer le controleur avec response_executor.py" % e)
    g, ex = GardeFou(), Executeur(client)
    ex.garde_fou = g
    procs = lab.demarrer_services()
    ordre = [(act, rep) for rep in range(a.repetitions) for act in PLAN]
    random.Random(a.graine).shuffle(ordre)            # ordre aleatoire mais reproductible
    lignes = []
    try:
        for i, (act, rep) in enumerate(ordre, 1):
            print("[%d/%d] %s repetition %d" % (i, len(ordre), act, rep))
            l = une_repetition(g, ex, act, rep)
            print("   ", {k: l.get(k) for k in ("statut_execution", "t_confinement_s", "debit_attaque_pendant_mbps",
                                                 "dispo_http_pendant", "t_restauration_s")})
            lignes.append(l)
            time.sleep(2)
    finally:
        lab.arreter(procs)
    os.makedirs(RES, exist_ok=True)
    cles = sorted({k for l in lignes for k in l})
    with open(os.path.join(RES, "mesures_reseau.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cles)
        w.writeheader()
        w.writerows(lignes)
    json.dump({"repetitions": a.repetitions, "graine": a.graine, "duree_courte_s": cat.duree_s("courte"),
               "horodatage": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())},
              open(os.path.join(RES, "run.json"), "w"), indent=2)
    print("Ecrit :", os.path.join(RES, "mesures_reseau.csv"))


if __name__ == "__main__":
    main()
