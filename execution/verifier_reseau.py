#!/usr/bin/env python3
"""Lot 8 - Verification sur le reseau emule (a lancer DANS la VM, laboratoire demarre).

    cd ~/projet-sdn && export GUARDRAIL_SECRET=...  DUREE_COURTE_S=20
    sudo -E python3 -m execution.verifier_reseau

Pour chaque action du catalogue : decision validee par le garde-fou -> executeur ->
OS-Ken -> regles OVS. On verifie que l'action s'applique au bon flux, n'affecte pas
le trafic legitime, expire seule et que le trafic reprend ensuite. On verifie aussi
qu'une decision non validee est refusee. Resultat : evaluation/results/verification_execution.json"""
import json
import os
import sys
import time
import uuid

from evaluation import lab
from execution import ClientControleur, Executeur
from guardrail import GardeFou

RES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "evaluation", "results")
lignes = []


def verifier(nom, condition, mesure):
    lignes.append({"test": nom, "ok": bool(condition), "mesure": mesure})
    print("[%s] %-55s %s" % ("OK " if condition else "KO ", nom, mesure))


def incident(src, dst, severite="haute", types=("force_brute_ssh",), service="ssh"):
    return {"incident_id": "VERIF-" + uuid.uuid4().hex[:8], "severite": severite, "confiance": "haute",
            "source_ips": [src], "destination_ips": [dst], "service_cible": service, "types_alertes": list(types),
            "hotes_concernes": [{"adresse": src, "role": "source", "criticite": "faible"},
                                {"adresse": dst, "role": "cible", "criticite": "haute"}],
            "events": [{"src_ip": src, "dest_ip": dst}], "hypothese": "verification Lot 8"}


def proposition(inc, action, niveau="restrictif", duree="courte"):
    return {"id_proposition": "VERIF", "id_incident": inc["incident_id"], "action": action,
            "cible": {"source": inc["source_ips"][0], "hote_cible": inc["destination_ips"][0]},
            "parametres": {"niveau": niveau, "duree": duree}, "justification": "verification", "technique_mitre": "T1110"}


def attendre_expiration(ex, ida, maxi):
    t0 = time.time()
    while time.time() - t0 < maxi:
        for cr in ex.suivre():
            if cr["id_action"] == ida:
                return cr, round(time.time() - t0, 2)
        time.sleep(0.5)
    return None, None


def main():
    client = ClientControleur()
    try:
        code, s = client.sante()
    except Exception as e:
        sys.exit("API OS-Ken injoignable (%s). Le controleur a-t-il ete lance avec response_executor.py ?" % e)
    print("Controleur :", s)
    g = GardeFou()
    ex = Executeur(client, garde_fou=g)
    procs = lab.demarrer_services()
    duree = int(os.environ.get("DUREE_COURTE_S", "60"))
    H3, H2 = lab.IP["h3"], lab.IP["h2"]
    try:
        verifier("Base : h3 -> h2 joignable", lab.ping("h3", "h2", 5)["perte"] == 0, "")
        verifier("Base : h8 -> h1 HTTP", lab.http_dispo("h8", "h1", 3) == 1.0, "")

        # 1. Refus d'une decision non validee
        inc = incident(H3, H2)
        r = g.evaluer(proposition(inc, "acl_temporaire", "strict"), inc)
        d = dict(r["decision_finale"], marque_validation=False)
        cr = ex.executer(d)
        verifier("Decision sans marque de validation refusee", cr["statut"] == "refuse", cr["detail"])
        verifier("... et aucune regle installee", lab.ping("h3", "h2", 5)["perte"] == 0, "")

        # 2. ACL temporaire h3 -> h2
        cr = ex.executer(r["decision_finale"])
        verifier("ACL appliquee", cr["statut"] == "applique", "%s ms" % cr.get("latence_application_ms"))
        time.sleep(0.5)
        verifier("ACL : h3 -> h2 bloque", lab.ping("h3", "h2", 5)["perte"] == 1.0, "")
        verifier("ACL : h3 -> h1 non affecte", lab.http_dispo("h3", "h1", 3) == 1.0, "")
        verifier("ACL : h8 -> h2 non affecte (legitime)", lab.ping("h8", "h2", 5)["perte"] == 0, "")
        verifier("Regles visibles dans OVS s1", any("priority=300" in l for l in lab.regles_ovs("s1")), lab.regles_ovs("s1"))
        fin, t = attendre_expiration(ex, cr["id_action"], duree + 20)
        verifier("ACL expiree automatiquement", fin is not None and fin["statut"] == "expire", "apres %s s" % t)
        verifier("Apres expiration : h3 -> h2 retabli", lab.ping("h3", "h2", 5)["perte"] == 0, "")

        # 3. Limitation de debit h3
        inc = incident(H3, H2, "moyenne", ("syn_flood",))
        avant = lab.debit("h3", "h2", 3)["mbps"]
        r = g.evaluer(proposition(inc, "limiter_debit", "restrictif"), inc)
        cr = ex.executer(r["decision_finale"])
        verifier("Limitation appliquee (meter OpenFlow)", cr["statut"] == "applique", cr["detail"])
        time.sleep(0.5)
        pendant = lab.debit("h3", "h2", 3)["mbps"]
        legit = lab.debit("h8", "h2", 3)["mbps"]
        verifier("Debit h3 reduit (limite 1 Mbit/s)", pendant < 1.5 and pendant < avant,
                 "avant %.1f -> pendant %.2f Mbit/s" % (avant, pendant))
        verifier("Debit legitime h8 preserve", legit > 5 * max(pendant, 0.01), "h8 : %.1f Mbit/s" % legit)
        fin, t = attendre_expiration(ex, cr["id_action"], duree + 20)
        apres = lab.debit("h3", "h2", 3)["mbps"]
        verifier("Limitation expiree et debit retabli", fin is not None and apres > 5 * max(pendant, 0.01),
                 "apres %.1f Mbit/s (expiration %s s)" % (apres, t))

        # 4. Quarantaine h3 puis annulation
        inc = incident(H3, H2, "critique", ("mouvement_lateral",))
        r = g.evaluer(proposition(inc, "quarantaine_temporisee", "strict", "moyenne"), inc)
        cr = ex.executer(r["decision_finale"])
        verifier("Quarantaine appliquee", cr["statut"] == "applique", "")
        time.sleep(0.5)
        verifier("Quarantaine : h3 isole (h1 et h2)",
                 lab.ping("h3", "h1", 3)["perte"] == 1.0 and lab.ping("h3", "h2", 3)["perte"] == 1.0, "")
        verifier("Quarantaine : h8 -> h1 HTTP non affecte", lab.http_dispo("h8", "h1", 3) == 1.0, "")
        an = ex.annuler(cr["id_action"])
        time.sleep(0.5)
        verifier("Annulation de la quarantaine", an is not None and an["statut"] == "annule", "")
        verifier("Apres annulation : h3 -> h2 retabli", lab.ping("h3", "h2", 5)["perte"] == 0, "")
    finally:
        lab.arreter(procs)
    os.makedirs(RES, exist_ok=True)
    with open(os.path.join(RES, "verification_execution.json"), "w") as f:
        json.dump(lignes, f, indent=2, ensure_ascii=False)
    n = sum(l["ok"] for l in lignes)
    print("\n%d/%d verifications reussies" % (n, len(lignes)))


if __name__ == "__main__":
    main()
