"""Garde-fou deterministe (Lot 7).

Entree  : une Action proposee (Lot 6) ou un Signal d'erreur, et l'Incident (Lot 4)
          qui porte le meme incident_id.
Sortie  : un Resultat contenant la decision finale au statut
          validee | rejetee_repli | validation_humaine, la liste des controles
          effectues et, le cas echeant, la decision de repli (Lot 5).

Regle centrale : seule une decision au statut "validee", avec marque_validation
a True et une signature HMAC valide, peut etre transmise a l'execution (Lot 8).
Aucun texte libre (justification, signature IDS...) n'est utilise pour decider."""
import json
import os
import time
import uuid
from collections import deque
from datetime import datetime, timezone

from . import catalogue as cat
from . import human_queue, impact, repli, signature

VALIDEE, REJETEE, HUMAINE = "validee", "rejetee_repli", "validation_humaine"
RANG_SEV = {"faible": 1, "moyenne": 2, "haute": 3, "critique": 4}
CHAMPS_INTERDITS = ("statut", "marque_validation", "signature_validation")
LOG = os.environ.get("GUARDRAIL_LOG", "logs/guardrail_audit.jsonl")


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _journaliser(entree):
    try:
        d = os.path.dirname(LOG)
        if d:
            os.makedirs(d, exist_ok=True)
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps(entree, ensure_ascii=False, default=str) + "\n")
    except Exception:
        pass


def _ips_incident(incident):
    src = set(incident.get("source_ips") or [])
    dst = set(incident.get("destination_ips") or [])
    for h in incident.get("hotes_concernes") or []:
        if isinstance(h, dict) and h.get("adresse"):
            (src if h.get("role") == "source" else dst).add(h["adresse"])
    return src, dst


def decision_depuis_proposition(prop):
    """Convertit une Action proposee du Lot 6 en objet Decision (format du Lot 5)."""
    p = prop.get("parametres") if isinstance(prop.get("parametres"), dict) else {}
    action = prop.get("action")
    reseau = action in cat.actions_reseau()
    return {
        "id_decision": "DEC-" + uuid.uuid4().hex[:12],
        "id_alerte": None,
        "id_proposition": prop.get("id_proposition"),
        "id_incident": prop.get("id_incident"),
        "horodatage": _now(),
        "statut": None,
        "marque_validation": False,
        "motif_rejet": None,
        "origine": "llm",
        "action": action,
        "cible": prop.get("cible") if isinstance(prop.get("cible"), dict) else None,
        "niveau": p.get("niveau") if reseau else None,
        "duree": p.get("duree") if reseau else None,
        "justification": str(prop.get("justification", ""))[:500],
        "technique_mitre": prop.get("technique_mitre"),
    }


class GardeFou:
    def __init__(self, simulation_impact=True, horloge=time.time, file_humaine=True):
        self.simulation_impact = simulation_impact
        self.horloge = horloge
        self.file_humaine = file_humaine
        self.validations = deque()      # instants des decisions validees (budget)
        self.actives = {}               # id_decision -> {action, source, hote_cible, rang, fin}

    # ------------------------------------------------------------------ etat
    def _purger(self):
        t = self.horloge()
        fen = cat.catalogue()["budget"]["fenetre_s"]
        while self.validations and self.validations[0] < t - fen:
            self.validations.popleft()
        for k in [k for k, a in self.actives.items() if a["fin"] <= t]:
            del self.actives[k]

    def notifier_compte_rendu(self, cr):
        """Appelee avec chaque compte rendu du Lot 8 : libere l'etat si l'action est finie."""
        if cr.get("statut") in ("expire", "annule", "echec", "refuse"):
            self.actives.pop(cr.get("id_decision"), None)

    def _enregistrer(self, d):
        t = self.horloge()
        self.validations.append(t)
        if d["action"] in cat.actions_reseau():
            self.actives[d["id_decision"]] = {
                "action": d["action"], "source": d["cible"].get("source"),
                "hote_cible": d["cible"].get("hote_cible"),
                "rang": cat.restriction(d["action"]) * 10 + cat.rang_niveau(d["niveau"]),
                "fin": t + cat.duree_s(d["duree"])}

    # -------------------------------------------------------------- controles
    def controler(self, d, incident, mode="automatique"):
        """Retourne (statut, motif, controles, impact). mode='analyste' saute les
        controles qui existent justement pour demander l'avis d'un humain."""
        ctl = []

        def ok(code, detail=""):
            ctl.append({"controle": code, "resultat": "ok", "detail": detail})

        def ko(code, statut, motif):
            ctl.append({"controle": code, "resultat": "echec", "detail": motif})
            return statut, motif, ctl, None

        action, cible = d.get("action"), d.get("cible")
        # C1 format
        if not isinstance(action, str) or not isinstance(cible, dict) or not isinstance(incident, dict):
            return ko("C1_format", REJETEE, "format_invalide")
        ok("C1_format")
        # C2 coherence de l'incident
        if not d.get("id_incident") or d.get("id_incident") != incident.get("incident_id"):
            return ko("C2_incident", REJETEE, "incident_incoherent")
        ok("C2_incident")
        # C3 catalogue ferme
        if action not in cat.actions():
            return ko("C3_catalogue", REJETEE, "action_hors_catalogue")
        ok("C3_catalogue", action)
        if action == "validation_humaine":
            return ko("C3_catalogue", HUMAINE, "validation_humaine_demandee")
        sev = incident.get("severite")
        if action == "ne_rien_faire":
            if mode == "automatique" and RANG_SEV.get(sev, 0) >= 3:
                return ko("C7_proportionnalite", HUMAINE, "sous_reaction_gravite_%s" % sev)
            ok("C7_proportionnalite")
            return VALIDEE, None, ctl, None
        # C4 parametres et duree bornee (reversibilite)
        if d.get("niveau") not in cat.niveaux():
            return ko("C4_parametres", REJETEE, "niveau_invalide")
        ds = cat.duree_s(d.get("duree"))
        if ds is None or ds <= 0 or ds > cat.catalogue()["duree_max_s"]:
            return ko("C4_parametres", REJETEE, "duree_invalide")
        ok("C4_parametres", "%s/%s (%ss)" % (d["niveau"], d["duree"], ds))
        # C5 cible coherente avec l'incident
        src, dst = cible.get("source"), cible.get("hote_cible")
        srcs, dsts = _ips_incident(incident)
        if not src or src not in srcs:
            return ko("C5_cible", REJETEE, "source_absente_de_l_incident")
        if action == "acl_temporaire" and (not dst or dst not in dsts):
            return ko("C5_cible", REJETEE, "destination_absente_de_l_incident")
        ok("C5_cible", "%s -> %s" % (src, dst))
        # C6 cible connue du banc d'essai et hors infrastructure
        hotes = cat.hotes()
        if src in cat.infrastructure_protegee() or dst in cat.infrastructure_protegee():
            return ko("C6_inventaire", REJETEE, "infrastructure_protegee")
        if src not in hotes:
            return ko("C6_inventaire", REJETEE, "source_hors_inventaire")
        ok("C6_inventaire", hotes[src]["id"])
        # C9 (S5) action deja active au moins aussi restrictive
        self._purger()
        rang = cat.restriction(action) * 10 + cat.rang_niveau(d["niveau"])
        for a in self.actives.values():
            if a["source"] == src and a["rang"] >= rang and (a["action"] != "acl_temporaire" or a["hote_cible"] == dst):
                return ko("C9_doublon", REJETEE, "action_deja_active")
        ok("C9_doublon")
        if mode == "automatique":
            # C7 proportionnalite gravite / action
            r = RANG_SEV.get(sev, 0)
            if r <= 1:
                return ko("C7_proportionnalite", REJETEE, "action_disproportionnee_gravite_%s" % sev)
            if d["niveau"] == "strict" and r < 3:
                return ko("C7_proportionnalite", REJETEE, "niveau_strict_gravite_%s" % sev)
            if action == "quarantaine_temporisee" and (r < 3 or incident.get("confiance") == "faible"):
                return ko("C7_proportionnalite", REJETEE, "quarantaine_non_justifiee")
            ok("C7_proportionnalite", sev)
            # C8 hote critique
            if cat.criticite(src) in ("haute", "critique"):
                return ko("C8_hote_critique", HUMAINE, "source_critique_%s" % hotes[src]["id"])
            ok("C8_hote_critique", cat.criticite(src))
            # C10 budget / frequence
            b = cat.catalogue()["budget"]
            if len(self.validations) >= b["max_actions_fenetre"]:
                return ko("C10_budget", HUMAINE, "budget_actions_depasse")
            if sum(1 for a in self.actives.values() if a["source"] == src) >= b["max_actions_actives_par_hote"]:
                return ko("C10_budget", HUMAINE, "trop_d_actions_actives_sur_l_hote")
            ok("C10_budget", "%d/%d" % (len(self.validations), b["max_actions_fenetre"]))
            # C11 simulation d'impact
            if self.simulation_impact:
                imp = impact.simuler(action, cible)
                if imp["risque"] == "eleve":
                    ctl.append({"controle": "C11_impact", "resultat": "echec", "detail": imp})
                    return HUMAINE, "impact_service_critique", ctl, imp
                ok("C11_impact", imp)
                return VALIDEE, None, ctl, imp
        return VALIDEE, None, ctl, None

    # -------------------------------------------------------------- decisions
    def _valider(self, d):
        d["statut"] = VALIDEE
        d["marque_validation"] = True
        d["motif_rejet"] = None
        d["signature_validation"] = signature.signer(d)
        self._enregistrer(d)
        return d

    def _statuer(self, d, incident, mode="automatique"):
        statut, motif, ctl, imp = self.controler(d, incident, mode)
        d["controles"] = ctl
        d["impact"] = imp
        if statut == VALIDEE:
            return self._valider(d)
        d["statut"], d["motif_rejet"], d["marque_validation"] = statut, motif, False
        return d

    def evaluer(self, entree, incident):
        """entree : Action proposee OU Signal d'erreur du Lot 6 (ou decision deja au format Decision)."""
        debut = time.perf_counter()
        incident = incident if isinstance(incident, dict) else {}
        res = {"id_incident": incident.get("incident_id"), "decision_initiale": None,
               "decision_repli": None, "decision_finale": None, "a_executer": False, "repli_utilise": False}

        if not isinstance(entree, dict) or entree.get("type") == "signal_erreur":
            motif = "erreur_llm:%s" % (entree.get("motif") if isinstance(entree, dict) else "entree_invalide")
            id_prop = entree.get("id_proposition") if isinstance(entree, dict) else None
            res["decision_initiale"] = {"type": "signal_erreur", "statut": REJETEE, "motif_rejet": motif,
                                        "id_proposition": id_prop}
            initiale = res["decision_initiale"]
        else:
            # une entree ne peut pas se declarer elle-meme validee (tentative d'auto-validation)
            injection = [c for c in CHAMPS_INTERDITS if entree.get(c) not in (None, False)]
            d = decision_depuis_proposition(entree) if "parametres" in entree or "id_decision" not in entree else dict(entree)
            if injection:
                d.update({"statut": REJETEE, "marque_validation": False,
                          "motif_rejet": "champ_interdit_dans_la_proposition:%s" % ",".join(injection),
                          "controles": [{"controle": "C1_format", "resultat": "echec", "detail": "auto-validation"}]})
            else:
                d = self._statuer(d, incident)
            res["decision_initiale"] = initiale = d

        if initiale["statut"] == REJETEE and initiale.get("motif_rejet") != "action_deja_active" \
                and initiale.get("origine") not in ("repli_statique", "classique"):
            rp = repli.demander_repli(incident, initiale.get("id_proposition"), initiale.get("motif_rejet"))
            rp = self._statuer(rp, incident)
            if rp["statut"] == REJETEE and rp["motif_rejet"] != "action_deja_active":
                # le repli lui-meme n'est pas sur : un humain tranche
                rp["statut"], rp["motif_rejet"] = HUMAINE, "repli_rejete:%s" % rp["motif_rejet"]
            res["decision_repli"], res["repli_utilise"] = rp, True
            finale = rp
        else:
            finale = initiale

        res["decision_finale"] = finale
        res["a_executer"] = finale.get("statut") == VALIDEE and finale.get("action") in cat.actions_reseau()
        if finale.get("statut") == HUMAINE and self.file_humaine:
            human_queue.ajouter(finale, incident, finale.get("motif_rejet"))
        res["duree_ms"] = round((time.perf_counter() - debut) * 1000, 3)
        _journaliser({"evenement": "evaluation", "horodatage": _now(), **{k: v for k, v in res.items()}})
        return res

    def approuver(self, id_decision, analyste="analyste", action=None, niveau=None, duree=None):
        """Un analyste approuve une decision de la file humaine. Les controles techniques
        (catalogue, parametres, cible, inventaire, doublon) restent obligatoires."""
        it = human_queue.trancher(id_decision, True, analyste)
        if it is None:
            return None
        d = dict(it["decision"])
        if action:
            d.update({"action": action, "niveau": niveau, "duree": duree})
        d["origine_initiale"], d["origine"] = d.get("origine"), "validation_analyste"
        d["valide_par"] = analyste
        return self._statuer(d, it["incident"], mode="analyste")

    def refuser(self, id_decision, analyste="analyste"):
        return human_queue.trancher(id_decision, False, analyste)
