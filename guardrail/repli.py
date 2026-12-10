"""Demande de repli vers la methode classique (Lot 5).

Si le module de Mayssa (backend/reflex_classical) est present, il est appele.
Sinon on applique une copie fidele de la table de reference classique decrite
dans sa section du rapport (gravite -> action, contraintes S1, S2, S4), pour que
le garde-fou reste fonctionnel. L'origine indique toujours quelle voie a servi."""
import uuid
from datetime import datetime, timezone

TABLE_CLASSIQUE = {
    "faible":   ("ne_rien_faire", "modere", "courte"),
    "moyenne":  ("limiter_debit", "modere", "courte"),
    "haute":    ("acl_temporaire", "strict", "courte"),
    "critique": ("quarantaine_temporisee", "strict", "moyenne"),
}
MOTS_INONDATION = ("flood", "inondation", "syn", "dos", "deni")


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def couple_principal(incident):
    src = cib = None
    for h in incident.get("hotes_concernes") or []:
        if isinstance(h, dict):
            if h.get("role") == "source" and src is None:
                src = h.get("adresse")
            if h.get("role") == "cible" and cib is None:
                cib = h.get("adresse")
    src = src or (incident.get("source_ips") or [None])[0]
    cib = cib or (incident.get("destination_ips") or [None])[0]
    return src, cib


def _est_inondation(incident):
    txt = " ".join(map(str, incident.get("types_alertes") or [])) + " " + str(incident.get("hypothese") or "")
    return any(m in txt.lower() for m in MOTS_INONDATION)


def decision_classique(incident, id_proposition=None, motif=None, origine="repli_statique"):
    """Decision deterministe : meme incident -> meme decision (hors identifiant/horodatage)."""
    sev = incident.get("severite")
    src, cib = couple_principal(incident)
    cible = {"source": src, "hote_cible": cib, "service_cible": incident.get("service_cible")}
    if sev not in TABLE_CLASSIQUE or not src or not cib:
        action, niveau, duree = "validation_humaine", None, None
        just = "Contexte d'incident insuffisant pour une decision automatique."
    else:
        action, niveau, duree = TABLE_CLASSIQUE[sev]
        just = "Table classique : gravite %s -> %s." % (sev, action)
        if _est_inondation(incident) and action in ("acl_temporaire", "quarantaine_temporisee"):
            action, niveau = "limiter_debit", "restrictif"
            just += " S2 : inondation -> limitation de debit."
        from . import catalogue as cat
        if action == "quarantaine_temporisee" and cat.criticite(src) in ("haute", "critique"):
            action, niveau, duree = "validation_humaine", None, None
            just += " S1 : source critique -> validation humaine."
    return {
        "id_decision": "DEC-" + uuid.uuid4().hex[:12],
        "id_alerte": None,
        "id_proposition": id_proposition,
        "id_incident": incident.get("incident_id"),
        "horodatage": _now(),
        "statut": None,
        "marque_validation": False,
        "motif_rejet": motif,
        "origine": origine,
        "action": action,
        "cible": cible,
        "niveau": niveau,
        "duree": duree,
        "justification": just,
    }


def _moteur_lot5():
    """Moteur ClassicalReference du Lot 5 (Mayssa) avec les hotes critiques du catalogue, ou None."""
    try:
        from backend.reflex_classical.classical_reference import ClassicalReference
        from . import catalogue as cat
        crit = [ip for ip, h in cat.hotes().items() if h["criticite"] in ("haute", "critique")]
        try:
            return ClassicalReference(hotes_critiques=crit)
        except TypeError:
            return ClassicalReference()
    except Exception:
        return None


def _en_dict(d, incident):
    import dataclasses
    d = dataclasses.asdict(d) if dataclasses.is_dataclass(d) else dict(d)
    d["id_incident"] = d.get("id_incident") or incident.get("incident_id")
    d["statut"], d["marque_validation"] = None, False   # le statut final est fixe par le garde-fou
    return d


def demander_repli(incident, id_proposition, motif):
    """Repli apres rejet : traiter_repli_incident() du Lot 5, sinon la copie de sa table."""
    moteur = _moteur_lot5()
    if moteur is not None:
        try:
            from backend.reflex_classical.decision_builder import traiter_repli_incident
            d = traiter_repli_incident(engine=moteur, incident=incident,
                                       id_proposition=id_proposition or "PROP-INCONNUE",
                                       motif_rejet=motif or "rejet")
            d = _en_dict(d, incident)
            d["moteur"] = "lot5"
            return d
        except Exception:
            pass
    d = decision_classique(incident, id_proposition, motif)
    d["moteur"] = "copie_table_lot5"
    return d


def classique(incident):
    """Methode classique seule (configuration de reference du Lot 9), via le Lot 5 si present."""
    moteur = _moteur_lot5()
    if moteur is not None:
        try:
            from backend.reflex_classical.decision_builder import construire_decision_classique
            ctx = moteur.extraire_contexte_incident(incident)
            if ctx is not None:
                cand = moteur.evaluate(gravite=ctx["gravite"], source=ctx["source"],
                                       types_alertes=ctx["types_alertes"], hote_cible=ctx["hote_cible"],
                                       service_cible=ctx["service_cible"], motif_rejet=None, active_action=None)
                if cand is not None:
                    d = _en_dict(construire_decision_classique(cand), incident)
                    d["moteur"] = "lot5"
                    return d
        except Exception:
            pass
    d = decision_classique(incident, origine="classique")
    d["moteur"] = "copie_table_lot5"
    return d
