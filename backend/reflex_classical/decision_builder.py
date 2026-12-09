
from datetime import datetime, timezone
from uuid import uuid4

from backend.schemas.decision import Decision


def construire_decision_reflexe(candidat):
    """
    Convertit un ReflexCandidate en objet Decision.
    """

    return Decision(
        id_decision=f"DEC-{uuid4().hex[:8].upper()}",
        id_alerte=candidat.id_alerte,
        id_proposition=None,
        id_incident=None,
        horodatage=datetime.now(timezone.utc).isoformat(),
        statut=None,
        marque_validation=False,
        motif_rejet=None,
        origine="reflexe",
        action=candidat.action,
        cible=candidat.cible,
        niveau=candidat.niveau,
        duree=candidat.duree,
        justification=candidat.justification,
    )


def construire_decision_classique(candidat, id_alerte=None):
    """
    Convertit un ClassicalCandidate en objet Decision.
    """

    return Decision(
        id_decision=f"DEC-{uuid4().hex[:8].upper()}",
        id_alerte=id_alerte,
        id_proposition=None,
        id_incident=None,
        horodatage=datetime.now(timezone.utc).isoformat(),
        statut=None,
        marque_validation=False,
        motif_rejet=None,
        origine="repli_statique",
        action=candidat.action,
        cible=candidat.cible,
        niveau=candidat.niveau,
        duree=candidat.duree,
        justification=candidat.justification,
    )
def construire_decision_repli(
    candidat,
    incident,
    id_proposition,
    motif_rejet
):
    """
    Construit une décision de repli après le rejet
    d'une proposition de l'agent hybride.
    """

    if not isinstance(incident, dict):
        raise ValueError("Incident invalide.")

    id_incident = incident.get("incident_id")

    if not id_incident:
        raise ValueError("Identifiant de l'incident manquant.")

    if not id_proposition:
        raise ValueError("Identifiant de la proposition manquant.")

    if not motif_rejet:
        raise ValueError("Motif de rejet manquant.")

    # Si aucun candidat automatique n'est disponible,
    # demander une validation humaine.
    if candidat is None:
        action = "validation_humaine"
        niveau = "strict"
        duree = "moyenne"

        cible = {
            "source": None,
            "hote_cible": None,
            "service_cible": incident.get("service_cible"),
        }

        justification = (
            "Informations insuffisantes pour produire "
            "une décision automatique : validation humaine requise."
        )

    else:
        action = candidat.action
        niveau = candidat.niveau
        duree = candidat.duree
        cible = candidat.cible
        justification = candidat.justification

    return Decision(
        id_decision=f"DEC-{uuid4().hex[:8].upper()}",
        id_alerte=None,
        id_proposition=id_proposition,
        id_incident=id_incident,
        horodatage=datetime.now(timezone.utc).isoformat(),
        statut="rejetee_repli",
        marque_validation=False,
        motif_rejet=motif_rejet,
        origine="repli_statique",
        action=action,
        cible=cible,
        niveau=niveau,
        duree=duree,
        justification=justification,
    )
def traiter_repli_incident(
    engine,
    incident,
    id_proposition,
    motif_rejet,
    active_action=None
):
    """
    Extrait le contexte de l'incident, calcule le candidat
    classique et construit la décision de repli.
    """

    contexte = engine.extraire_contexte_incident(incident)

    candidat = None

    if contexte is not None:
        candidat = engine.evaluate(
            gravite=contexte["gravite"],
            source=contexte["source"],
            types_alertes=contexte["types_alertes"],
            hote_cible=contexte["hote_cible"],
            service_cible=contexte["service_cible"],
            motif_rejet=motif_rejet,
            active_action=active_action,
        )

    return construire_decision_repli(
        candidat=candidat,
        incident=incident,
        id_proposition=id_proposition,
        motif_rejet=motif_rejet,
    )