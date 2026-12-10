from backend.reflex_classical.classical_reference import ClassicalReference
from backend.reflex_classical.decision_builder import construire_decision_repli

engine = ClassicalReference()

incident = {
    "incident_id": "INC-001",
    "severite": "haute",
    "hotes_concernes": [
        {"adresse": "h3", "role": "source", "criticite": "faible"},
        {"adresse": "h1", "role": "cible", "criticite": "haute"}
    ],
    "service_cible": "http",
    "types_alertes": ["anomalie"]
}

# Extraction du contexte
contexte = engine.extraire_contexte_incident(incident)
assert contexte is not None

# Construction du candidat classique
candidat = engine.evaluate(
    gravite=contexte["gravite"],
    source=contexte["source"],
    types_alertes=contexte["types_alertes"],
    hote_cible=contexte["hote_cible"],
    service_cible=contexte["service_cible"],
    motif_rejet="echec_execution"
)

# Construction de la décision de repli:
decision = construire_decision_repli(
    candidat=candidat,
    incident=incident,
    id_proposition="PROP-001",
    motif_rejet="echec_execution"
)

assert decision.id_alerte is None
assert decision.id_incident == "INC-001"
assert decision.id_proposition == "PROP-001"
assert decision.statut == "rejetee_repli"
assert decision.origine == "repli_statique"
assert decision.action == "limiter_debit"

print("REPLI APRES REJET : OK")
# Cas : incident incomplet
incident_incomplet = {
    "incident_id": "INC-002",
    "severite": "haute",
    "hotes_concernes": [],
    "service_cible": "http",
    "types_alertes": ["anomalie"]
}

contexte = engine.extraire_contexte_incident(incident_incomplet)

assert contexte is None

decision_humaine = construire_decision_repli(
    candidat=None,
    incident=incident_incomplet,
    id_proposition="PROP-002",
    motif_rejet="echec_execution"
)

assert decision_humaine.action == "validation_humaine"
assert decision_humaine.origine == "repli_statique"
assert decision_humaine.marque_validation is False

print("VALIDATION HUMAINE SI INCIDENT INCOMPLET : OK")