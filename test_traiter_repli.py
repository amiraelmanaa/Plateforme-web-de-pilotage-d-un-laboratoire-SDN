from backend.reflex_classical.classical_reference import ClassicalReference
from backend.reflex_classical.decision_builder import traiter_repli_incident

engine = ClassicalReference()

incident = {
    "incident_id": "INC-003",
    "severite": "haute",
    "hotes_concernes": [
        {
            "adresse": "h3",
            "role": "source",
            "criticite": "faible"
        },
        {
            "adresse": "h1",
            "role": "cible",
            "criticite": "haute"
        }
    ],
    "service_cible": "http",
    "types_alertes": ["anomalie"]
}

decision = traiter_repli_incident(
    engine=engine,
    incident=incident,
    id_proposition="PROP-003",
    motif_rejet="echec_execution"
)

assert decision is not None
assert decision.action == "limiter_debit"
assert decision.origine == "repli_statique"
assert decision.id_incident == "INC-003"
assert decision.id_proposition == "PROP-003"
assert decision.id_alerte is None
assert decision.statut == "rejetee_repli"

print("INTEGRATION REPLI : OK")
# Test : incident incomplet
incident_incomplet = {
    "incident_id": "INC-004",
    "severite": "haute",
    "hotes_concernes": [],
    "service_cible": "http",
    "types_alertes": ["anomalie"]
}

decision_humaine = traiter_repli_incident(
    engine=engine,
    incident=incident_incomplet,
    id_proposition="PROP-004",
    motif_rejet="echec_execution"
)

assert decision_humaine.action == "validation_humaine"
assert decision_humaine.id_incident == "INC-004"
assert decision_humaine.id_alerte is None
assert decision_humaine.marque_validation is False

print("INTEGRATION VALIDATION HUMAINE : OK")