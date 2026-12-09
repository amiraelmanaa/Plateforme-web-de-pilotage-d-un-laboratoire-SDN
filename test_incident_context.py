from backend.reflex_classical.classical_reference import ClassicalReference

engine = ClassicalReference()

incident = {
    "incident_id": "ALT-001",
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

contexte = engine.extraire_contexte_incident(incident)

assert contexte is not None
assert contexte["gravite"] == "haute"
assert contexte["source"] == "h3"
assert contexte["hote_cible"] == "h1"
assert contexte["service_cible"] == "http"

print("EXTRACTION INCIDENT : OK")