from backend.reflex_classical.reflex_engine import ReflexCandidate
from backend.reflex_classical.decision_builder import construire_decision_reflexe


candidat = ReflexCandidate(
    id_alerte="ALT-TEST-001",
    regle="RX-1",
    origine="reflexe",
    action="limiter_debit",
    cible={
        "source": "h3",
        "hote_cible": "h1",
        "service_cible": "http"
    },
    niveau="restrictif",
    duree="courte",
    justification="Test de conversion RX-1."
)

decision = construire_decision_reflexe(candidat)

print("ID :", decision.id_decision)
print("Origine :", decision.origine)
print("Action :", decision.action)
print("Cible :", decision.cible)
print("Niveau :", decision.niveau)
print("Durée :", decision.duree)
print("Validation :", decision.marque_validation)

assert decision.id_alerte == "ALT-TEST-001"
assert decision.origine == "reflexe"
assert decision.action == "limiter_debit"
assert decision.statut is None
assert decision.marque_validation is False

print("\nTEST DECISION BUILDER RÉUSSI !")