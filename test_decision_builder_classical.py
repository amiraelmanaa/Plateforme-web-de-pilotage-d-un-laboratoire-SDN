
from backend.reflex_classical.classical_reference import ClassicalReference
from backend.reflex_classical.decision_builder import construire_decision_classique


engine = ClassicalReference()

candidat = engine.evaluate(
    gravite="haute",
    source="h3",
    hote_cible="h1",
    service_cible="http",
)

decision = construire_decision_classique(
    candidat,
    id_alerte="ALT-001"
)

print("ID :", decision.id_decision)
print("Alerte :", decision.id_alerte)
print("Origine :", decision.origine)
print("Action :", decision.action)
print("Cible :", decision.cible)
print("Niveau :", decision.niveau)
print("Durée :", decision.duree)
print("Validation :", decision.marque_validation)

assert decision.id_alerte == "ALT-001"
assert decision.origine == "repli_statique"
assert decision.action == "acl_temporaire"
assert decision.niveau == "strict"
assert decision.duree == "courte"
assert decision.marque_validation is False
assert decision.statut is None
assert decision.motif_rejet is None

print("\nTEST DECISION BUILDER CLASSIQUE RÉUSSI !")
