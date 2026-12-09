from backend.reflex_classical.classical_reference import TABLE_REFERENCE, ClassicalReference

engine = ClassicalReference(hotes_critiques={"h1"})

# Test 1 : gravité faible
result = engine.evaluate(
    "faible", "h3"
)
assert result.action == "ne_rien_faire"
print("Gravité faible : OK")

# Test 2 : gravité moyenne
result = engine.evaluate(
    "moyenne", "h3", hote_cible="h2",
    service_cible="http"
)
assert result.action == "limiter_debit"
assert result.niveau == "modere"
print("Gravité moyenne : OK")

# Test 3 : gravité haute
result = engine.evaluate(
    "haute", "h3", hote_cible="h2",
    service_cible="http"
)
assert result.action == "acl_temporaire"
print("Gravité haute : OK")

# Test 4 : gravité critique
result = engine.evaluate(
    "critique", "h3"
)
assert result.action == "quarantaine_temporisee"
print("Gravité critique : OK")

# Test 5 : source critique
result = engine.evaluate(
    "haute", "h1", hote_cible="h2",
    service_cible="http"
)
assert result.action == "limiter_debit"
assert result.niveau == "modere"
print("S1 : OK")

# Test 6 : inondation
result = engine.evaluate(
    "haute", "h3",
    types_alertes=["inondation_syn"],
    hote_cible="h2",
    service_cible="http"
)
assert result.action == "limiter_debit"
print("S2 : OK")

# Test 7 : échec d'exécution
result = engine.evaluate(
    "critique", "h3",
    motif_rejet="echec_execution"
)
assert result.action == "limiter_debit"
assert result.niveau == "modere"
print("S3 : OK")

# Test 8 : validation humaine pour source critique
result = engine.evaluate("critique", "h1")
assert result.action == "validation_humaine"
print("S1 validation humaine : OK")

# Test 9 : S5, action identique
result = engine.evaluate(
    "moyenne", "h3",
    active_action={
        "action": "limiter_debit",
        "niveau": "modere"
    }
)
assert result is None
print("S5 : OK")

print("\nTOUS LES TESTS CLASSIQUES SONT REUSSIS !")
assert TABLE_REFERENCE["faible"]["duree"] == "courte"
assert TABLE_REFERENCE["moyenne"]["duree"] == "courte"
assert TABLE_REFERENCE["haute"]["duree"] == "courte"
assert TABLE_REFERENCE["critique"]["duree"] == "moyenne"

assert all(
    decision["duree"] in {"courte", "moyenne"}
    for decision in TABLE_REFERENCE.values()
)

print("S4 : DURÉES BORNÉES RÉUSSIES !")