from backend.reflex_classical.reflex_engine import ReflexEngine


def creer_alerte(**modifications):
    alerte = {
        "id_alerte": "ALT-001",
        "source": "h3",
        "hote_cible": "h2",
        "service_cible": "ssh",
        "type_alerte": "force_brute_ssh",
        "gravite": "moyenne",
        "score_anomalie": 0.5,
        "compteur_repetitions": 20
    }
    alerte.update(modifications)
    return alerte


# RX-2 : Force brute SSH
engine = ReflexEngine()
result = engine.evaluate(creer_alerte())
assert result.regle == "RX-2"
print("RX-2 : OK")


# RX-3 : Anomalie forte
engine = ReflexEngine()
result = engine.evaluate(creer_alerte(
    id_alerte="ALT-002",
    type_alerte="anomalie",
    score_anomalie=0.85,
    compteur_repetitions=0
))
assert result.regle == "RX-3"
print("RX-3 : OK")


# B2 : Protection d'un hôte critique source
engine = ReflexEngine(hotes_critiques={"h3"})
result = engine.evaluate(creer_alerte())
assert result.niveau == "modere"
print("B2 : OK")


# B4 : Une seule action active par flux
engine = ReflexEngine()
first = engine.evaluate(creer_alerte(id_alerte="ALT-003"))
second = engine.evaluate(creer_alerte(id_alerte="ALT-004"))

assert first is not None
assert second is None
print("B4 : OK")


# RX-3 désactivée
engine = ReflexEngine(enable_rx3=False)
result = engine.evaluate(creer_alerte(
    type_alerte="anomalie",
    score_anomalie=0.95,
    compteur_repetitions=0
))
assert result is None
print("RX-3 désactivée : OK")


# B5 : Budget de 10 décisions par minute
engine = ReflexEngine()

for i in range(10):
    result = engine.evaluate(creer_alerte(
        id_alerte=f"ALT-{100+i}",
        source=f"h{i+10}"
    ))
    assert result is not None

result = engine.evaluate(creer_alerte(
    id_alerte="ALT-200",
    source="h99"
))
assert result is None
print("B5 : OK")

print("\nTOUS LES TESTS SONT REUSSIS !")
# S4 : Durées bornées
engine = ReflexEngine()

result = engine.evaluate(creer_alerte())

assert result is not None
assert result.duree in {"courte", "moyenne"}

print("S4 : DURÉES BORNÉES RÉUSSIES !")