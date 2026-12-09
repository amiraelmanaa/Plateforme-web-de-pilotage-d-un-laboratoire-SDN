from backend.schemas.decision import Decision

decision = Decision(
    id_decision="DEC-001",
    id_alerte="ALT-001",
    id_proposition=None,
    id_incident=None,
    horodatage="2026-12-08T10:00:00Z",
    statut=None,
    marque_validation=False,
    motif_rejet=None,
    origine="reflexe",
    action="limiter_debit",
    cible={
        "source": "h3",
        "hote_cible": "h1",
        "service_cible": "http"
    },
    niveau="restrictif",
    duree="courte",
    justification="Déclenchement de la règle RX-1."
)

print(decision)
print("TEST DECISION RÉUSSI !")
# Test : action non autorisée
try:
    Decision(
        id_decision="DEC-002",
        id_alerte="ALT-002",
        id_proposition=None,
        id_incident=None,
        horodatage="2026-12-08T10:00:00Z",
        statut=None,
        marque_validation=False,
        motif_rejet=None,
        origine="reflexe",
        action="bloquer_totalement",
        cible={"source": "h3"},
        niveau="restrictif",
        duree="courte",
        justification="Test action invalide."
    )
except ValueError as e:
    print("TEST ACTION INVALIDE RÉUSSI :", e)
else:
    print("ERREUR : une action non autorisée a été acceptée.")
# Test : origine non autorisée
try:
    Decision(
        id_decision="DEC-003",
        id_alerte="ALT-003",
        id_proposition=None,
        id_incident=None,
        horodatage="2026-12-08T10:00:00Z",
        statut=None,
        marque_validation=False,
        motif_rejet=None,
        origine="origine_inconnue",
        action="limiter_debit",
        cible={"source": "h3"},
        niveau="restrictif",
        duree="courte",
        justification="Test origine invalide."
    )
except ValueError as e:
    print("TEST ORIGINE INVALIDE RÉUSSI :", e)
else:
    print("ERREUR : une origine non autorisée a été acceptée.")
    # Test : cible avec un type invalide
try:
    Decision(
        id_decision="DEC-004",
        id_alerte="ALT-004",
        id_proposition=None,
        id_incident=None,
        horodatage="2026-12-08T10:00:00Z",
        statut=None,
        marque_validation=False,
        motif_rejet=None,
        origine="reflexe",
        action="limiter_debit",
        cible="h3",
        niveau="restrictif",
        duree="courte",
        justification="Test cible invalide."
    )
except TypeError as e:
    print("TEST CIBLE INVALIDE RÉUSSI :", e)
else:
    print("ERREUR : une cible non dictionnaire a été acceptée.")
    # Test : marque_validation avec un type invalide
try:
    Decision(
        id_decision="DEC-005",
        id_alerte="ALT-005",
        id_proposition=None,
        id_incident=None,
        horodatage="2026-12-08T10:00:00Z",
        statut=None,
        marque_validation="false",
        motif_rejet=None,
        origine="reflexe",
        action="limiter_debit",
        cible={ "source": "h3",
                "hote_cible": "h1",
                "service_cible": "http"},
        niveau="restrictif",
        duree="courte",
        justification="Test validation invalide."
    )
except TypeError as e:
    print("TEST VALIDATION INVALIDE RÉUSSI :", e)
else:
    print("ERREUR : une marque_validation non booléenne a été acceptée.")
    # Test : niveau invalide
try:
    Decision(
        id_decision="DEC-006",
        id_alerte="ALT-006",
        id_proposition=None,
        id_incident=None,
        horodatage="2026-12-08T10:00:00Z",
        statut=None,
        marque_validation=False,
        motif_rejet=None,
        origine="reflexe",
        action="limiter_debit",
        cible={"source": "h3"},
        niveau="tres_strict",
        duree="courte",
        justification="Test niveau invalide."
    )
except ValueError as e:
    print("TEST NIVEAU INVALIDE RÉUSSI :", e)
else:
    print("ERREUR : un niveau non autorisé a été accepté.")
    # Test : durée invalide
try:
    Decision(
        id_decision="DEC-007",
        id_alerte="ALT-007",
        id_proposition=None,
        id_incident=None,
        horodatage="2026-12-08T10:00:00Z",
        statut=None,
        marque_validation=False,
        motif_rejet=None,
        origine="reflexe",
        action="limiter_debit",
        cible={"source": "h3","hote_cible": "h1","service_cible": "http"},
        niveau="restrictif",
        duree="longue",
        justification="Test durée invalide."
    )
except ValueError as e:
    print("TEST DURÉE INVALIDE RÉUSSI :", e)
else:
    print("ERREUR : une durée non autorisée a été acceptée.")
    # Test : justification manquante
try:
    Decision(
        id_decision="DEC-008",
        id_alerte="ALT-008",
        id_proposition=None,
        id_incident=None,
        horodatage="2026-12-08T10:00:00Z",
        statut=None,
        marque_validation=False,
        motif_rejet=None,
        origine="reflexe",
        action="limiter_debit",
        cible={"source": "h3", "hote_cible": "h1","service_cible": "http"},
        niveau="restrictif",
        duree="courte",
        justification=""
    )
except ValueError as e:
    print("TEST JUSTIFICATION MANQUANTE RÉUSSI :", e)
else:
    print("ERREUR : une justification vide a été acceptée.")
    # Test : horodatage manquant
try:
    Decision(
        id_decision="DEC-009",
        id_alerte="ALT-009",
        id_proposition=None,
        id_incident=None,
        horodatage="",
        statut=None,
        marque_validation=False,
        motif_rejet=None,
        origine="reflexe",
        action="limiter_debit",
        cible={"source": "h3"},
        niveau="restrictif",
        duree="courte",
        justification="Test horodatage manquant."
    )
except ValueError as e:
    print("TEST HORODATAGE MANQUANT RÉUSSI :", e)
else:
    print("ERREUR : un horodatage vide a été accepté.")
    # Test : identifiant de décision manquant
try:
    Decision(
        id_decision="",
        id_alerte="ALT-010",
        id_proposition=None,
        id_incident=None,
        horodatage="2026-12-08T10:00:00Z",
        statut=None,
        marque_validation=False,
        motif_rejet=None,
        origine="reflexe",
        action="limiter_debit",
        cible={"source": "h3"},
        niveau="restrictif",
        duree="courte",
        justification="Test identifiant manquant."
    )
except ValueError as e:
    print("TEST ID DÉCISION MANQUANT RÉUSSI :", e)
else:
    print("ERREUR : un identifiant vide a été accepté.")
    # Test : cible vide
# Test : cible vide
try:
    Decision(
        id_decision="DEC-011",
        id_alerte="ALT-011",
        id_proposition=None,
        id_incident=None,
        horodatage="2026-12-08T10:00:00Z",
        statut=None,
        marque_validation=False,
        motif_rejet=None,
        origine="reflexe",
        action="limiter_debit",
        cible={},
        niveau="restrictif",
        duree="courte",
        justification="Test cible vide."
    )
except ValueError as e:
    print("TEST CIBLE VIDE RÉUSSI :", e)
else:
    print("ERREUR : une cible vide a été acceptée.")