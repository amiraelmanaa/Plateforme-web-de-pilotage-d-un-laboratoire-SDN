from collections import deque
from dataclasses import dataclass
from time import monotonic
from typing import Optional


# Seuils définis dans le rapport
SEUIL_FORCE_BRUTE = 20
SEUIL_ANOMALIE = 0.8
BUDGET_REFLEXE_PAR_MINUTE = 10

DUREE_COURTE = "courte"

GRAVITES = {
    "faible": 1,
    "moyenne": 2,
    "haute": 3,
    "critique": 4,
}

TYPES_INONDATION = {
    "inondation_syn",
    "inondation_udp",
}


@dataclass(frozen=True)
class ReflexCandidate:
    """
    Résultat interne du moteur réflexe.

    Ce candidat sera converti en objet Decision
    par le module decision_builder.py.
    """
    id_alerte: str
    regle: str
    origine: str
    action: str
    cible: dict
    niveau: str
    duree: str
    justification: str


class ReflexEngine:
    """
    Moteur de décision réflexe indépendant du LLM.

    Il applique RX-1, RX-2 et RX-3 dans cet ordre.
    Il ne modifie jamais directement le réseau.
    """

    def __init__(
        self,
        hotes_critiques=None,
        enable_rx3=True,
        clock=monotonic
    ):
        self.hotes_critiques = set(hotes_critiques or [])
        self.enable_rx3 = enable_rx3
        self.clock = clock

        # Décisions émises durant les 60 dernières secondes
        self.decisions_recentes = deque()

        # Flux ayant déjà une action réflexe active
        self.flux_actifs = set()

    def _valider_alerte(self, alerte):
        """
        Vérifie uniquement les champs structurés nécessaires.
        Les éventuels champs de texte libre sont ignorés.
        """

        champs_obligatoires = [
            "id_alerte",
            "source",
            "hote_cible",
            "service_cible",
            "type_alerte",
            "gravite",
            "score_anomalie",
            "compteur_repetitions",
        ]

        if not isinstance(alerte, dict):
            return False

        for champ in champs_obligatoires:
            if champ not in alerte:
                return False

        champs_texte = [
            "id_alerte",
            "source",
            "hote_cible",
            "service_cible",
            "type_alerte",
            "gravite",
        ]

        for champ in champs_texte:
            if not isinstance(alerte[champ], str) or not alerte[champ].strip():
                return False

        if alerte["gravite"] not in GRAVITES:
            return False

        score = alerte["score_anomalie"]
        if isinstance(score, bool) or not isinstance(score, (int, float)):
            return False

        if not 0 <= score <= 1:
            return False

        repetitions = alerte["compteur_repetitions"]
        if isinstance(repetitions, bool) or not isinstance(repetitions, int):
            return False

        if repetitions < 0:
            return False

        return True

    def _nettoyer_budget(self):
        """Supprime les décisions datant de plus de 60 secondes."""

        maintenant = self.clock()

        while (
            self.decisions_recentes
            and maintenant - self.decisions_recentes[0] >= 60
        ):
            self.decisions_recentes.popleft()

    def _budget_disponible(self):
        self._nettoyer_budget()

        return len(self.decisions_recentes) < BUDGET_REFLEXE_PAR_MINUTE

    def _identifier_flux(self, alerte):
        """Identifie un flux par source, cible et service."""

        return (
            alerte["source"],
            alerte["hote_cible"],
            alerte["service_cible"],
        )

    def _determiner_niveau(self, alerte, niveau):
        """
        B2 : une source appartenant à un hôte critique
        ne peut pas recevoir une limitation restrictive.
        """

        if alerte["source"] in self.hotes_critiques:
            return "modere"

        return niveau

    def _creer_candidat(self, alerte, regle, niveau, justification):
        """Construit le résultat interne du moteur."""

        niveau_final = self._determiner_niveau(alerte, niveau)

        return ReflexCandidate(
            id_alerte=alerte["id_alerte"],
            regle=regle,
            origine="reflexe",
            action="limiter_debit",
            cible={
                "source": alerte["source"],
                "hote_cible": alerte["hote_cible"],
                "service_cible": alerte["service_cible"],
            },
            niveau=niveau_final,
            duree=DUREE_COURTE,
            justification=justification,
        )

    def evaluate(self, alerte) -> Optional[ReflexCandidate]:
        """
        Évalue une alerte et retourne le premier candidat
        correspondant à une règle réflexe.

        Retourne None si aucune décision n'est applicable.
        """

        # 1. Validation des champs structurés
        if not self._valider_alerte(alerte):
            return None

        # 2. Identification du flux
        flux = self._identifier_flux(alerte)

        # 3. B4 : une seule action réflexe active par flux
        if flux in self.flux_actifs:
            return None

        # 4. RX-1 : inondation SYN/UDP
        if (
            alerte["type_alerte"] in TYPES_INONDATION
            and GRAVITES[alerte["gravite"]] >= GRAVITES["haute"]
        ):
            candidat = self._creer_candidat(
                alerte,
                "RX-1",
                "restrictif",
                "Inondation SYN/UDP de gravité haute ou critique."
            )

        # 5. RX-2 : force brute SSH
        elif (
            alerte["type_alerte"] == "force_brute_ssh"
            and alerte["compteur_repetitions"] >= SEUIL_FORCE_BRUTE
        ):
            candidat = self._creer_candidat(
                alerte,
                "RX-2",
                "restrictif",
                "Seuil de répétitions de force brute SSH atteint."
            )

        # 6. RX-3 : anomalie forte
        elif self.enable_rx3 and (
            alerte["gravite"] == "critique"
            or (
                GRAVITES[alerte["gravite"]] >= GRAVITES["moyenne"]
                and alerte["score_anomalie"] >= SEUIL_ANOMALIE
            )
        ):
            candidat = self._creer_candidat(
                alerte,
                "RX-3",
                "modere",
                "Anomalie forte détectée."
            )

        else:
            return None

        # 7. B5 : limitation du nombre de décisions par minute
        if not self._budget_disponible():
            return None

        # 8. Enregistrement de la décision et du flux actif
        self.decisions_recentes.append(self.clock())
        self.flux_actifs.add(flux)

        return candidat

    def liberer_flux(self, source, hote_cible, service_cible):
        """
        Libère un flux lorsque l'action réflexe est terminée,
        annulée ou expirée.
        """

        flux = (source, hote_cible, service_cible)
        self.flux_actifs.discard(flux)
