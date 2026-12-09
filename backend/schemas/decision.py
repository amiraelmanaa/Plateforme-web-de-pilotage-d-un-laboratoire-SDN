from dataclasses import dataclass
from typing import Optional


ACTIONS_AUTORISEES = {
    "limiter_debit",
    "acl_temporaire",
    "quarantaine_temporisee",
    "ne_rien_faire",
    "validation_humaine",
}

ORIGINES_AUTORISEES = {
    "reflexe",
    "repli_statique",
    "agent_hybride",
    "analyste",
    "llm_seul",
    "oracle",
}


@dataclass
class Decision:
    id_decision: str
    id_alerte: Optional[str]
    id_proposition: Optional[str]
    id_incident: Optional[str]
    horodatage: str
    statut: Optional[str]
    marque_validation: bool
    motif_rejet: Optional[str]
    origine: str
    action: str
    cible: dict
    niveau: str
    duree: str
    justification: str

    def __post_init__(self):
        # Vérification des champs obligatoires
        champs_obligatoires = [
            "id_decision",
            "horodatage",
            "origine",
            "action",
            "cible",
            "niveau",
            "duree",
            "justification",
        ]

        for champ in champs_obligatoires:
            valeur = getattr(self, champ)
            if valeur is None or valeur == "":
                raise ValueError(f"Champ obligatoire manquant : {champ}")

        # Vérification de l'origine
        if self.origine not in ORIGINES_AUTORISEES:
            raise ValueError(f"Origine non autorisée : {self.origine}")

        # Vérification de l'action
        if self.action not in ACTIONS_AUTORISEES:
            raise ValueError(f"Action non autorisée : {self.action}")

        # Vérification de la cible
        if not isinstance(self.cible, dict):
            raise TypeError("La cible doit être un dictionnaire.")
        champs_cible_requis = {"source", "hote_cible", "service_cible"}
        champs_manquants = champs_cible_requis - self.cible.keys()

        if champs_manquants:
           raise ValueError( f"Champs manquants dans cible : {', '.join(sorted(champs_manquants))}")

        # Vérification de la validation
        if not isinstance(self.marque_validation, bool):
            raise TypeError("marque_validation doit être un booléen.")
        if self.niveau not in {"modere", "restrictif", "strict"}:
            raise ValueError(f"Niveau non autorisé : {self.niveau}")
        if self.duree not in {"courte", "moyenne"}:
            raise ValueError(f"Durée non autorisée : {self.duree}")