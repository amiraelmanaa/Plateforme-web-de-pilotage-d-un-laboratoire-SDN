
from dataclasses import dataclass
from typing import Optional


GRAVITES = {
    "faible": 1,
    "moyenne": 2,
    "haute": 3,
    "critique": 4,
}

TABLE_REFERENCE = {
    "faible": {
        "action": "ne_rien_faire",
        "niveau": "modere",
        "duree": "courte",
    },
    "moyenne": {
        "action": "limiter_debit",
        "niveau": "modere",
        "duree": "courte",
    },
    "haute": {
        "action": "acl_temporaire",
        "niveau": "strict",
        "duree": "courte",
    },
    "critique": {
        "action": "quarantaine_temporisee",
        "niveau": "strict",
        "duree": "moyenne",
    },
}

TYPES_INONDATION = {
    "inondation_syn",
    "inondation_udp",
}

MOTIFS_ECHEC = {
    "simulation_impossible",
    "annulation_effet",
    "echec_execution",
}


@dataclass(frozen=True)
class ClassicalCandidate:
    action: str
    cible: dict
    niveau: str
    duree: str
    origine: str
    justification: str


class ClassicalReference:
    """
    Référence classique et mécanisme de repli statique.
    Produit des candidats sans modifier directement le réseau.
    """

    def __init__(self, hotes_critiques=None):
        self.hotes_critiques = set(hotes_critiques or [])
    def extraire_contexte_incident(self, incident):
       if not isinstance(incident, dict):
           raise ValueError("Incident invalide.")

       gravite = incident.get("severite")
       service_cible = incident.get("service_cible")
       hotes = incident.get("hotes_concernes", [])

       if gravite not in TABLE_REFERENCE:
           return None

       if not isinstance(hotes, list) or not hotes:
           return None

       source = None
       hote_cible = None

       for hote in hotes:
           if not isinstance(hote, dict):
                return None

           adresse = hote.get("adresse")
           role = hote.get("role")

           if not isinstance(adresse, str) or not adresse.strip():
               return None

           if role == "source":
                source = adresse
           elif role == "cible":
            hote_cible = adresse

       if not source or not hote_cible:
         return None

       if not isinstance(service_cible, str) or not service_cible.strip():
            return None

       return {
             "gravite": gravite,
              "source": source,
              "hote_cible": hote_cible,
              "service_cible": service_cible,
              "types_alertes": incident.get("types_alertes", []),
              "id_incident": incident.get("incident_id"),}
    def evaluate(
        self,
        gravite,
        source,
        types_alertes=None,
        hote_cible=None,
        service_cible=None,
        motif_rejet=None,
        active_action=None,
    ):

        # Validation des entrées
        if gravite not in TABLE_REFERENCE:
            raise ValueError("Gravité inconnue.")

        if not isinstance(source, str) or not source.strip():
            raise ValueError("Source invalide.")

        if hote_cible is not None and not isinstance(hote_cible, str):
            raise ValueError("Hôte cible invalide.")

        if service_cible is not None and not isinstance(service_cible, str):
            raise ValueError("Service cible invalide.")

        types_alertes = types_alertes or []

        if not isinstance(types_alertes, (list, tuple, set)):
            raise ValueError("types_alertes doit être une liste.")

        if not all(isinstance(t, str) for t in types_alertes):
            raise ValueError("Type d'alerte invalide.")

        # Décision initiale selon la gravité
        decision = TABLE_REFERENCE[gravite].copy()

        action = decision["action"]
        niveau = decision["niveau"]
        duree = decision["duree"]

        justification = (
            f"Décision classique basée sur la gravité : {gravite}."
        )

        # S1 : protection des sources critiques
        if source in self.hotes_critiques:

            if gravite == "critique":
                action = "validation_humaine"
                niveau = "strict"
                duree = "moyenne"

                justification = (
                    "Source critique avec gravité critique : "
                    "validation humaine obligatoire."
                )

            elif gravite in ("moyenne", "haute"):
                action = "limiter_debit"
                niveau = "modere"
                duree = "courte"

                justification = (
                    "Source critique : limitation modérée du débit "
                    "pour éviter une action plus restrictive."
                )

        # S2 : protection contre l'usurpation de source
        if set(types_alertes) & TYPES_INONDATION:
            action = "limiter_debit"
            niveau = "restrictif"
            duree = "courte"

            justification = (
                "Inondation détectée : limitation du flux vers "
                "le service cible, sans ACL ni quarantaine."
            )

        # S3 : repli après certains échecs
        if motif_rejet in MOTIFS_ECHEC:
            if action != "ne_rien_faire":
                action = "limiter_debit"
                niveau = "modere"
                duree = "courte"

                justification = (
                    f"Repli sécurisé après le motif {motif_rejet} : "
                    "limitation modérée du débit."
                )

        # Construction d'une cible complète
        cible = {
            "source": source,
            "hote_cible": hote_cible,
            "service_cible": service_cible,
        }

        # S5 : ne pas répéter une action identique ou moins restrictive
        if active_action is not None:

            if not isinstance(active_action, dict):
                raise ValueError("active_action doit être un dictionnaire.")

            if self._est_plus_restrictive_ou_identique(
                action,
                niveau,
                active_action
            ):
                return None

        return ClassicalCandidate(
            action=action,
            cible=cible,
            niveau=niveau,
            duree=duree,
            origine="repli_statique",
            justification=justification,
        )

    @staticmethod
    def _est_plus_restrictive_ou_identique(
        nouvelle_action,
        nouveau_niveau,
        active_action
    ):

        ordre_actions = {
            "ne_rien_faire": 0,
            "limiter_debit": 1,
            "acl_temporaire": 2,
            "quarantaine_temporisee": 3,
            "validation_humaine": 4,
        }

        ordre_niveaux = {
            "modere": 1,
            "restrictif": 2,
            "strict": 3,
        }

        ancienne_action = active_action.get("action")
        ancien_niveau = active_action.get("niveau")

        if ancienne_action not in ordre_actions:
            raise ValueError("Action active inconnue.")

        if nouvelle_action not in ordre_actions:
            raise ValueError("Nouvelle action inconnue.")

        if ancien_niveau not in ordre_niveaux:
            raise ValueError("Niveau actif inconnu.")

        if nouveau_niveau not in ordre_niveaux:
            raise ValueError("Niveau de restriction inconnu.")

        ancienne_restriction = (
            ordre_actions[ancienne_action],
            ordre_niveaux[ancien_niveau]
            if ancienne_action == "limiter_debit"
            else 0,
        )

        nouvelle_restriction = (
            ordre_actions[nouvelle_action],
            ordre_niveaux[nouveau_niveau]
            if nouvelle_action == "limiter_debit"
            else 0,
        )

        return nouvelle_restriction <= ancienne_restriction
