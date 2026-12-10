"""Marque de validation : signature HMAC-SHA256 des champs qui determinent l'action.

Le garde-fou signe chaque decision validee ; le module d'execution recalcule la
signature et refuse toute decision non signee ou modifiee apres validation.
Le secret partage est lu dans GUARDRAIL_SECRET (a definir dans la VM)."""
import hashlib
import hmac
import json
import os
import warnings

CHAMPS_SIGNES = ("id_decision", "id_incident", "statut", "marque_validation", "action", "cible", "niveau", "duree")
_SECRET_DEV = "secret-de-developpement-a-changer"


def _secret():
    s = os.environ.get("GUARDRAIL_SECRET")
    if not s:
        warnings.warn("GUARDRAIL_SECRET non defini : secret de developpement utilise", stacklevel=3)
        s = _SECRET_DEV
    return s.encode()


def _canonique(decision):
    return json.dumps({k: decision.get(k) for k in CHAMPS_SIGNES}, sort_keys=True, ensure_ascii=False).encode()


def signer(decision):
    return hmac.new(_secret(), _canonique(decision), hashlib.sha256).hexdigest()


def verifier(decision):
    sig = decision.get("signature_validation")
    if not isinstance(sig, str):
        return False
    return hmac.compare_digest(sig, signer(decision))
