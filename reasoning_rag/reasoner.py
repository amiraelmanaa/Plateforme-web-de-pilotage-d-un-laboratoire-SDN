"""Lot 6 - Raisonnement LLM + RAG MITRE. raisonner(incident) ne leve JAMAIS d'exception :
il renvoie soit une Action proposee, soit un Signal d'erreur (dicts JSON)."""
import itertools
import json
import os
import re
import time
from datetime import datetime, timezone

from . import kb, llm, prompt

T_MAX = 15.0
K = 3
_compteur = itertools.count(1)
LOG = os.environ.get("REASONING_LOG", "logs/reasoning_audit.jsonl")
NIVEAUX = {"modere", "restrictif", "strict"}
DUREES = {"courte", "moyenne"}
RE_TECH = re.compile(r"^(T\d{4}(\.\d{3})?|inconnue)$")


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _journaliser(entree):
    try:
        d = os.path.dirname(LOG)
        if d:
            os.makedirs(d, exist_ok=True)
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps(entree, ensure_ascii=False) + "\n")
    except Exception:
        pass


def _erreur(id_prop, id_inc, motif, detail, tentatives):
    s = {"id_proposition": id_prop, "id_incident": id_inc, "horodatage": _now(),
         "type": "signal_erreur", "motif": motif, "detail": detail, "tentatives": tentatives}
    _journaliser({"evenement": "signal_erreur", **s, "version_prompt": prompt.VERSION_PROMPT})
    return s


def _couple_principal(incident):
    src = cib = None
    for h in incident.get("hotes_concernes", []) or []:
        if isinstance(h, dict):
            if h.get("role") == "source" and src is None:
                src = h.get("adresse")
            if h.get("role") == "cible" and cib is None:
                cib = h.get("adresse")
    if src is None and incident.get("source_ips"):
        src = incident["source_ips"][0]
    if cib is None and incident.get("destination_ips"):
        cib = incident["destination_ips"][0]
    return src, cib


def _hotes(incident):
    h = {x.get("adresse") for x in incident.get("hotes_concernes", []) or [] if isinstance(x, dict)}
    h |= set(incident.get("source_ips", []) or []) | set(incident.get("destination_ips", []) or [])
    return {x for x in h if x}


def _valider(s, incident, passages, rag_actif):
    """Retourne (ok, motif_si_erreur_immediate). motif None + ok False = sortie invalide (relance)."""
    if not isinstance(s, dict):
        return False, None
    for c in ("classe_incident", "technique_mitre", "action", "justification"):
        if not isinstance(s.get(c), str) or not s[c].strip():
            return False, None
    if not isinstance(s.get("cible"), dict) or not isinstance(s.get("parametres"), dict):
        s["cible"] = s.get("cible") if isinstance(s.get("cible"), dict) else {}
        s["parametres"] = s.get("parametres") if isinstance(s.get("parametres"), dict) else {}
    if s["action"] not in prompt.CATALOGUE:
        return False, "action_hors_catalogue"
    if not RE_TECH.match(s["technique_mitre"]):
        return False, None
    if rag_actif and s["technique_mitre"] != "inconnue" and s["technique_mitre"] not in kb.ids_techniques(passages):
        return False, None
    p = s["parametres"]
    if s["action"] in ("limiter_debit", "acl_temporaire", "quarantaine_temporisee"):
        if p.get("niveau") not in NIVEAUX or p.get("duree") not in DUREES:
            return False, None
    return True, None


def _assembler(id_prop, incident, s):
    src, cib = _couple_principal(incident)
    serv = incident.get("service_cible", "")
    action = s["action"]
    if action in ("ne_rien_faire", "validation_humaine"):
        cible = {"source": src, "hote_cible": cib, "service_cible": serv}
        param = {"niveau": "modere", "duree": "courte"}
    else:
        c = s.get("cible", {})
        cible = {"source": c.get("source") or src, "hote_cible": c.get("hote_cible") or cib,
                 "service_cible": c.get("service_cible") or serv}
        param = {"niveau": s["parametres"]["niveau"], "duree": s["parametres"]["duree"]}
        known = _hotes(incident)
        if cible["source"] not in known or cible["hote_cible"] not in known:
            return None
        if action == "quarantaine_temporisee":
            cible["hote_cible"] = cib
    return {"id_proposition": id_prop, "id_incident": incident.get("incident_id"), "horodatage": _now(),
            "classe_incident": s["classe_incident"][:100], "technique_mitre": s["technique_mitre"],
            "action": action, "cible": cible, "parametres": param,
            "justification": s["justification"][:500], "justification_fiable": False}


def raisonner(incident, backend=None, rag_actif=True, t_max=T_MAX):
    """incident : dict conforme au schema du Lot 4. Retourne Action proposee OU Signal d'erreur."""
    id_prop = "PROP-%04d" % next(_compteur)
    id_inc = "INC-INCONNU"
    try:
        backend = backend or os.environ.get("LLM_BACKEND", "stub")
        if not isinstance(incident, dict):
            return _erreur(id_prop, id_inc, "sortie_invalide", "incident recu non conforme", 0)
        id_inc = str(incident.get("incident_id", id_inc))
        if not incident.get("events") or not _hotes(incident):
            return _erreur(id_prop, id_inc, "sortie_invalide", "incident incomplet : evenements ou hotes absents", 0)
        debut = time.monotonic()
        passages = kb.rechercher(prompt.requete_fiable(incident), K) if rag_actif else []
        partiel = incident.get("anomaly_aggregation_status") in ("partial", "unavailable")
        texte = prompt.construire(incident, passages, prompt.contenu_libre(incident), partiel)
        tentatives = 0
        for _ in range(2):
            reste = t_max - (time.monotonic() - debut)
            if reste <= 0:
                return _erreur(id_prop, id_inc, "delai_depasse", "aucune reponse du modele dans le delai imparti", tentatives)
            tentatives += 1
            try:
                brut = llm.generer(texte, prompt.SCHEMA_SORTIE, backend, reste)
            except llm.LLMDelai:
                return _erreur(id_prop, id_inc, "delai_depasse", "aucune reponse du modele dans le delai imparti", tentatives)
            except llm.LLMIndisponible:
                return _erreur(id_prop, id_inc, "modele_indisponible", "modele de langage indisponible", tentatives)
            try:
                s = json.loads(brut)
            except Exception:
                continue
            ok, motif = _valider(s, incident, passages, rag_actif)
            if motif:
                return _erreur(id_prop, id_inc, motif, "action proposee hors du catalogue ferme", tentatives)
            if not ok:
                continue
            res = _assembler(id_prop, incident, s)
            if res is None:
                return _erreur(id_prop, id_inc, "action_hors_catalogue", "cible absente de l'incident", tentatives)
            _journaliser({"evenement": "proposition", "id_proposition": id_prop, "id_incident": id_inc,
                          "version_prompt": prompt.VERSION_PROMPT, "passages_mitre": [p["id"] for p in passages],
                          "duree_inference_s": round(time.monotonic() - debut, 3), "action": res["action"]})
            return res
        return _erreur(id_prop, id_inc, "sortie_invalide", "sortie du modele invalide apres relance", tentatives)
    except Exception:
        return _erreur(id_prop, id_inc, "sortie_invalide", "erreur interne du module de raisonnement", 0)
