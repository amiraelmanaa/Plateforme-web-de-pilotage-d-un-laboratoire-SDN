"""Lot 8 - Execution des decisions validees et comptes rendus (Belkis).

L'executeur est le seul point d'entree vers le reseau. Il refuse techniquement
toute decision qui ne porte pas : statut == "validee", marque_validation is True
et une signature HMAC du garde-fou valide pour les champs de l'action. Il traduit
ensuite la decision en requete vers l'application OS-Ken (controller/response_executor.py)
et produit un compte rendu standardise :
    accepte | applique | echec | expire | annule | refuse
Les comptes rendus sont ecrits dans logs/execution_reports.jsonl (consommes par le
Lot 4 pour mettre a jour l'incident et par le Lot 9 pour les metriques)."""
import json
import os
import threading
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone

from guardrail import catalogue as cat
from guardrail import signature

LOG = os.environ.get("EXECUTION_LOG", "logs/execution_reports.jsonl")
API = os.environ.get("EXEC_API_URL", "http://127.0.0.1:8081/agent")
STATUTS_FINAUX = ("echec", "expire", "annule", "refuse")


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class ErreurControleur(Exception):
    pass


class ClientControleur:
    """Client HTTP de l'application OS-Ken."""

    def __init__(self, base=API, delai=5.0):
        self.base, self.delai = base.rstrip("/"), delai

    def _req(self, methode, chemin, corps=None):
        data = json.dumps(corps).encode() if corps is not None else None
        req = urllib.request.Request(self.base + chemin, data=data, method=methode,
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.delai) as r:
                return r.status, json.loads(r.read().decode() or "{}")
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read().decode() or "{}")
            except Exception:
                return e.code, {"erreur": str(e)}
        except Exception as e:  # controleur injoignable
            raise ErreurControleur(str(e))

    def appliquer(self, ordre):
        return self._req("POST", "/actions", ordre)

    def etat(self, id_action):
        return self._req("GET", "/actions/" + id_action)

    def annuler(self, id_action):
        return self._req("DELETE", "/actions/" + id_action)

    def sante(self):
        return self._req("GET", "/health")


class ClientSimule:
    """Controleur simule (tests unitaires et campagne hors ligne du Lot 9) :
    meme contrat que ClientControleur, expiration calculee avec une horloge."""

    def __init__(self, horloge=time.time, switches=(1, 2, 3), echec_actions=()):
        self.horloge, self.switches, self.echec_actions = horloge, set(switches), set(echec_actions)
        self.actions = {}

    def _maj(self, a):
        if a["statut"] == "applique" and self.horloge() >= a["_t0"] + a["duree_s"]:
            a["statut"], a["fin"] = "expire", _now()
        return a

    def appliquer(self, o):
        if o["action"] in self.echec_actions:
            return 500, {**o, "statut": "echec", "erreur": "echec simule"}
        if int(o["dpid"]) not in self.switches:
            return 503, {**o, "statut": "echec", "erreur": "switch non connecte"}
        a = {**o, "statut": "applique", "_t0": self.horloge(), "fin": None}
        self.actions[o["id_action"]] = a
        return 201, {k: v for k, v in a.items() if not k.startswith("_")}

    def etat(self, ida):
        a = self.actions.get(ida)
        return (200, {k: v for k, v in self._maj(a).items() if not k.startswith("_")}) if a else (404, {})

    def annuler(self, ida):
        a = self.actions.get(ida)
        if not a or self._maj(a)["statut"] != "applique":
            return 409, a or {}
        a["statut"], a["fin"] = "annule", _now()
        return 200, {k: v for k, v in a.items() if not k.startswith("_")}

    def sante(self):
        return 200, {"statut": "ok", "switches": sorted(self.switches)}


class Executeur:
    def __init__(self, client=None, garde_fou=None, journal=None):
        self.client = client or ClientControleur()
        self.garde_fou = garde_fou            # recoit les comptes rendus (liberation de l'etat S5/budget)
        self.journal = journal or LOG
        self.en_cours = {}                    # id_action -> compte rendu courant
        self.decisions_executees = set()      # protection contre le rejeu
        self._lock = threading.Lock()

    # ----------------------------------------------------------- journal
    def _cr(self, d, statut, detail="", ida=None, extra=None):
        cr = {"id_action": ida, "id_decision": d.get("id_decision") if isinstance(d, dict) else None,
              "id_incident": d.get("id_incident") if isinstance(d, dict) else None,
              "action": d.get("action") if isinstance(d, dict) else None,
              "cible": d.get("cible") if isinstance(d, dict) else None,
              "origine": d.get("origine") if isinstance(d, dict) else None,
              "statut": statut, "horodatage": _now(), "detail": detail}
        cr.update(extra or {})
        try:
            dname = os.path.dirname(self.journal)
            if dname:
                os.makedirs(dname, exist_ok=True)
            with open(self.journal, "a", encoding="utf-8") as f:
                f.write(json.dumps(cr, ensure_ascii=False) + "\n")
        except Exception:
            pass
        if self.garde_fou is not None and statut in STATUTS_FINAUX:
            self.garde_fou.notifier_compte_rendu(cr)
        return cr

    # ----------------------------------------------------------- controle d'entree
    def _refus(self, d):
        if not isinstance(d, dict):
            return "format_invalide"
        if d.get("statut") != "validee":
            return "statut_non_valide:%s" % d.get("statut")
        if d.get("marque_validation") is not True:
            return "marque_validation_absente"
        if not signature.verifier(d):
            return "signature_invalide"
        if d.get("action") not in cat.actions():
            return "action_hors_catalogue"
        if d.get("id_decision") in self.decisions_executees:
            return "decision_deja_executee"
        if not isinstance(d.get("cible"), dict):
            return "cible_invalide"
        return None

    # ----------------------------------------------------------- API
    def executer(self, d):
        """Retourne le compte rendu. Ne leve jamais d'exception."""
        motif = self._refus(d)
        if motif:
            return self._cr(d, "refuse", motif)
        with self._lock:
            self.decisions_executees.add(d["id_decision"])
        if d["action"] not in cat.actions_reseau():
            return self._cr(d, "accepte", "aucune regle reseau a installer (%s)" % d["action"])
        src, dst = d["cible"].get("source"), d["cible"].get("hote_cible")
        dpid = cat.dpid_de(src)
        if dpid is None:
            return self._cr(d, "echec", "switch d'acces introuvable pour %s" % src)
        ordre = {"id_action": "ACT-" + uuid.uuid4().hex[:12], "id_decision": d["id_decision"],
                 "action": d["action"], "dpid": dpid, "source": src,
                 "destination": dst if d["action"] == "acl_temporaire" else None,
                 "debit_kbps": cat.niveaux()[d["niveau"]]["debit_kbps"] if d["action"] == "limiter_debit" else None,
                 "duree_s": cat.duree_s(d["duree"])}
        self._cr(d, "accepte", "ordre transmis au controleur", ordre["id_action"], {"ordre": ordre})
        t0 = time.perf_counter()
        try:
            code, rep = self.client.appliquer(ordre)
        except ErreurControleur as e:
            return self._cr(d, "echec", "controleur injoignable : %s" % e, ordre["id_action"])
        lat = round((time.perf_counter() - t0) * 1000, 2)
        statut = rep.get("statut", "echec") if code < 400 else "echec"
        cr = self._cr(d, statut, rep.get("erreur", "regles installees sur dpid %s" % dpid), ordre["id_action"],
                      {"latence_application_ms": lat, "duree_s": ordre["duree_s"], "dpid": dpid,
                       "cookie": rep.get("cookie")})
        if statut == "applique":
            self.en_cours[ordre["id_action"]] = {"decision": d, "cr": cr}
        return cr

    def suivre(self):
        """Interroge le controleur pour chaque action en cours ; retourne les nouveaux comptes rendus
        (expire / annule / echec). A appeler periodiquement."""
        nouveaux = []
        for ida, e in list(self.en_cours.items()):
            try:
                code, rep = self.client.etat(ida)
            except ErreurControleur:
                continue
            if code == 200 and rep.get("statut") in STATUTS_FINAUX:
                nouveaux.append(self._cr(e["decision"], rep["statut"], rep.get("erreur", ""), ida,
                                         {"paquets_bloques_ou_limites": rep.get("paquets")}))
                del self.en_cours[ida]
        return nouveaux

    def annuler(self, id_action, motif="annulation_analyste"):
        e = self.en_cours.get(id_action)
        if e is None:
            return None
        try:
            code, rep = self.client.annuler(id_action)
        except ErreurControleur as ex:
            return self._cr(e["decision"], "echec", "annulation impossible : %s" % ex, id_action)
        if code == 200:
            del self.en_cours[id_action]
            return self._cr(e["decision"], "annule", motif, id_action)
        return self._cr(e["decision"], rep.get("statut", "echec"), "annulation refusee", id_action)


def lire_comptes_rendus(id_incident=None, chemin=None):
    chemin = chemin or LOG
    if not os.path.exists(chemin):
        return []
    out = []
    with open(chemin, encoding="utf-8") as f:
        for l in f:
            try:
                cr = json.loads(l)
            except json.JSONDecodeError:
                continue
            if id_incident is None or cr.get("id_incident") == id_incident:
                out.append(cr)
    return out
