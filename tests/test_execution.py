"""Tests du Lot 8 : executeur (refus techniques, comptes rendus, expiration, annulation)
et application OS-Ken (regles OpenFlow produites, serialisation, expiration, API HTTP).
Lancer : python3 -m pytest -q tests/test_execution.py"""
import copy
import io
import json
import os
import sys

import pytest

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, RACINE)
sys.path.insert(0, os.path.join(RACINE, "controller"))
os.environ.setdefault("EXEC_API_PORT", "0")

from guardrail import GardeFou, human_queue, validator, signature  # noqa: E402
from execution import Executeur, ClientSimule, lire_comptes_rendus  # noqa: E402

INC = json.load(open(os.path.join(RACINE, "data_examples", "incident_exemple.json"), encoding="utf-8"))


@pytest.fixture(autouse=True)
def isoler(tmp_path, monkeypatch):
    monkeypatch.setattr(human_queue, "FILE_PATH", str(tmp_path / "q.jsonl"))
    monkeypatch.setattr(validator, "LOG", str(tmp_path / "a.jsonl"))
    monkeypatch.setenv("GUARDRAIL_SECRET", "secret-test")


def prop(action="acl_temporaire", niveau="strict", duree="courte"):
    return {"id_proposition": "P1", "id_incident": INC["incident_id"], "action": action,
            "cible": {"source": "10.0.1.15", "hote_cible": "10.0.2.10", "service_cible": "ssh"},
            "parametres": {"niveau": niveau, "duree": duree}, "justification": "t", "technique_mitre": "T1110"}


@pytest.fixture
def env(tmp_path):
    t = [1000.0]
    g = GardeFou(horloge=lambda: t[0])
    ex = Executeur(ClientSimule(horloge=lambda: t[0]), garde_fou=g, journal=str(tmp_path / "cr.jsonl"))
    return t, g, ex


def valide(g, **kw):
    r = g.evaluer(prop(**kw), copy.deepcopy(INC))
    assert r["a_executer"]
    return r["decision_finale"]


def test_execution_nominale_puis_expiration(env):
    t, g, ex = env
    d = valide(g)
    cr = ex.executer(d)
    assert cr["statut"] == "applique" and cr["dpid"] == 1 and cr["duree_s"] == 60
    assert g.actives                                   # S5 : action active connue du garde-fou
    t[0] += 61
    fin = ex.suivre()
    assert [c["statut"] for c in fin] == ["expire"]
    assert not g.actives                               # etat libere par le compte rendu
    statuts = [c["statut"] for c in lire_comptes_rendus(INC["incident_id"], ex.journal)]
    assert statuts == ["accepte", "applique", "expire"]


@pytest.mark.parametrize("alterer,motif", [
    (lambda d: d.update(statut="validation_humaine"), "statut_non_valide"),
    (lambda d: d.update(marque_validation=False), "marque_validation_absente"),
    (lambda d: d.update(action="quarantaine_temporisee"), "signature_invalide"),
    (lambda d: d.pop("signature_validation"), "signature_invalide"),
    (lambda d: d.update(cible={"source": "10.0.2.20", "hote_cible": "10.0.2.10"}), "signature_invalide"),
])
def test_refus_techniques(env, alterer, motif):
    _, g, ex = env
    d = valide(g)
    alterer(d)
    cr = ex.executer(d)
    assert cr["statut"] == "refuse" and cr["detail"].startswith(motif)
    assert not ex.client.actions


def test_rejeu_refuse(env):
    _, g, ex = env
    d = valide(g)
    assert ex.executer(d)["statut"] == "applique"
    assert ex.executer(d)["detail"] == "decision_deja_executee"


def test_decision_forgee_sans_garde_fou_refusee(env):
    _, _, ex = env
    forgee = {"id_decision": "X", "id_incident": "I", "statut": "validee", "marque_validation": True,
              "action": "quarantaine_temporisee", "cible": {"source": "10.0.2.10"}, "niveau": "strict",
              "duree": "moyenne", "signature_validation": "0" * 64}
    assert ex.executer(forgee)["detail"] == "signature_invalide"


def test_ne_rien_faire_sans_regle(env):
    _, g, ex = env
    r = g.evaluer(prop(action="ne_rien_faire"), dict(INC, severite="moyenne"))
    cr = ex.executer(r["decision_finale"])
    assert cr["statut"] == "accepte" and not ex.client.actions


def test_switch_absent_echec(tmp_path):
    g = GardeFou()
    ex = Executeur(ClientSimule(switches=(2, 3)), garde_fou=g, journal=str(tmp_path / "c.jsonl"))
    cr = ex.executer(valide(g))
    assert cr["statut"] == "echec"
    assert not g.actives


def test_annulation(env):
    _, g, ex = env
    cr = ex.executer(valide(g, action="limiter_debit", niveau="restrictif"))
    assert ex.annuler(cr["id_action"])["statut"] == "annule"
    assert not g.actives and not ex.en_cours


# ---------------------------------------------------------------- application OS-Ken
class FauxDatapath:
    def __init__(self, dpid=1):
        from os_ken.ofproto import ofproto_v1_3 as ofp, ofproto_v1_3_parser as p
        self.id, self.ofproto, self.ofproto_parser = dpid, ofp, p
        self.msgs, self.xid = [], 0

    def set_xid(self, m):
        self.xid += 1
        m.set_xid(self.xid)

    def send_msg(self, m):
        if m.xid is None:
            self.set_xid(m)
        m.serialize()                     # echoue si le message OpenFlow est mal forme
        self.msgs.append(m)


@pytest.fixture
def app():
    import response_executor as rx
    a = rx.ResponseExecutor()
    dp = FauxDatapath()
    a.datapaths[1] = dp
    return a, dp


def _flowmods(dp):
    return [m for m in dp.msgs if type(m).__name__ == "OFPFlowMod"]


def test_osken_limiter_debit(app):
    a, dp = app
    code, act = a.appliquer({"id_action": "A1", "action": "limiter_debit", "dpid": 1, "source": "10.0.1.15",
                             "debit_kbps": 1000, "duree_s": 60})
    assert code == 201 and act["statut"] == "applique"
    meters = [m for m in dp.msgs if type(m).__name__ == "OFPMeterMod"]
    assert meters and meters[0].bands[0].rate == 1000
    fm = _flowmods(dp)[0]
    assert fm.priority == 200 and fm.hard_timeout == 60 and fm.match["ipv4_src"] == "10.0.1.15"
    assert fm.flags & dp.ofproto.OFPFF_SEND_FLOW_REM


def test_osken_acl_et_quarantaine(app):
    a, dp = app
    assert a.appliquer({"id_action": "A2", "action": "acl_temporaire", "dpid": 1, "source": "10.0.1.15",
                        "destination": "10.0.2.10", "duree_s": 60})[0] == 201
    fm = _flowmods(dp)[0]
    assert fm.priority == 300 and fm.match["ipv4_dst"] == "10.0.2.10" and fm.instructions == []
    assert a.appliquer({"id_action": "A3", "action": "quarantaine_temporisee", "dpid": 1,
                        "source": "10.0.1.15", "duree_s": 300})[0] == 201
    q = [m for m in _flowmods(dp) if m.priority == 400]
    assert len(q) == 2 and {tuple(m.match.items()) for m in q} and all(m.hard_timeout == 300 for m in q)


def test_osken_refus_et_switch_absent(app):
    a, _ = app
    assert a.appliquer({"id_action": "B1", "action": "bloquer_tout", "dpid": 1, "source": "x", "duree_s": 9})[0] == 400
    assert a.appliquer({"id_action": "B2", "action": "acl_temporaire", "dpid": 9, "source": "10.0.1.15",
                        "destination": "10.0.2.10", "duree_s": 60})[1]["statut"] == "echec"


def test_osken_expiration_et_annulation(app):
    a, dp = app
    from types import SimpleNamespace
    a.appliquer({"id_action": "C1", "action": "quarantaine_temporisee", "dpid": 1, "source": "10.0.1.15", "duree_s": 5})
    cookie = int(a.actions["C1"]["cookie"], 16)
    for _ in range(2):
        msg = SimpleNamespace(cookie=cookie, packet_count=3, byte_count=180, datapath=dp,
                              reason=dp.ofproto.OFPRR_HARD_TIMEOUT)
        a._flow_retire(SimpleNamespace(msg=msg))
    assert a.actions["C1"]["statut"] == "expire" and a.actions["C1"]["paquets"] == 6
    a.appliquer({"id_action": "C2", "action": "limiter_debit", "dpid": 1, "source": "10.0.1.15", "duree_s": 60})
    code, act = a.annuler("C2")
    assert code == 200 and act["statut"] == "annule"
    assert any(type(m).__name__ == "OFPFlowMod" and m.command == dp.ofproto.OFPFC_DELETE for m in dp.msgs)


def test_osken_api_http(app):
    a, _ = app
    corps = json.dumps({"id_action": "D1", "action": "acl_temporaire", "dpid": 1, "source": "10.0.1.15",
                        "destination": "10.0.2.10", "duree_s": 60}).encode()
    rep = {}

    def sr(status, headers):
        rep["status"] = status

    env = {"REQUEST_METHOD": "POST", "PATH_INFO": "/agent/actions", "CONTENT_LENGTH": str(len(corps)),
           "wsgi.input": io.BytesIO(corps)}
    out = json.loads(b"".join(a._wsgi(env, sr)))
    assert rep["status"].startswith("201") and out["statut"] == "applique"
    out = json.loads(b"".join(a._wsgi({"REQUEST_METHOD": "GET", "PATH_INFO": "/agent/health"}, sr)))
    assert out["switches"] == [1]
